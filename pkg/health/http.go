package health

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
)

type HTTPProvider struct {
	noopProvider
	tracker     Tracker
	required    []Check
	probeChecks []Check
}

func NewHTTPProvider(tr Tracker, options ...CheckOption) *HTTPProvider {
	opts := &CheckOptions{}
	opts.Apply(options...)
	required := slices.Sorted(maps.Keys(opts.expected))
	probeChecks := make([]Check, 0, len(required))
	for _, check := range required {
		switch check {
		case ZeroBootstrapConfigSave, ZeroConnect, ZeroRoutesReachable:
			continue
		}
		probeChecks = append(probeChecks, check)
	}
	return &HTTPProvider{tracker: tr, required: required, probeChecks: probeChecks}
}

var _ Provider = (*HTTPProvider)(nil)

type httpHealthEntry struct {
	Status     string `json:"status"`
	Err        string `json:"error,omitempty"`
	Attributes []Attr `json:"attributes,omitempty"`
}

func newHTTPHealthEntry(c Check, r *Record) httpHealthEntry {
	if r == nil {
		return httpHealthEntry{
			Status: "UNAVAILABLE",
			Err:    fmt.Sprintf("expected ':%s' to have been reported on, but was not", c),
		}
	}
	entry := httpHealthEntry{Status: r.status.String(), Attributes: r.Attr()}
	if r.err != nil {
		entry.Err = r.err.Error()
	}
	return entry
}

func (h *HTTPProvider) StartupProbe(w http.ResponseWriter, r *http.Request) {
	// Once a check has started, an error does not undo startup.
	h.probe(w, r, func(r *Record) bool { return r.status != StatusUnknown })
}

func (h *HTTPProvider) ReadyProbe(w http.ResponseWriter, r *http.Request) {
	h.probe(w, r, func(r *Record) bool { return r.status == StatusRunning && r.err == nil })
}

func (h *HTTPProvider) LivenessProbe(w http.ResponseWriter, r *http.Request) {
	// A terminating instance can still be live.
	h.probe(w, r, func(r *Record) bool { return r.status != StatusUnknown && r.err == nil })
}

type httpStatusPayload struct {
	Statuses map[string]httpHealthEntry `json:"statuses"`
	Required []Check                    `json:"checks"`
}

func (h *HTTPProvider) Status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	records := h.tracker.GetRecords()
	m := make(map[string]httpHealthEntry, len(records))
	for id, record := range records {
		m[string(id)] = newHTTPHealthEntry(id, record)
	}

	payload, _ := json.MarshalIndent(httpStatusPayload{
		Statuses: m,
		Required: h.required,
	}, "", "  ")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (h *HTTPProvider) probe(w http.ResponseWriter, r *http.Request, isHealthy func(*Record) bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	records := h.tracker.GetRecords()
	healthy := true
	var resp map[string]httpHealthEntry
	if r.Method == http.MethodGet {
		resp = make(map[string]httpHealthEntry, len(h.probeChecks))
	}
	for _, check := range h.probeChecks {
		record := records[check]
		if record == nil || !isHealthy(record) {
			healthy = false
			if resp == nil {
				break
			}
		}
		if resp != nil {
			resp[string(check)] = newHTTPHealthEntry(check, record)
		}
	}

	status := http.StatusServiceUnavailable
	if healthy {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	w.Header().Set("Content-Type", "application/json")
	if resp != nil {
		payload, _ := json.MarshalIndent(resp, "", "  ")
		_, _ = w.Write(payload)
	}
}
