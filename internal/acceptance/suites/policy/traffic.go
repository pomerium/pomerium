package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// Headers that tie a request to its record.
const (
	HeaderID  = "X-Test-Id"
	HeaderApp = "X-Test-App"
)

var requests atomic.Uint64

// A Stream asks for one application as one person, through one replica.
type Stream struct {
	Person    string
	App       string
	Replica   string
	Want      string
	Transport http.RoundTripper
	Jar       http.CookieJar
}

// Start sends requests on a fixed schedule until the context ends, then waits
// for the answers. A slow answer does not delay the next request.
func (s *Stream) Start(ctx context.Context, wg *sync.WaitGroup, interval time.Duration, sink func(*Result)) {
	wg.Go(func() {
		start := time.Now().Add(rand.N(interval))
		for i := 0; ; i++ {
			due := start.Add(time.Duration(i) * interval)
			if sleep(ctx, time.Until(due)) != nil {
				return
			}
			wg.Go(func() { sink(s.once(context.WithoutCancel(ctx))) })
		}
	})
}

// A Result is one request as the client saw it.
type Result struct {
	ID      string
	Person  string
	App     string
	Replica string
	// Want is the answer the person should get, if one is right all the time.
	Want     string
	Sent     time.Time
	Done     time.Time
	Answer   string
	Status   int
	Identity Identity
	Detail   string
}

// Answers other than Allow and Refuse.
const (
	SignInAgain = "sign-in"
	Unavailable = "unavailable"
	// NoRoute is a proxy, or its authorize service, that has started but not
	// loaded the route yet.
	NoRoute    = "no-route"
	Unexpected = "unexpected"
)

func (s *Stream) once(ctx context.Context) *Result {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r := &Result{
		ID:     fmt.Sprintf("%s-%d", RunID, requests.Add(1)),
		Person: s.Person, App: s.App, Replica: s.Replica, Want: s.Want, Sent: time.Now(),
	}
	r.Answer, r.Detail = s.ask(ctx, r)
	r.Done = time.Now()
	ledger.answered(r)
	return r
}

// ask sends one request and says what the answer was. Only an application that
// names itself and the request counts as access.
func (s *Stream) ask(ctx context.Context, r *Result) (answer, detail string) {
	target, _ := url.Parse(Origin(r.App) + "/work")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set(HeaderID, r.ID)
	for _, c := range s.Jar.Cookies(target) {
		req.AddCookie(c)
	}
	res, err := s.Transport.RoundTrip(req)
	if err != nil {
		return Unavailable, err.Error()
	}
	defer res.Body.Close()
	r.Status = res.StatusCode
	body, err := io.ReadAll(res.Body)
	pomerium := res.Header.Get("X-Pomerium-Intercepted-Response") == "true"
	switch {
	case err != nil:
		return Unavailable, err.Error()
	case res.StatusCode == http.StatusOK && !pomerium:
		var rec Record
		if err := json.Unmarshal(body, &rec); err != nil || rec.App != r.App || rec.ID != r.ID || rec.IdentityError != "" {
			return Unexpected, fmt.Sprintf("%.500s", body)
		}
		r.Identity = rec.Identity
		return Allow, ""
	case res.StatusCode == http.StatusForbidden && refusal(body):
		return Refuse, ""
	case res.StatusCode == http.StatusFound, res.StatusCode == http.StatusUnauthorized:
		return SignInAgain, ""
	case res.StatusCode == http.StatusNotFound && (bytes.Contains(body, []byte(`"route_not_found"`)) || bytes.HasPrefix(body, []byte(`{"error":"Not Found","request_id"`))):
		return NoRoute, ""
	case res.StatusCode >= 500:
		return Unavailable, res.Status
	}
	return Unexpected, fmt.Sprintf("%s intercepted=%v %.200s", res.Status, pomerium, body)
}

// refusal recognizes the JSON body of a 403 that Pomerium wrote.
func refusal(body []byte) bool {
	var v struct {
		Error     string `json:"error"`
		RequestID string `json:"request_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(&v) == nil && v.Error == "Forbidden" && v.RequestID != ""
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
