package trace

import (
	"cmp"
	"context"
	"io"
	"slices"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	oteltrace "go.opentelemetry.io/otel/trace"
)

var (
	NewSpanObserver       = newSpanObserver
	NewSpanTracker        = newSpanTracker
	OTLPTracesEndpointURL = otlpTracesEndpointURL
)

type XStackTraceProcessor = stackTraceProcessor

func (obs *spanObserver) XWait() {
	obs.wait(5 * time.Second)
}

func (obs *spanObserver) XUnobservedIDs() []oteltrace.SpanID {
	obs.cond.L.Lock()
	defer obs.cond.L.Unlock()
	ids := []oteltrace.SpanID{}
	for k, v := range obs.referencedIDs {
		if v.IsValid() {
			ids = append(ids, k)
		}
	}
	slices.SortFunc(ids, func(a, b oteltrace.SpanID) int {
		return cmp.Compare(a.String(), b.String())
	})
	return ids
}

func (obs *spanObserver) XObservedIDs() []oteltrace.SpanID {
	obs.cond.L.Lock()
	defer obs.cond.L.Unlock()
	ids := []oteltrace.SpanID{}
	for k, v := range obs.referencedIDs {
		if !v.IsValid() {
			ids = append(ids, k)
		}
	}
	slices.SortFunc(ids, func(a, b oteltrace.SpanID) int {
		return cmp.Compare(a.String(), b.String())
	})
	return ids
}

func (t *spanTracker) XInflightSpans() []oteltrace.SpanID {
	ids := []oteltrace.SpanID{}
	t.inflightSpansMu.LockAll()
	t.inflightSpans.Range(func(key oteltrace.SpanID) {
		ids = append(ids, key)
	})
	t.inflightSpansMu.UnlockAll()
	slices.SortFunc(ids, func(a, b oteltrace.SpanID) int {
		return cmp.Compare(a.String(), b.String())
	})
	return ids
}

// XShutdown mirrors tracerProviderManager.ShutdownAll: wait for in-flight
// spans while the provider still delivers OnEnd, then shut it down.
func (t *spanTracker) XShutdown(ctx context.Context, tp *sdktrace.TracerProvider) error {
	t.waitForInflightSpans()
	return tp.Shutdown(ctx)
}

func SetDebugMessageWriterForTest(t testing.TB, w io.Writer) {
	debugMessageWriter = w
	t.Cleanup(func() {
		debugMessageWriter = nil
	})
}
