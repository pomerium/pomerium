package telemetry_test

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

func TestNewProvider_CreatedAt(t *testing.T) {
	t.Parallel()

	ctx := trace.NewContext(t.Context(), trace.NoopClient{})
	_, file, line, _ := runtime.Caller(0)
	p := telemetry.NewProvider(ctx, "test")
	_, span := p.Tracer("test").Start(ctx, "span")
	defer span.End()

	require.Implements(t, (*sdktrace.ReadOnlySpan)(nil), span)
	createdAt, _ := span.(sdktrace.ReadOnlySpan).Resource().Set().Value("provider.created_at")
	assert.Equal(t, fmt.Sprintf("%s:%d", file, line+1), createdAt.AsString(),
		"should be the caller of the re-exported NewProvider")
}
