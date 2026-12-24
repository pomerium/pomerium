package opencensus

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type stubProducer struct {
	metrics []metricdata.ScopeMetrics
}

func (s stubProducer) Produce(context.Context) ([]metricdata.ScopeMetrics, error) {
	return s.metrics, nil
}

func TestProducer_Produce(t *testing.T) {
	t.Parallel()

	p := &Producer{
		producer: stubProducer{
			metrics: []metricdata.ScopeMetrics{{
				Metrics: []metricdata.Metrics{
					{Name: "keep"},
					{Name: "drop"},
				},
			}},
		},
	}

	got, err := p.Produce(t.Context())
	require.NoError(t, err)
	assert.Empty(t, got)

	p.SetFilter([]string{"keep"})
	got, err = p.Produce(t.Context())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Len(t, got[0].Metrics, 1)
	assert.Equal(t, "keep", got[0].Metrics[0].Name)
}
