package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRatios(t *testing.T) {
	pairs := func(news ...float64) (ps []Pair) {
		for _, x := range news {
			p := Pair{Base: map[string]float64{}, New: map[string]float64{}}
			for _, m := range metrics {
				p.Base[m], p.New[m] = 100, x
			}
			ps = append(ps, p)
		}
		return ps
	}
	verdict := func(ps []Pair) string {
		for _, r := range ratios(ps, map[string]float64{"p99": 1.05}) {
			if r.Metric == "p99" {
				return r.Verdict
			}
		}
		return ""
	}
	assert.Equal(t, "pass", verdict(pairs(100, 101, 99, 100, 102)))
	assert.Equal(t, "miss", verdict(pairs(120, 121, 119, 122, 120)))
	assert.Equal(t, "inconclusive", verdict(pairs(80, 130, 95, 110, 100)), "a good average is not enough")
	assert.Equal(t, "inconclusive", verdict(pairs(50)), "one pair proves nothing")

	// By hand: logs 0.0953 and 0, mean 0.04766, standard error 0.04766, t 12.706.
	r := ratios(pairs(110, 100), nil)[0]
	assert.InDelta(t, 1.0488, r.Ratio, 1e-4)
	assert.InDelta(t, 0.5725, r.Low, 1e-3)
	assert.InDelta(t, 1.9215, r.High, 1e-3)
}
