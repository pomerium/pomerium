package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

// A Side is one of two builds under comparison.
type Side struct {
	Name  string
	Image string
	Rules string
}

// budgets are the largest ratios of new to base that pass. They were set before
// any candidate was measured. Change them only with a new baseline.
var budgets = map[string]map[string]float64{
	"engine":   {"p99": 1.05, "cpu": 0.85, "memory": 0.70, "start": 0.50},
	"language": {"p99": 1.10},
}

// metrics are read from one run. CPU and memory cover every Pomerium container,
// because that is what an operator pays for.
var metrics = []string{"p50", "p95", "p99", "cpu", "memory", "peak", "authorize-cpu", "authorize-memory", "start"}

// A Pair holds the metrics of two runs made one after the other.
type Pair struct {
	Started   time.Time
	First     string
	Base, New map[string]float64
}

// A Ratio is new over base, across pairs, with a 95% confidence interval.
type Ratio struct {
	Metric    string
	Base, New float64
	Ratio     float64
	Low, High float64
	Budget    float64 `json:",omitempty"`
	Verdict   string  `json:",omitempty"`
}

// A Comparison is everything that was measured, so that it can be judged again.
type Comparison struct {
	Kind     string
	Base     Side
	New      Side
	Workload Workload
	Rate     int
	Measured time.Duration
	Pairs    []Pair
	// Disturbed counts the pairs that were thrown away. Nobody looks at their
	// numbers first.
	Disturbed int
	Ratios    []Ratio
}

// CompareOptions say how to measure.
type CompareOptions struct {
	Kind string
	A, B Side
	Workload
	Rate     int
	Pairs    int
	Warm     time.Duration
	Measured time.Duration
	Seed     uint64
	// Busy is a command that succeeds while something else uses the machine.
	// Pairs wait for quiet, and one that is disturbed is thrown away.
	Busy []string
}

// Compare measures two builds in pairs. A coin decides which goes first, both
// get the same requests, and every run starts from fresh processes. The people,
// their sessions and the database stay.
func Compare(ctx context.Context, o CompareOptions, save func(*Comparison) error) (*Comparison, error) {
	out := &Comparison{Kind: o.Kind, Base: o.A, New: o.B, Workload: o.Workload, Rate: o.Rate, Measured: o.Measured}
	scenario := o.Scenario()
	for _, side := range []Side{o.A, o.B} {
		if err := scenario.WriteConfig(side.Name, side.Rules); err != nil {
			return nil, err
		}
	}
	if err := o.deploy(ctx, o.A); err != nil {
		return nil, err
	}
	people, err := SignInPeople(ctx, o.Workload)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(people)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(GenDir, "people.json"), raw, 0o600); err != nil {
		return nil, err
	}
	coin := rand.New(rand.NewPCG(o.Seed, 2))
	for len(out.Pairs) < o.Pairs {
		order := []Side{o.A, o.B}
		if coin.IntN(2) == 1 {
			order[0], order[1] = order[1], order[0]
		}
		p, err := o.pair(ctx, order, people, o.Seed+uint64(len(out.Pairs)))
		if errors.Is(err, errDisturbed) {
			out.Disturbed++
		} else if err != nil {
			return nil, fmt.Errorf("pair %d: %w", len(out.Pairs)+1, err)
		} else {
			out.Pairs = append(out.Pairs, *p)
			out.Ratios = ratios(out.Pairs, budgets[o.Kind])
		}
		if err := save(out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

var errDisturbed = errors.New("something else used the machine")

func (o CompareOptions) busy(ctx context.Context) bool {
	return len(o.Busy) > 0 && exec.CommandContext(ctx, o.Busy[0], o.Busy[1:]...).Run() == nil
}

func (o CompareOptions) pair(ctx context.Context, order []Side, people []SignedIn, seed uint64) (*Pair, error) {
	for calm := 0; len(o.Busy) > 0 && calm < 5; calm++ {
		if err := sleep(ctx, 3*time.Second); err != nil {
			return nil, err
		}
		if o.busy(ctx) {
			calm = -1
		}
	}
	watching, stop := context.WithCancel(ctx)
	defer stop()
	var disturbed atomic.Bool
	go func() {
		for sleep(watching, 2*time.Second) == nil {
			if o.busy(watching) {
				disturbed.Store(true)
			}
		}
	}()
	p := &Pair{Started: time.Now(), First: order[0].Name}
	for _, side := range order {
		m, err := o.measure(ctx, side, people, seed)
		if disturbed.Load() && ctx.Err() == nil {
			return nil, errDisturbed
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", side.Name, err)
		}
		if side == o.A {
			p.Base = m
		} else {
			p.New = m
		}
	}
	return p, nil
}

var pomeriumServices = []string{"databroker", "authenticate", "authorize-a", "authorize-b", "proxy-a", "proxy-b"}

func (o CompareOptions) deploy(ctx context.Context, side Side) error {
	var env []string
	for _, g := range []string{"CORE", "A", "B"} {
		env = append(env, "IMAGE_"+g+"="+side.Image, "CONFIG_"+g+"="+side.Name)
	}
	args := append([]string{"compose", "up", "-d", "--no-deps", "--force-recreate"}, pomeriumServices...)
	if err := docker(ctx, env, args...); err != nil {
		return err
	}
	return ready(ctx, o.AppName(o.Routes-1))
}

func (o CompareOptions) measure(ctx context.Context, side Side, people []SignedIn, seed uint64) (map[string]float64, error) {
	if err := o.deploy(ctx, side); err != nil {
		return nil, err
	}
	r, err := o.load(ctx, seed)
	if err != nil {
		return nil, err
	}
	if r.Late.P99 > 5 {
		return nil, fmt.Errorf("%w: the client was %.1f ms late at p99", errDisturbed, r.Late.P99)
	}
	start, err := o.restart(ctx, people)
	if err != nil {
		return nil, err
	}
	m := map[string]float64{"p50": r.Latency.P50, "p95": r.Latency.P95, "p99": r.Latency.P99, "start": start.Seconds()}
	for _, name := range pomeriumServices {
		u := r.Usage[name]
		m["cpu"] += u.CPUPerThousand
		m["memory"] += u.MemoryMB
		m["peak"] += u.PeakMemoryMB
		if name == "authorize-a" || name == "authorize-b" {
			m["authorize-cpu"] += u.CPUPerThousand
			m["authorize-memory"] += u.MemoryMB
		}
	}
	return m, nil
}

// load runs the client inside the network and reads its report.
func (o CompareOptions) load(ctx context.Context, seed uint64) (*LoadReport, error) {
	if err := docker(ctx, nil, "compose", "run", "--rm", "--no-deps", "-T", "load",
		"-users", strconv.Itoa(o.People), "-routes", strconv.Itoa(o.Routes), "-rules", strconv.Itoa(o.Rules),
		"-rate", strconv.Itoa(o.Rate), "-warm", o.Warm.String(), "-for", o.Measured.String(),
		"-seed", strconv.FormatUint(seed, 10)); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(GenDir, "load.json"))
	if err != nil {
		return nil, err
	}
	r := new(LoadReport)
	return r, json.Unmarshal(raw, r)
}

// restart stops one authorize service and returns the median time from starting
// it to its first right answer. The proxy keeps running, so this is the time to
// start a container and load the policies.
func (o CompareOptions) restart(ctx context.Context, people []SignedIn) (time.Duration, error) {
	app := o.Uses(0)[1]
	m := newMember("ready", Person{})
	m.jar = people[0].Cookies
	defer m.transports["a"].CloseIdleConnections()
	s, want := m.stream(o.AppName(app), "a"), o.Answer(0, app)
	s.once(ctx) // open the connection to the proxy
	var took []time.Duration
	for range 5 {
		if err := docker(ctx, nil, "compose", "stop", "-t", "2", "authorize-a"); err != nil {
			return 0, err
		}
		started := time.Now()
		if err := docker(ctx, nil, "start", project+"-authorize-a-1"); err != nil {
			return 0, err
		}
		for {
			r := s.once(ctx)
			if r.Answer == want {
				took = append(took, r.Done.Sub(started))
				break
			}
			if r.Answer != Unavailable || time.Since(started) > 5*time.Minute {
				return 0, fmt.Errorf("after a restart: %s, want %s %s", r.Answer, want, r.Detail)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	slices.Sort(took)
	return took[len(took)/2], nil
}

// ratios compares each metric within pairs. Ratios are averaged as logarithms,
// so that twice as slow and twice as fast cancel out.
func ratios(pairs []Pair, budgets map[string]float64) []Ratio {
	var out []Ratio
	n := float64(len(pairs))
	for _, metric := range metrics {
		var sum, base, next float64
		logs := make([]float64, len(pairs))
		for i, p := range pairs {
			logs[i] = math.Log(p.New[metric] / p.Base[metric])
			sum += logs[i]
			base += p.Base[metric] / n
			next += p.New[metric] / n
		}
		mean := sum / n
		r := Ratio{Metric: metric, Base: base, New: next, Ratio: math.Exp(mean), High: math.MaxFloat64, Budget: budgets[metric]}
		if len(pairs) > 1 {
			var squares float64
			for _, x := range logs {
				squares += (x - mean) * (x - mean)
			}
			half := studentT(len(pairs)-1) * math.Sqrt(squares/(n-1)/n)
			r.Low, r.High = math.Exp(mean-half), math.Exp(mean+half)
		}
		if r.Budget > 0 {
			switch {
			case r.High <= r.Budget:
				r.Verdict = "pass"
			case r.Low > r.Budget:
				r.Verdict = "miss"
			default:
				r.Verdict = "inconclusive"
			}
		}
		out = append(out, r)
	}
	return out
}

// studentT is the two-sided 95% critical value.
func studentT(df int) float64 {
	table := []float64{
		12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
		2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
		2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042,
	}
	if df > len(table) {
		return table[len(table)-1]
	}
	return table[df-1]
}
