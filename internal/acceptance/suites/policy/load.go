package policy

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

// A SignedIn person can be saved and used by a later run.
type SignedIn struct {
	User    User
	Cookies staticJar
}

// SignInPeople creates the people of a workload and signs them in. The sessions
// survive a change of image.
func SignInPeople(ctx context.Context, w Workload) ([]SignedIn, error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 12*time.Hour); err != nil {
		return nil, err
	}
	for g := range workloadGroups {
		if err := k.AddGroup(ctx, group(g)); err != nil {
			return nil, err
		}
	}
	members := make([]*member, w.People)
	for i := range members {
		members[i] = newMember(fmt.Sprintf("load-%d", i), Person{Groups: w.Groups(i)})
	}
	if err := signInAll(ctx, k, members, w.AppName(0)); err != nil {
		return nil, err
	}
	shareCookies(members, w.AppName(0))
	people := make([]SignedIn, w.People)
	for i, m := range members {
		people[i] = SignedIn{User: m.user, Cookies: m.jar.(staticJar)}
	}
	return people, nil
}

// A LoadReport is one measured interval. Times are in milliseconds.
type LoadReport struct {
	Latency, Late Quantiles
	Usage         map[string]Usage
}

// Quantiles describe a sample.
type Quantiles struct{ P50, P90, P95, P99, Max float64 }

// NewQuantiles sorts the sample.
func NewQuantiles(xs []float64) Quantiles {
	slices.Sort(xs)
	at := func(p float64) float64 { return xs[int(p*float64(len(xs)))] }
	return Quantiles{at(.5), at(.9), at(.95), at(.99), xs[len(xs)-1]}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Usage is what a container used while the load ran.
type Usage struct {
	// CPUPerThousand is CPU milliseconds per thousand requests sent to the
	// whole deployment.
	CPUPerThousand float64
	MemoryMB       float64
	PeakMemoryMB   float64
}

// Load sends requests on a fixed schedule: warm up, then measure. The seed
// decides who asks for what, so two builds get the same requests.
func Load(ctx context.Context, w Workload, people []SignedIn, rate int, warm, measured time.Duration, seed uint64) (*LoadReport, error) {
	members := make([]*member, len(people))
	for i, p := range people {
		m := newMember(p.User.Email, Person{Before: Answers{}})
		m.user, m.jar = p.User, p.Cookies
		for _, j := range w.Uses(i) {
			m.spec.Before[w.AppName(j)] = w.Answer(i, j)
		}
		ledger.own(m.name, m.user)
		members[i] = m
	}
	names := slices.Sorted(maps.Keys(replicas))
	ask := func(i, j, replica int) *Result {
		r := members[i].stream(w.AppName(j), names[replica]).once(ctx)
		if r.Answer != r.Want {
			ledger.Problemf("%s got %q from %s on %s, want %q: %s", r.Person, r.Answer, r.App, r.Replica, r.Want, r.Detail)
		}
		return r
	}

	// Open every connection first, so that no handshake is measured.
	var open errgroup.Group
	open.SetLimit(32)
	for i := range people {
		for _, j := range w.Uses(i) {
			for replica := range names {
				open.Go(func() error { ask(i, j, replica); return nil })
			}
		}
	}
	_ = open.Wait()

	var mu sync.Mutex
	var latency, late []float64
	rng := rand.New(rand.NewPCG(seed, 1))
	start := time.Now().Add(100 * time.Millisecond)
	begin, end := start.Add(warm), start.Add(warm+measured)
	interval := time.Second / time.Duration(rate)
	var before map[string]containerStats
	var beforeErr error
	measuring := false
	var wg, watching sync.WaitGroup
	usageStop := make(chan struct{})
	var memory map[string][]float64
	for n := 0; ; n++ {
		due := start.Add(time.Duration(n) * interval)
		if !due.Before(end) || ctx.Err() != nil {
			break
		}
		if !measuring && !due.Before(begin) {
			measuring = true
			watching.Go(func() {
				before, beforeErr = readStats(ctx)
				memory = watchMemory(ctx, usageStop)
			})
		}
		// Timers wake up to a few milliseconds late, so wait out the end awake.
		time.Sleep(time.Until(due) - 3*time.Millisecond)
		for time.Now().Before(due) {
			runtime.Gosched()
		}
		i, k, replica := rng.IntN(len(people)), rng.IntN(appsEach), rng.IntN(len(names))
		wg.Go(func() {
			r := ask(i, w.Uses(i)[k], replica)
			if due.Before(begin) {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			latency = append(latency, ms(r.Done.Sub(due)))
			late = append(late, ms(r.Sent.Sub(due)))
		})
	}
	wg.Wait()
	after, err := readStats(ctx)
	close(usageStop)
	watching.Wait()
	if err := errors.Join(ctx.Err(), beforeErr, err); err != nil {
		return nil, err
	}

	out := &LoadReport{Usage: map[string]Usage{}}
	for name, a := range after {
		q := NewQuantiles(memory[name])
		out.Usage[name] = Usage{
			CPUPerThousand: float64(a.cpu-before[name].cpu) / 1e3 / float64(len(latency)),
			MemoryMB:       q.P50, PeakMemoryMB: q.Max,
		}
	}
	out.Latency, out.Late = NewQuantiles(latency), NewQuantiles(late)
	return out, nil
}

type containerStats struct {
	cpu uint64
	mem float64
}

var (
	project   = cmp.Or(os.Getenv("COMPOSE_PROJECT_NAME"), "pomerium-policy")
	dockerAPI = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", "/var/run/docker.sock")
		},
	}}
)

func dockerGet(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	res, err := dockerAPI.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("docker: %s: %s", path, res.Status)
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// readStats reads every running container of this deployment.
func readStats(ctx context.Context) (map[string]containerStats, error) {
	var list []struct {
		ID     string `json:"Id"`
		Labels map[string]string
	}
	filter := url.QueryEscape(fmt.Sprintf(`{"label":["com.docker.compose.project=%s"],"status":["running"]}`, project))
	if err := dockerGet(ctx, "/containers/json?filters="+filter, &list); err != nil {
		return nil, err
	}
	var mu sync.Mutex
	out := map[string]containerStats{}
	g, ctx := errgroup.WithContext(ctx)
	for _, c := range list {
		g.Go(func() error {
			var v struct {
				CPU struct {
					Usage struct {
						Total uint64 `json:"total_usage"`
					} `json:"cpu_usage"`
				} `json:"cpu_stats"`
				Memory struct {
					Usage uint64
					Stats map[string]uint64
				} `json:"memory_stats"`
			}
			if err := dockerGet(ctx, "/containers/"+c.ID+"/stats?stream=false&one-shot=true", &v); err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			out[c.Labels["com.docker.compose.service"]] = containerStats{
				cpu: v.CPU.Usage.Total,
				mem: float64(v.Memory.Usage-min(v.Memory.Usage, v.Memory.Stats["inactive_file"])) / (1 << 20),
			}
			return nil
		})
	}
	return out, g.Wait()
}

func watchMemory(ctx context.Context, stop <-chan struct{}) map[string][]float64 {
	out := map[string][]float64{}
	for {
		if now, err := readStats(ctx); err == nil {
			for name, c := range now {
				out[name] = append(out[name], c.mem)
			}
		}
		select {
		case <-stop:
			return out
		case <-time.After(2 * time.Second):
		}
	}
}
