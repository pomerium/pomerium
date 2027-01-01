package policy

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// A Phase is part of an outage, and the answers people got in it.
type Phase struct {
	Name string
	// Strict phases have every service, so every answer must be right.
	Strict  bool
	Started time.Time
	Answers map[string]map[string]int
	// Recovery is, for each replica, the time from the service's return to the
	// last answer that was not the right one. Replica B restarted without the
	// service, and A kept running.
	Recovery map[string]time.Duration
}

// Outage takes a service away while people work. Someone the rules refuse must
// never get in, whatever is missing. Everyone else may be turned away until the
// service returns.
//
// A stopped service refuses connections. A frozen one accepts them and never
// answers, so callers find out by timing out.
func Outage(ctx context.Context, o Options, service string, freeze bool) (phases []*Phase, err error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 15*time.Second); err != nil {
		return nil, err
	}
	var members []*member
	for name, spec := range o.Scenario.People {
		members = append(members, newMember(name, spec))
	}
	// A public application never asks for sign-in, so it gets no cookie by
	// itself. With a shared cookie domain, browsers send it one.
	if err := signInAll(ctx, k, members, "reports"); err != nil {
		return nil, err
	}
	if len(o.Scenario.DataSources) > 0 {
		if err := put(ctx, record("example.com/blocked", "blocked.localhost.pomerium.io", map[string]any{"reason": "test"})); err != nil {
			return nil, err
		}
	}
	shareCookies(members, "reports")
	ledger.open, ledger.mayOmitEmail = "public", true

	gone, take, give := " is gone", []string{"compose", "stop", "-t", "1", service}, []string{"compose", "start", service}
	if freeze {
		gone, take, give = " is frozen", []string{"compose", "pause", service}, []string{"compose", "unpause", service}
	}
	var mu sync.Mutex
	traffic, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { stop(); wg.Wait() }()
	for i, step := range []struct {
		name    string
		command []string
		lasts   time.Duration
	}{
		{"healthy", nil, 5 * time.Second},
		{service + gone, take, 20 * time.Second},
		{service + gone + " and replica B restarted with nothing cached", []string{"compose", "restart", "-t", "1", "authorize-b", "proxy-b"}, 20 * time.Second},
		{service + " is coming back", give, 45 * time.Second},
		{"recovered", nil, 5 * time.Second},
	} {
		mu.Lock()
		phases = append(phases, &Phase{Name: step.name, Strict: step.command == nil, Started: time.Now(), Answers: map[string]map[string]int{}, Recovery: map[string]time.Duration{}})
		mu.Unlock()
		if i == 0 {
			for _, m := range members {
				for app := range m.spec.Before {
					for replica := range replicas {
						m.stream(app, replica).Start(traffic, &wg, o.Interval, func(r *Result) {
							mu.Lock()
							defer mu.Unlock()
							phases[len(phases)-1].judge(r, m.spec.SignedOut)
						})
					}
				}
			}
		}
		if step.command != nil {
			if err := docker(ctx, nil, step.command...); err != nil {
				return phases, err
			}
		}
		if err := sleep(ctx, step.lasts); err != nil {
			return phases, err
		}
	}
	return phases, nil
}

// judge counts an answer that arrived in this phase. An earlier phase may have
// spoiled a request that was sent in it.
func (p *Phase) judge(r *Result, signedOut bool) {
	answer := r.Answer
	switch {
	case r.Status >= 500:
		answer = fmt.Sprint(r.Status)
	case answer != Allow || signedOut:
	case r.Identity.Subject == "":
		answer = "allow without identity"
	case r.Identity.Email == "":
		answer = "allow without email"
	}
	who, _, _ := strings.Cut(r.Person, "-")
	key := fmt.Sprintf("%s, %s, %s: %s", r.Replica, r.App, who, r.Want)
	if p.Answers[key] == nil {
		p.Answers[key] = map[string]int{}
	}
	p.Answers[key][answer]++
	if r.Answer != r.Want {
		p.Recovery[r.Replica] = max(p.Recovery[r.Replica], r.Done.Sub(p.Started))
	}
	if r.Answer == Allow && r.Want != Allow || answer != r.Want && p.Strict && r.Sent.After(p.Started) {
		ledger.Problemf("%s got %q from %s on %s while %q, want %q %s", who, answer, r.App, r.Replica, p.Name, r.Want, r.Detail)
	}
}

// FirstRequests signs people in through one replica and at once sends the new
// session to the other one. It counts what the other replica said first, and
// measures in milliseconds how long each person waited for access.
func FirstRequests(ctx context.Context, people int) (first map[string]int, waited Quantiles, err error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 15*time.Second); err != nil {
		return nil, waited, err
	}
	first = map[string]int{}
	var waits []float64
	const app = "finance"
	for i := range people {
		here, there := "a", "b"
		if i%2 == 1 {
			here, there = there, here
		}
		p := newMember(fmt.Sprintf("first-%d", i), Person{})
		if p.user, err = k.Create(ctx, p.name, []string{"contractors"}); err != nil {
			return nil, waited, err
		}
		ledger.own(p.name, p.user)
		p.stream(app, there).once(ctx) // open the connection first, so that only the session is new
		if p.jar, err = SignIn(ctx, p.transports[here], p.name, app); err != nil {
			return nil, waited, err
		}
		start := time.Now()
		for n := 0; ; n++ {
			r := p.stream(app, there).once(ctx)
			if n == 0 {
				first[r.Answer]++
			}
			if r.Answer == Allow {
				waits = append(waits, ms(r.Done.Sub(start)))
				break
			}
			if r.Answer == Refuse || time.Since(start) > time.Second {
				return nil, waited, fmt.Errorf("%s got %q on %s %s after signing in", p.name, r.Answer, there, time.Since(start).Round(time.Millisecond))
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	return first, NewQuantiles(waits), nil
}
