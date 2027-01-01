package policy

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

// Options configure a journey.
type Options struct {
	Scenario Scenario
	// Copies is how many people make the scenario's change.
	Copies int
	// Interval separates requests from one person to one application through
	// one replica.
	Interval time.Duration
	// Cycle is how often Pomerium refreshes a session. Changes land at a random
	// point in it.
	Cycle time.Duration
	// Directory is how often to copy Keycloak's groups into directory records.
	// Zero leaves groups to the session's claims.
	Directory time.Duration
	// Deadline is when access must have ended, counted from Keycloak's answer.
	Deadline time.Duration
	// Tail is how long to keep asking after the deadline.
	Tail time.Duration
	// Restart restarts replica B once access has ended.
	Restart bool
	// BrowserUser and BrowserState are a person who signed in with a browser,
	// and the cookies it saved.
	BrowserUser, BrowserState string
}

// A Trial is one person's change. Times count from Keycloak's answer to it.
type Trial struct {
	Person   string
	Change   string
	Accepted time.Time
	// Published is when the databroker published the change.
	Published time.Duration
	LastGrant map[string]time.Duration
	sent      time.Time
}

// A Report is the outcome of a journey.
type Report struct {
	Trials []*Trial
	// Unanswered and Answered count requests to replica B after its restart
	// began.
	Unanswered, Answered int
}

// Run plays the scenario with real people and reports how it ended.
func Run(ctx context.Context, o Options) (*Report, error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 15*time.Second); err != nil {
		return nil, err
	}
	sessions, err := WatchSessions(ctx)
	if err != nil {
		return nil, err
	}

	var members []*member
	for _, name := range slices.Sorted(maps.Keys(o.Scenario.People)) {
		spec := o.Scenario.People[name]
		copies := 1
		if spec.changes() {
			copies = o.Copies
		}
		for i := range copies {
			members = append(members, newMember(fmt.Sprintf("%s-%d", name, i), spec))
		}
	}
	if o.BrowserUser != "" {
		m := members[slices.IndexFunc(members, func(m *member) bool { return m.spec.changes() })]
		m.name = o.BrowserUser
		if m.user, err = k.Find(ctx, m.name); err != nil {
			return nil, err
		}
		if m.jar, err = browserCookies(o.BrowserState); err != nil {
			return nil, err
		}
		ledger.own(m.name, m.user)
	}
	apps := slices.Sorted(maps.Keys(o.Scenario.Apps))
	if err := signInAll(ctx, k, members, apps...); err != nil {
		return nil, err
	}

	left := sessions.Left
	if o.Directory > 0 {
		d, err := NewDirectory(ctx, k)
		if err != nil {
			return nil, err
		}
		if err := d.Sync(ctx); err != nil {
			return nil, err
		}
		left = d.Left
		go d.Follow(ctx, o.Directory, func(err error) { ledger.Problemf("directory sync: %v", err) })
		if err := sleep(ctx, time.Second); err != nil {
			return nil, err
		}
	}

	trafficCtx, stopTraffic := context.WithCancel(ctx)
	defer stopTraffic()
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := map[*member][]*Result{}
	for _, m := range members {
		for _, app := range apps {
			for replica := range replicas {
				m.stream(app, replica).Start(trafficCtx, &wg, o.Interval, func(r *Result) {
					mu.Lock()
					defer mu.Unlock()
					results[m] = append(results[m], r)
				})
			}
		}
	}

	trials := make([]*Trial, len(members))
	g, gctx := errgroup.WithContext(ctx)
	for i, m := range members {
		if !m.spec.changes() {
			continue
		}
		g.Go(func() error {
			if err := sleep(gctx, 2*time.Second+rand.N(o.Cycle)); err != nil {
				return err
			}
			t := &Trial{Person: m.name, Change: cmp.Or(m.spec.Does, "leave a group"), LastGrant: map[string]time.Duration{}, sent: time.Now()}
			var err error
			switch m.spec.Does {
			case SignsOut:
				t.Accepted, err = SignOut(gctx, m.transports["a"], m.jar, apps[0])
			case IsDisabled:
				t.Accepted, err = k.Disable(gctx, m.user)
			case IsDeleted:
				t.Accepted, err = k.Delete(gctx, m.user)
			default:
				t.Accepted, err = k.Leave(gctx, m.user, m.spec.Leaves)
			}
			if err != nil {
				return err
			}
			trials[i] = t
			return sleep(gctx, o.Deadline+o.Tail)
		})
	}
	g.Go(func() error { return sleep(gctx, o.Tail) })
	if err := g.Wait(); err != nil {
		return nil, err
	}
	var restarting, back time.Time
	if o.Restart {
		restarting = time.Now()
		if err := docker(ctx, nil, "compose", "restart", "authorize-b", "proxy-b"); err != nil {
			return nil, err
		}
		back = time.Now()
		if err := sleep(ctx, o.Cycle+o.Tail); err != nil {
			return nil, err
		}
	}
	stopTraffic()
	wg.Wait()

	report := new(Report)
	for i, m := range members {
		if o.Restart {
			for _, r := range results[m] {
				switch {
				case r.Replica != "b" || r.Done.Before(restarting):
				case r.Answer == Unavailable:
					report.Unanswered++
				default:
					report.Answered++
				}
			}
		}
		t := trials[i]
		judge(o, m, t, results[m], func(r *Result) bool {
			return r.Replica == "b" && r.Done.After(restarting) && r.Sent.Before(back.Add(5*time.Second))
		})
		if t == nil {
			continue
		}
		at, ok := left(m.user.ID, m.spec.Leaves)
		if m.spec.Does != "" {
			at, ok = sessions.Ended(m.user.ID)
		}
		if !ok {
			ledger.Problemf("%s: the databroker never published the change", m.name)
		}
		t.Published = at.Sub(t.Accepted)
		report.Trials = append(report.Trials, t)
	}
	if o.Restart && (report.Unanswered == 0 || report.Answered == 0) {
		ledger.Problemf("the restart proved nothing: %d unanswered, %d answered", report.Unanswered, report.Answered)
	}
	return report, nil
}

func browserCookies(file string) (http.CookieJar, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var state struct {
		Cookies []struct{ Name, Value, Domain, Path string }
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, err
	}
	jar, _ := cookiejar.New(nil)
	for _, c := range state.Cookies {
		host := c.Domain
		cookie := &http.Cookie{Name: c.Name, Value: c.Value, Path: c.Path, Secure: true}
		if host[0] == '.' {
			host = host[1:]
			cookie.Domain = host
		}
		jar.SetCookies(&url.URL{Scheme: "https", Host: host, Path: "/"}, []*http.Cookie{cookie})
	}
	return jar, nil
}

// judge compares every answer one person got with the scenario.
func judge(o Options, m *member, t *Trial, results []*Result, down func(*Result) bool) {
	deadline := cmp.Or(m.spec.Within, o.Deadline)
	type key struct{ app, replica string }
	slices.SortFunc(results, func(a, b *Result) int { return a.Done.Compare(b.Done) })
	answered, lost := map[key]bool{}, map[key]time.Time{}
	for _, r := range results {
		if r.Answer == Unavailable {
			if !down(r) {
				ledger.Problemf("%s could not reach %s on %s: %s", m.name, r.App, r.Replica, r.Detail)
			}
			continue
		}
		k := key{r.App, r.Replica}
		answered[k] = true
		before, after := m.spec.Before[r.App], m.spec.After[r.App]
		if t != nil && m.spec.Leaves != "" && r.Answer == Allow {
			told := slices.Contains(r.Identity.Groups, m.spec.Leaves)
			if told && r.Sent.Sub(t.Accepted) > deadline || !told && r.Done.Before(t.sent) {
				ledger.Problemf("WRONG GROUPS: %s was told that %s is in %v, %s after the change", r.App, m.name, r.Identity.Groups, r.Sent.Sub(t.Accepted).Round(time.Millisecond))
			}
		}
		switch {
		case r.Answer == before && (t == nil || before == after):
		case t != nil && r.Answer == before:
			at := r.Sent.Sub(t.Accepted)
			if last, ok := t.LastGrant[r.Replica]; !ok || at > last {
				t.LastGrant[r.Replica] = at
			}
			if at > deadline {
				ledger.Problemf("MISSED DEADLINE: %s got %q from %s on %s %s after the change", m.name, r.Answer, r.App, r.Replica, at.Round(time.Millisecond))
			}
			if first, ok := lost[k]; ok && r.Sent.After(first) {
				ledger.Problemf("ACCESS CAME BACK: %s got %q from %s on %s %s after losing it", m.name, r.Answer, r.App, r.Replica, r.Sent.Sub(first).Round(time.Millisecond))
			}
		case t != nil && r.Answer == after && r.Done.After(t.sent):
			if _, ok := lost[k]; !ok {
				lost[k] = r.Done
			}
		default:
			ledger.Problemf("%s got %q from %s on %s, want %q, then %q", m.name, r.Answer, r.App, r.Replica, before, after)
		}
	}
	for app := range o.Scenario.Apps {
		for replica := range replicas {
			k := key{app, replica}
			if !answered[k] {
				ledger.Problemf("%s has no answers from %s on %s", m.name, app, replica)
			}
			if t != nil && m.spec.Before[app] != m.spec.After[app] && lost[k].IsZero() {
				ledger.Problemf("%s never lost %s on %s", m.name, app, replica)
			}
		}
	}
}
