package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"

	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
)

// An EditReport is the outcome of many live policy edits. Times are in
// milliseconds.
type EditReport struct {
	// Took is the time from the saved edit to the right answer on each replica.
	Took map[string]Quantiles
	// Restarts is how long replica A took to be right again, with every route
	// stored.
	Restarts Quantiles
	// Memory is what each service held after every 25 edits, in MB.
	Memory []map[string]int
}

// Edits stores routes, then edits a policy on one of them an even number of
// times. The route has two policies: one lets engineers in, and the other, which
// changes, refuses someone or nobody. Each edit must take effect on both
// replicas, and a broken one must change nothing.
func Edits(ctx context.Context, stored, edits int, cel bool) (*EditReport, error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 5*time.Minute); err != nil {
		return nil, err
	}
	cc, err := dialDatabroker(ctx)
	if err != nil {
		return nil, err
	}
	client := configpb.NewConfigServiceClient(cc)

	allow := `allow: {or: [{claim/groups: engineering}]}`
	open := `deny: {or: [{claim/groups: nobody}]}`
	closed := `deny: {or: [{claim/groups: contractors}]}`
	other := `allow: {or: [{email: someone-%d@example.com}]}`
	broken := `deny: {or: [{no_such_criterion: true}]}`
	if cel {
		ppl, err := storePolicy(ctx, client, "ppl", allow)
		if err != nil {
			return nil, err
		}
		allow = `allow: '"engineering" in user.claim("groups")'`
		open = `deny: '"nobody" in user.claim("groups")'`
		closed = `deny: '"contractors" in user.claim("groups")'`
		other = `allow: 'user.email == "someone-%d@example.com"'`
		broken = `deny: user.no_such_field`
		id, err := storePolicy(ctx, client, "cel", closed)
		if err != nil {
			return nil, err
		}
		if err := storeRoute(ctx, client, "mixed", ppl, id); err == nil || !strings.Contains(err.Error(), "PPL or CEL, not both") {
			return nil, fmt.Errorf("a route with a policy in each language was not refused: %w", err)
		}
	}
	const app, deadline = "edited", 10 * time.Second
	for i := range stored - 1 {
		if _, err := store(ctx, client, fmt.Sprintf("stored-%05d", i), fmt.Sprintf(other, i)); err != nil {
			return nil, err
		}
	}
	always, err := storePolicy(ctx, client, "engineering", allow)
	if err != nil {
		return nil, err
	}
	id, err := storePolicy(ctx, client, app, open)
	if err != nil {
		return nil, err
	}
	if err := storeRoute(ctx, client, app, always, id); err != nil {
		return nil, err
	}
	if err := ready(ctx, app); err != nil {
		return nil, err
	}
	editor := newMember("editor", Person{Groups: []string{"engineering", "contractors"}})
	if err := signInAll(ctx, k, []*member{editor}, app); err != nil {
		return nil, err
	}
	until := func(replica, want string, since time.Time) (time.Duration, error) {
		for {
			r := editor.stream(app, replica).once(ctx)
			if r.Answer == want {
				return r.Done.Sub(since), nil
			}
			if time.Since(since) > deadline {
				return 0, fmt.Errorf("replica %s still answers %q %s after an edit, want %q %s", replica, r.Answer, deadline, want, r.Detail)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	refused := func(why string) error {
		for replica := range replicas {
			if r := editor.stream(app, replica).once(ctx); r.Answer != Refuse {
				return fmt.Errorf("%s, and %s answers %q %s", why, replica, r.Answer, r.Detail)
			}
		}
		return nil
	}

	out := &EditReport{Took: map[string]Quantiles{}}
	took := map[string][]float64{}
	for n := 0; ; n++ {
		if n%25 == 0 || n == edits {
			now, err := readStats(ctx)
			if err != nil {
				return nil, err
			}
			memory := map[string]int{}
			for service, c := range now {
				memory[service] = int(c.mem)
			}
			out.Memory = append(out.Memory, memory)
		}
		if n == edits {
			break
		}
		rule, want := closed, Refuse
		if n%2 == 1 {
			rule, want = open, Allow
		}
		if n%10 == 9 {
			if save(ctx, client, id, app, broken, false) == nil {
				return nil, errors.New("a broken policy was saved")
			}
			if err := refused("a broken edit was rejected"); err != nil {
				return nil, err
			}
		}
		if err := save(ctx, client, id, app, rule, n%2 == 1); err != nil {
			return nil, err
		}
		saved := time.Now()
		var mu sync.Mutex
		var g errgroup.Group
		for replica := range replicas {
			g.Go(func() error {
				d, err := until(replica, want, saved)
				mu.Lock()
				defer mu.Unlock()
				took[replica] = append(took[replica], ms(d))
				return err
			})
		}
		if err := g.Wait(); err != nil {
			return nil, fmt.Errorf("edit %d: %w", n, err)
		}
	}
	for _, service := range pomeriumServices {
		if first, last := out.Memory[0][service], out.Memory[len(out.Memory)-1][service]; last > 2*first {
			return nil, fmt.Errorf("%s grew from %d MB to %d MB", service, first, last)
		}
	}
	var restarts []float64
	for range 5 {
		took, err := restartA(ctx, editor.stream(app, "a"))
		if err != nil {
			return nil, err
		}
		restarts = append(restarts, ms(took))
	}
	out.Restarts = NewQuantiles(restarts)
	if _, err := client.DeletePolicy(ctx, &configpb.DeletePolicyRequest{Id: always}); err != nil {
		return nil, fmt.Errorf("delete a policy in use: %w", err)
	}
	for replica := range replicas {
		if _, err := until(replica, Refuse, time.Now()); err != nil {
			return nil, fmt.Errorf("the policy was deleted: %w", err)
		}
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if err := refused("the policy was deleted"); err != nil {
			return nil, err
		}
	}
	for replica, xs := range took {
		out.Took[replica] = NewQuantiles(xs)
	}
	return out, nil
}

// restartA restarts replica A, which must not give a wrong answer on its way
// back.
func restartA(ctx context.Context, s *Stream) (time.Duration, error) {
	s.Want = Allow
	start := time.Now()
	if err := docker(ctx, nil, "compose", "restart", "-t", "1", "authorize-a", "proxy-a"); err != nil {
		return 0, err
	}
	for ; ; time.Sleep(5 * time.Millisecond) {
		r := s.once(ctx)
		if r.Answer == Allow {
			return r.Done.Sub(start), nil
		}
		if r.Answer != NoRoute && r.Answer != Unavailable || time.Since(start) > 2*time.Minute {
			return 0, fmt.Errorf("a restarted replica answers %q %s", r.Answer, r.Detail)
		}
	}
}
