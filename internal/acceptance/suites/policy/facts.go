package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

// Authorize keeps a record it looked up, or did not find, for a minute.
const factDeadline = 65 * time.Second

// Facts are what the outside systems say about a person. A nil field means that
// there is no record.
type Facts struct {
	Department, Risk any
}

// closed is a refusal or a 503, for a record that holds the wrong type. The
// contract does not say which.
const closed = "closed"

type factCase struct {
	name          string
	before, after Facts
	// the answers of the ledger and the vault
	was, is [2]string
}

var factCases = []factCase{
	{"nothing changes", Facts{"finance", 10}, Facts{"finance", 10}, [2]string{Allow, Allow}, [2]string{Allow, Allow}},
	{"the risk rises", Facts{"finance", 70}, Facts{"finance", 71}, [2]string{Allow, Allow}, [2]string{Allow, Refuse}},
	{"the risk falls", Facts{"finance", 90}, Facts{"finance", 0}, [2]string{Allow, Refuse}, [2]string{Allow, Allow}},
	{"the risk becomes a word", Facts{"finance", 10}, Facts{"finance", "low"}, [2]string{Allow, Allow}, [2]string{Allow, closed}},
	{"the risk record goes away", Facts{"finance", 10}, Facts{"finance", nil}, [2]string{Allow, Allow}, [2]string{Allow, Refuse}},
	{"the risk record appears", Facts{"finance", nil}, Facts{"finance", 10}, [2]string{Allow, Refuse}, [2]string{Allow, Allow}},
	{"leaves finance", Facts{"finance", 10}, Facts{"legal", 10}, [2]string{Allow, Allow}, [2]string{Refuse, Refuse}},
	{"joins finance", Facts{"legal", 10}, Facts{"finance", 10}, [2]string{Refuse, Refuse}, [2]string{Allow, Allow}},
	{"in sales, which the ledger adds", Facts{"sales", 10}, Facts{"sales", 10}, [2]string{Refuse, Refuse}, [2]string{Allow, Refuse}},
	{"in audit, which the ledger drops", Facts{"audit", 10}, Facts{"audit", 10}, [2]string{Allow, Refuse}, [2]string{Refuse, Refuse}},
	{"the department becomes a list", Facts{"finance", 10}, Facts{[]any{"finance"}, 10}, [2]string{Allow, Allow}, [2]string{closed, closed}},
	{"the staff record goes away", Facts{"finance", 10}, Facts{nil, 10}, [2]string{Allow, Allow}, [2]string{Refuse, Refuse}},
}

// OutsideFacts changes records that rules read, and measures when both replicas
// follow. A fact that is missing or has the wrong type never lets anybody in.
func OutsideFacts(ctx context.Context) (steps []Step, err error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 5*time.Minute); err != nil {
		return nil, err
	}
	people := make([]*member, len(factCases))
	for i := range people {
		people[i] = newMember(fmt.Sprintf("fact-%d", i), Person{})
	}
	// The wiki needs no facts, so signing in there leaves none in the cache.
	if err := signInAll(ctx, k, people, "wiki"); err != nil {
		return nil, err
	}
	shareCookies(people, "wiki")
	set := func(which func(factCase) Facts, ledger ...any) error {
		var records []*databroker.Record
		add := func(typ, id, field string, v any) {
			r := record("example.com/"+typ, id, map[string]any{"id": id, field: v})
			if v == nil {
				r.DeletedAt = timestamppb.Now()
			}
			records = append(records, r)
		}
		for i, c := range factCases {
			f := which(c)
			add("staff", people[i].user.ID, "department", f.Department)
			add("risk", people[i].user.ID, "score", f.Risk)
		}
		add("apps", "ledger.localhost.pomerium.io", "departments", ledger)
		// a word that contains every department is not a list of them
		add("apps", "archive.localhost.pomerium.io", "departments", "finance audit sales legal")
		return put(ctx, records...)
	}

	if err := set(func(c factCase) Facts { return c.before }, "finance", "audit"); err != nil {
		return nil, err
	}
	took, err := settle(ctx, people, func(c factCase) [2]string { return c.was }, nil, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("before the change: %w", err)
	}
	steps = append(steps, Step{Name: "everybody starts right", Took: slices.Max(took)})
	if err := set(func(c factCase) Facts { return c.after }, "finance", "sales"); err != nil {
		return steps, err
	}
	took, err = settle(ctx, people, func(c factCase) [2]string { return c.is }, func(c factCase) [2]string { return c.was }, factDeadline)
	for i, c := range factCases {
		steps = append(steps, Step{Name: c.name, Took: took[i]})
	}
	return steps, err
}

// GroupNames checks rules on the names of groups against directory records that
// are complete, incomplete and absent.
func GroupNames(ctx context.Context, s Scenario) error {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 5*time.Minute); err != nil {
		return err
	}
	var members []*member
	for name, spec := range s.People {
		members = append(members, newMember(name, spec))
	}
	if err := signInAll(ctx, k, members, "wiki"); err != nil {
		return err
	}
	shareCookies(members, "wiki")
	records := []*databroker.Record{
		record(directory.GroupRecordType, "g-engineering", map[string]any{"id": "g-engineering", "name": "engineering"}),
		record(directory.GroupRecordType, "g-contractors", map[string]any{"id": "g-contractors", "name": "contractors"}),
	}
	for _, m := range members {
		if m.spec.Directory != nil {
			records = append(records, record(directory.UserRecordType, m.user.ID, map[string]any{"id": m.user.ID, "group_ids": m.spec.Directory}))
		}
	}
	if err := put(ctx, records...); err != nil {
		return err
	}
	for start := time.Now(); ; time.Sleep(500 * time.Millisecond) {
		var wrong []string
		for _, m := range members {
			for app := range m.spec.Before {
				for replica := range replicas {
					if r := m.stream(app, replica).once(ctx); r.Answer != r.Want {
						wrong = append(wrong, fmt.Sprintf("%s got %q from %s on %s, want %q %s", m.name, r.Answer, app, replica, r.Want, r.Detail))
					}
				}
			}
		}
		if len(wrong) == 0 {
			return nil
		}
		if time.Since(start) > factDeadline {
			return errors.New(strings.Join(wrong, "; "))
		}
	}
}

// settle asks until every answer is right and has stayed right for two seconds.
// Until then an answer may only be the old one, and once right it must not
// change back. It returns when each person's answers became right.
func settle(ctx context.Context, people []*member, want, old func(factCase) [2]string, deadline time.Duration) ([]time.Duration, error) {
	start := time.Now()
	took, errs := make([]time.Duration, len(people)), make([]error, len(people))
	var wg sync.WaitGroup
	for i, p := range people {
		wg.Go(func() {
			c := factCases[i]
			is := want(c)
			answers := map[string]string{"ledger": is[0], "vault": is[1], "archive": closed, "wiki": Allow, "always": Allow, "never": Refuse}
			before := map[string]string{}
			if old != nil {
				was := old(c)
				before["ledger"], before["vault"] = was[0], was[1]
			}
			right := map[string]bool{}
			var since time.Time
			for since.IsZero() || time.Since(since) < 2*time.Second {
				all := true
				for app, wanted := range answers {
					for replica := range replicas {
						r := p.stream(app, replica).once(ctx)
						at, key := time.Since(start), app+" on "+replica
						matches := func(a string) bool {
							return a != "" && (r.Answer == a || a == closed && (r.Answer == Refuse || r.Status == 503))
						}
						switch {
						case matches(wanted):
							if !right[key] {
								right[key], took[i] = true, max(took[i], at)
							}
							continue
						case right[key] || at > deadline || old != nil && !matches(before[app]):
							errs[i] = fmt.Errorf("%s: %s answers %q (%d) after %s, want %q %s", c.name, key, r.Answer, r.Status, at.Round(time.Millisecond), wanted, r.Detail)
							return
						}
						all = false
					}
				}
				if all && since.IsZero() {
					since = time.Now()
				}
				time.Sleep(200 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	return took, errors.Join(errs...)
}
