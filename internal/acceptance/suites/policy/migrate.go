package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
)

// A Step is one change to the running deployment.
type Step struct {
	Name     string
	Took     time.Duration
	Requests map[string]int
	// Turned counts people whom a released proxy refused although the rule lets
	// them in, by application and status.
	Turned map[string]int
}

type storedApp struct {
	rule, id string
	// newOnly rules were saved by the next version, and a released proxy may be
	// unable to run them.
	newOnly bool
	// mayRefuse is true while a change to or from newOnly spreads.
	mayRefuse bool
}

type migration struct {
	release, next string
	ctx           context.Context
	client        configpb.ConfigServiceClient
	members       []*member
	images        map[string]string
	wg            sync.WaitGroup

	mu   sync.Mutex
	apps map[string]*storedApp
	step *Step
	// old lists the replicas that ran the released version during this step.
	old map[string]bool
}

// deploy replaces the containers of the groups CORE, a and b in the given order.
func (m *migration) deploy(image string, groups ...string) error {
	services := map[string][]string{
		"CORE": {"databroker", "authenticate"}, "a": {"authorize-a", "proxy-a"}, "b": {"authorize-b", "proxy-b"},
	}
	for _, group := range groups {
		m.images[group] = image
		if image == m.release {
			m.mu.Lock()
			m.old[group] = true
			m.mu.Unlock()
		}
		var env []string
		for g, image := range m.images {
			env = append(env, "IMAGE_"+strings.ToUpper(g)+"="+image)
		}
		if err := docker(m.ctx, env, append([]string{"compose", "up", "-d", "--no-deps", "--wait"}, services[group]...)...); err != nil {
			return err
		}
	}
	return nil
}

// ask starts asking for an application.
func (m *migration) ask(name string, app *storedApp, want Answers) {
	m.mu.Lock()
	m.apps[name] = app
	m.mu.Unlock()
	for _, p := range m.members {
		who, _, _ := strings.Cut(p.name, "-")
		p.spec.Before[name] = want[who]
		for replica := range replicas {
			p.stream(name, replica).Start(m.ctx, &m.wg, 100*time.Millisecond, m.watch)
		}
	}
}

// add stores an application and starts asking for it.
func (m *migration) add(name, rule string, want Answers) error {
	id, err := store(m.ctx, m.client, name, rule)
	if err != nil {
		return fmt.Errorf("save %s: %w", name, err)
	}
	newOnly := m.images["CORE"] != m.release
	m.ask(name, &storedApp{rule: rule, id: id, newOnly: newOnly, mayRefuse: newOnly}, want)
	return nil
}

// saveAgain saves unchanged policies, as someone who edits them would. The
// databroker that is running decides whether a released proxy can run them.
func (m *migration) saveAgain(masked bool, names ...string) error {
	for _, name := range names {
		m.mu.Lock()
		app := m.apps[name]
		app.mayRefuse, app.newOnly = true, m.images["CORE"] != m.release
		m.mu.Unlock()
		if err := save(m.ctx, m.client, app.id, name, app.rule, masked); err != nil {
			return err
		}
	}
	return nil
}

// watch checks each answer as it arrives. Only a released proxy may refuse a
// rule that lets the person in, and only one it may be unable to run. There may
// also be no answer, because each replica stops before its replacement starts.
func (m *migration) watch(r *Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.step.Requests[r.Answer]++
	switch {
	case r.Answer == r.Want, r.Answer == Unavailable, r.Answer == NoRoute:
	case r.Answer == Refuse && m.apps[r.App].mayRefuse && m.old[r.Replica]:
		m.step.Turned[fmt.Sprintf("%s: %d", r.App, r.Status)]++
	default:
		ledger.Problemf("%s: %s got %q from %s on %s, want %q: %s", m.step.Name, r.Person, r.Answer, r.App, r.Replica, r.Want, r.Detail)
	}
}

// settle waits until both replicas give every answer the contract asks for.
func (m *migration) settle() error {
	var wrong []string
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		wrong = nil
		for _, p := range m.members {
			for name, app := range m.apps {
				for replica := range replicas {
					r := p.stream(name, replica).once(m.ctx)
					if r.Answer != r.Want && !(r.Answer == Refuse && app.newOnly && m.images[replica] == m.release) {
						wrong = append(wrong, fmt.Sprintf("%s %s on %s: %s, want %s %s", p.name, name, replica, r.Answer, r.Want, r.Detail))
					}
				}
			}
		}
		if len(wrong) == 0 {
			return nil
		}
	}
	return fmt.Errorf("never settled: %s", strings.Join(wrong, "; "))
}

// Migrate upgrades a deployment from the release it runs to the next version
// while people use it, in both orders, rolls it back, and checks every answer.
// With cel, policies in CEL are saved too, which the next version must have.
func Migrate(ctx context.Context, release, next string, cel bool) (steps []*Step, err error) {
	k := new(Keycloak)
	if err := k.Prepare(ctx, 15*time.Second); err != nil {
		return nil, err
	}
	cc, err := dialDatabroker(ctx)
	if err != nil {
		return nil, err
	}
	members := []*member{
		newMember("both", Person{Groups: []string{"engineering", "contractors"}, Before: Answers{}}),
		newMember("one", Person{Groups: []string{"contractors"}, Before: Answers{}}),
	}
	// Finance and reports are in the configuration file.
	if err := signInAll(ctx, k, members, "finance"); err != nil {
		return nil, err
	}
	shareCookies(members, "finance")
	ctx, stop := context.WithCancel(ctx)
	m := &migration{
		release: release, next: next, ctx: ctx, client: configpb.NewConfigServiceClient(cc), members: members,
		images: map[string]string{"CORE": release, "a": release, "b": release}, apps: map[string]*storedApp{},
	}
	defer func() { stop(); m.wg.Wait() }()

	const engineering = `allow: {or: [{claim/groups: engineering}]}`
	const blocked = `[{allow: {or: [{authenticated_user: true}]}}, {deny: {or: [{claim/groups: engineering}]}}]`
	engineers, notEngineers := Answers{"both": Allow, "one": Refuse}, Answers{"both": Refuse, "one": Allow}
	for _, step := range []struct {
		name   string
		change func() error
	}{
		{"released version", func() error {
			m.ask("reports", new(storedApp), engineers)
			m.ask("finance", new(storedApp), Answers{"both": Allow, "one": Allow})
			return errors.Join(
				m.add("stored", engineering, engineers),
				m.add("edited", engineering, engineers),
				m.add("blocked", blocked, notEngineers),
			)
		}},

		{"proxies first: B, beside the released databroker and A", func() error { return m.deploy(m.next, "b") }},
		{"proxies first: A", func() error { return m.deploy(m.next, "a") }},
		{"a policy is saved in between", func() error { return m.add("between", engineering, engineers) }},
		{"databroker last", func() error { return m.deploy(m.next, "CORE") }},
		{"policies are saved, and an old one is saved again", func() error {
			err := errors.Join(m.add("later", engineering, engineers), m.saveAgain(false, "edited"))
			if !cel {
				return err
			}
			mixed := `[{allow: {or: [{authenticated_user: true}]}}, {deny: 'user.domain == "x"'}]`
			if _, err := store(m.ctx, m.client, "mixed", mixed); err == nil || !strings.Contains(err.Error(), "PPL or CEL, not both") {
				return fmt.Errorf("a policy in both languages was not refused: %w", err)
			}
			return errors.Join(err, m.add("celapp", `[{allow: '"contractors" in user.claim("groups")'}, {deny: '"engineering" in user.claim("groups")'}]`, notEngineers))
		}},
		{"rollback, databroker first", func() error { return m.deploy(m.release, "CORE", "b", "a") }},
		{"the PPL policies are saved again after the rollback", func() error {
			if cel {
				app := m.apps["celapp"]
				if save(m.ctx, m.client, app.id, "celapp", app.rule, false) == nil {
					return errors.New("the released version saved a policy in CEL")
				}
				if err := storeRoute(m.ctx, m.client, "celroute", app.id); err != nil {
					return err
				}
				m.ask("celroute", &storedApp{id: app.id, newOnly: true, mayRefuse: true}, notEngineers)
			}
			return m.saveAgain(false, "later", "edited")
		}},

		{"databroker first, beside released proxies", func() error { return m.deploy(m.next, "CORE") }},
		{"a policy is saved again while the proxies are old", func() error { return m.saveAgain(true, "edited") }},
		{"proxies last: B", func() error { return m.deploy(m.next, "b") }},
		{"proxies last: A", func() error { return m.deploy(m.next, "a") }},
		{"rollback, proxies first", func() error { return m.deploy(m.release, "b", "a", "CORE") }},
		{"the CEL policy is written again in PPL", func() error {
			if !cel {
				return nil
			}
			m.mu.Lock()
			m.apps["celapp"].rule, m.apps["celroute"].rule = blocked, blocked
			m.mu.Unlock()
			return m.saveAgain(false, "celapp", "celroute")
		}},
	} {
		m.mu.Lock()
		m.step = &Step{Name: step.name, Requests: map[string]int{}, Turned: map[string]int{}}
		steps = append(steps, m.step)
		m.old = map[string]bool{"a": m.images["a"] == release, "b": m.images["b"] == release}
		for _, a := range m.apps {
			a.mayRefuse = a.newOnly
		}
		m.mu.Unlock()
		start := time.Now()
		err := step.change()
		if err == nil {
			err = m.settle()
		}
		if err != nil {
			return steps, fmt.Errorf("%s: %w", step.name, err)
		}
		m.mu.Lock()
		m.step.Took = time.Since(start)
		fmt.Printf("%-62s %5.1fs %v refused by a released proxy: %v\n", step.name, m.step.Took.Seconds(), m.step.Requests, m.step.Turned)
		m.mu.Unlock()
	}
	return steps, nil
}
