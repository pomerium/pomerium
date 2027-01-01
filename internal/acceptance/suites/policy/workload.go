package policy

import "fmt"

const workloadGroups = 10

// A Workload is a generated deployment: many people, many applications, and an
// expected answer for every pair.
type Workload struct {
	People int
	Routes int
	// Rules is how many different rules the applications share.
	Rules int
}

func group(i int) string { return fmt.Sprintf("team-%d", i%workloadGroups) }

// AppName names application i.
func (w Workload) AppName(i int) string { return fmt.Sprintf("app-%05d", i) }

// Groups lists the groups of person i: every team but one.
func (w Workload) Groups(i int) []string {
	var gs []string
	for g := range workloadGroups {
		if g != i%workloadGroups {
			gs = append(gs, group(g))
		}
	}
	return gs
}

// appsEach is how many applications one person uses.
const appsEach = 5

// Uses lists the applications of person i. One of the five refuses them.
func (w Workload) Uses(i int) []int {
	apps := make([]int, appsEach)
	for k := range apps {
		apps[k] = (i + k*(w.Routes/appsEach+1)) % w.Routes
	}
	return apps
}

// Answer is what person i should get from application j.
func (w Workload) Answer(i, j int) string {
	if j%w.Rules%workloadGroups == i%workloadGroups {
		return Refuse
	}
	return Allow
}

// Scenario builds the applications. Each rule needs a team and a domain, and
// blocks two people by address.
func (w Workload) Scenario() Scenario {
	s := Scenario{Name: fmt.Sprintf("load-%d-%d-%d", w.People, w.Routes, w.Rules), Apps: map[string]App{}}
	for j := range w.Routes {
		rule := j % w.Rules
		one, two := fmt.Sprintf("blocked-%d@example.com", rule), fmt.Sprintf("former-%d@example.com", rule)
		s.Apps[w.AppName(j)] = App{
			PPL: []any{
				map[string]any{"allow": map[string]any{"and": []any{
					map[string]any{"claim/groups": group(rule)},
					map[string]any{"domain": "example.com"},
				}}},
				map[string]any{"deny": map[string]any{"or": []any{
					map[string]any{"email": one},
					map[string]any{"email": two},
				}}},
			},
			CEL: []any{
				map[string]any{"allow": fmt.Sprintf(`%q in user.claim("groups") && user.domain == "example.com"`, group(rule))},
				map[string]any{"deny": fmt.Sprintf(`user.email == %q || user.email == %q`, one, two)},
			},
		}
	}
	return s
}
