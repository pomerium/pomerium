package engine

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// Random policies are compared with every state that the client could reach by
// signing in, registering a device or getting approval, while one source is down.
//
//   - Access is granted only if it is right whatever the unknown facts are.
//   - The client is asked whenever that could lead to access.
//   - It is not asked for nothing if each rule checks a single fact.
//   - It does not matter how the rules are divided over policies.
func TestPromptsAgainstEveryOutcome(t *testing.T) {
	t.Parallel()

	const count = 1500
	rnd := rand.New(rand.NewPCG(1, 2))
	request := func(sessionID string, ssh, approved bool) Request {
		req := Request{SessionID: sessionID, HTTP: HTTP{IP: "10.1.2.3", Method: "GET"}}
		if ssh {
			req.SSH = SSH{Username: "alice", AccessRequestApproved: approved}
		}
		return req
	}

	// every user, group and device that the client could have after the prompts
	reachable := map[string][]world{}
	for _, account := range []*user.User{
		{Id: "u", Email: "alice@example.com"},
		{Id: "v", Email: "alice@example.com"},
		{Id: "u", Email: "other@example.com"},
		{Id: "v", Email: "other@example.com"},
	} {
		userID := account.Id
		for _, groups := range [][]any{{"release"}, {"other"}} {
			for _, approvedBy := range []string{"", "admin"} {
				w := testWorld(t).
					with("example.com/tor", "10.1.2.3", nil).
					with(recordTypeSession, "s", &session.Session{Id: "s", UserId: userID, DeviceCredentials: []*session.Session_DeviceCredential{
						{TypeId: "any", Credential: &session.Session_DeviceCredential_Id{Id: "c"}},
					}}).
					with(recordTypeUser, userID, account).
					with(directory.UserRecordType, userID, object(t, map[string]any{"group_ids": groups})).
					with(recordTypeEnrollment, "e", &device.Enrollment{Id: "e", ApprovedBy: approvedBy})
				reachable[""] = append(reachable[""], w)
				if account.Email == "alice@example.com" && userID == "u" && groups[0] == "release" {
					reachable["bare"] = append(reachable["bare"], w)
				}
			}
		}
	}

	// Each fact is used once, because the check does not relate two uses of it.
	var facts []string
	next := func() (fact string) { fact, facts = facts[0], facts[1:]; return "(" + fact + ")" }
	var build func(depth int) string
	single := true // each rule checks one fact
	build = func(depth int) string {
		if depth == 0 || len(facts) < 7 {
			return next()
		}
		single = false
		switch op := rnd.IntN(12); op {
		case 0:
			return "!" + build(depth-1)
		case 1:
			return fmt.Sprintf("(%s ? %s : %s)", next(), next(), next())
		case 2, 3:
			return fmt.Sprintf("(%s %s %s)", build(depth-1), []string{"==", "!="}[op-2], next())
		case 4:
			return fmt.Sprintf("[%s, %s].%s(x, x)", next(), next(), []string{"all", "exists"}[rnd.IntN(2)])
		case 5:
			return fmt.Sprintf("(%s in [%s, %s])", next(), next(), next())
		case 6:
			return fmt.Sprintf(`{"a": %s, "b": %s}["b"]`, next(), next())
		case 7:
			return fmt.Sprintf("(%s ? %s : %s)", next(), next(), []string{"true", "false"}[rnd.IntN(2)])
		default:
			return fmt.Sprintf("(%s %s %s)", build(depth-1), []string{"&&", "||"}[op%2], build(depth-1))
		}
	}
	shuffle := func() {
		facts = []string{
			`has(data.tor)`, `user.id == "u"`, `user.authenticated`, `"release" in user.groups.ids`, `device.registered`, `device.approved`,
			`ssh.access_approved`, `http.method == "GET"`, `http.method == "POST"`, `int(http.header("X-Level")) > 3`,
		}
		rnd.Shuffle(len(facts), func(i, j int) { facts[i], facts[j] = facts[j], facts[i] })
	}
	oneWay := []string{"(user.authenticated)", "(device.registered)", "(device.approved)", "(ssh.access_approved)"} // asking makes a deny true
	policies := func(depth int) [][]string {
		single = true
		shuffle()
		expr := build(3 * depth)
		single = single && !slices.Contains(oneWay, expr)
		out := [][]string{{"allow: '" + expr + "'"}, {"allow: 'true'", "deny: '" + expr + "'"}}
		shuffle()
		rules := []string{"allow: '" + build(depth) + "'"}
		for range 1 + rnd.IntN(3) {
			if len(facts) < 7 {
				break
			}
			action, expr := []string{"allow", "deny"}[rnd.IntN(2)], build(depth)
			rules = append(rules, action+": '"+expr+"'")
			single = single && (action == "allow" || !slices.Contains(oneWay, expr))
		}
		rnd.Shuffle(len(rules), func(i, j int) { rules[i], rules[j] = rules[j], rules[i] })
		return append(out, rules)
	}

	asked, refused, granted := 0, 0, 0
	for range count {
		ssh := rnd.IntN(2) == 0
		for _, rules := range policies(rnd.IntN(2)) {
			source := "- " + strings.Join(rules, "\n- ")
			together := mustCompile(t, source)
			var parts []string
			for rest := rules; len(rest) > 0; {
				n := 1 + rnd.IntN(len(rest))
				parts, rest = append(parts, "- "+strings.Join(rest[:n], "\n- ")), rest[n:]
			}
			apart := mustCompile(t, parts...)
			for sessionID, worlds := range reachable {
				decide := func(w world, req Request) *Decision {
					req.Now = testNow
					d := together.Evaluate(NewFacts(t.Context(), &req, w.lookup))
					same := apart.Evaluate(NewFacts(t.Context(), &req, w.lookup))
					require.Equal(t, describe(d), describe(same), "one policy or several: %s", source)
					require.Equal(t, d.Allow, same.Allow, "one policy or several: %s", source)
					require.Equal(t, d.Deny, same.Deny, "one policy or several: %s", source)
					return d
				}
				now := decide(worlds[0], request(sessionID, ssh, false))
				if now.Allowed() {
					for _, w := range worlds {
						for _, listed := range []bool{true, false} {
							w := w.without("example.com/tor", "10.1.2.3")
							if listed {
								w = w.with("example.com/tor", "10.1.2.3", object(t, map[string]any{}))
							}
							require.True(t, decide(w, request("s", ssh, true)).Allowed(), "granted too early: %s", source)
						}
					}
					granted++
					continue
				}
				helps := slices.ContainsFunc(worlds, func(w world) bool { return decide(w, request("s", ssh, true)).Allowed() })
				reasons := now.Allow.Reasons.Union(now.Deny.Reasons)
				asks := slices.Contains([]Answer{AnswerSignIn, AnswerDevice, AnswerApproval}, now.Answer())
				if asks && !single {
					continue
				}
				if !assert.Equal(t, helps, asks, "session %q: %s: %v", sessionID, source, reasons.Strings()) {
					return
				}
				if asks {
					asked++
				} else {
					refused++
				}
			}
		}
	}
	t.Logf("asked %d times, refused %d times, granted %d times", asked, refused, granted)
	assert.Greater(t, min(asked, refused, granted), count/8)
}
