package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLedger(t *testing.T) {
	for _, tc := range []struct {
		name         string
		mayOmitEmail bool
		result       Result
		problems     int
	}{
		{"right", false, Result{Answer: Allow, Identity: Identity{Subject: "1", Email: "ann@example.com"}}, 0},
		{"someone else", true, Result{Answer: Allow, Identity: Identity{Subject: "2", Email: "bob@example.com"}}, 1},
		{"someone else without an email", true, Result{Answer: Allow, Identity: Identity{Subject: "2"}}, 1},
		{"nobody", true, Result{Answer: Allow}, 1},
		{"no email", false, Result{Answer: Allow, Identity: Identity{Subject: "1"}}, 1},
		{"no email in an outage", true, Result{Answer: Allow, Identity: Identity{Subject: "1"}}, 0},
		{"refused, but received", false, Result{Answer: Refuse}, 1},
		{"lost answer to someone allowed", false, Result{Answer: Unavailable, Want: Allow}, 0},
		{"error to someone allowed, but received", false, Result{Answer: Unavailable, Status: 503, Want: Allow}, 1},
		{"lost answer to someone barred", false, Result{Answer: Unavailable, Want: Refuse}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLedger()
			l.own("ann", User{ID: "1", Email: "ann@example.com"})
			l.mayOmitEmail = tc.mayOmitEmail
			tc.result.ID, tc.result.Person, tc.result.App = "r", "ann", "reports"
			l.received["r"] = Record{ID: "r"}
			l.answered(&tc.result)
			assert.Len(t, l.problems, tc.problems)
		})
	}
}
