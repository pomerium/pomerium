package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Identity is what the application learned about a person from the signed
// assertion.
type Identity struct {
	Subject string   `json:"sub"`
	Email   string   `json:"email"`
	Groups  []string `json:"groups"`
	Session string   `json:"sid"`
}

// A Record is one request the application received.
type Record struct {
	ID            string
	App           string
	Identity      Identity
	IdentityError string `json:",omitempty"`
}

// A Batch is what the application received since the last collection.
type Batch struct {
	Records []Record
	Lost    int
}

// Collect takes the records the application holds.
func Collect(ctx context.Context) (b Batch, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, recorderOrigin, nil)
	if err != nil {
		return b, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return b, err
	}
	defer res.Body.Close()
	return b, json.NewDecoder(res.Body).Decode(&b)
}

// A Ledger pairs every answer with what the application received.
type Ledger struct {
	mu       sync.Mutex
	owners   map[string]User
	granted  map[string]string
	refused  map[string]string
	unknown  map[string]bool
	received map[string]Record
	answers  map[string]int
	matched  int
	problems []string
	stop     func()
	// open is an application that needs no sign-in. It may be told nothing about
	// who is asking, but never something wrong.
	open string
	// mayOmitEmail accepts the right person without their email.
	mayOmitEmail bool
}

// ledger sees every request of this process.
var ledger = newLedger()

func newLedger() *Ledger {
	return &Ledger{
		owners: map[string]User{}, granted: map[string]string{}, refused: map[string]string{},
		unknown: map[string]bool{}, received: map[string]Record{}, answers: map[string]int{},
	}
}

func (l *Ledger) own(person string, u User) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.owners[person] = u
}

// Problemf reports a failed check.
func (l *Ledger) Problemf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.problemf(format, args...)
}

func (l *Ledger) problemf(format string, args ...any) {
	l.problems = append(l.problems, fmt.Sprintf(format, args...))
}

func (l *Ledger) answered(r *Result) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.answers[r.Answer]++
	who := r.Person + " at " + r.App
	_, received := l.received[r.ID]
	delete(l.received, r.ID)
	switch {
	case r.Answer == Allow:
		u, told := l.owners[r.Person], r.Identity
		switch {
		case told.Subject == u.ID && told.Email == u.Email:
		case told.Subject == u.ID && told.Email == "" && l.mayOmitEmail:
		case told.Subject == "" && told.Email == "" && r.App == l.open:
		default:
			l.problemf("WRONG IDENTITY: %s, who was told %+v", who, told)
		}
		if received {
			l.matched++
		} else {
			l.granted[r.ID] = who
		}
	case r.Answer == Unavailable && r.Status < 500 && r.Want == Allow:
		// The connection may have broken after the application answered. An error
		// that Pomerium wrote means that nobody got in.
		l.unknown[r.ID] = true
	default:
		if r.Answer == Unexpected {
			l.problemf("unexpected answer for %s on %s: %s", who, r.Replica, r.Detail)
		}
		if received {
			l.problemf("LEAK: %s got %q, but the application received the request", who, r.Answer)
		}
		l.refused[r.ID] = who
	}
}

func (l *Ledger) collect(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := Collect(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		l.problemf("collect records: %v", err)
	}
	if b.Lost > 0 {
		l.problemf("the application ran out of room and lost %d records", b.Lost)
	}
	for _, r := range b.Records {
		if r.ID == "" || l.unknown[r.ID] {
			continue
		}
		if who, ok := l.refused[r.ID]; ok {
			l.problemf("LEAK: %s did not get in, but the application received the request", who)
		} else if _, ok := l.granted[r.ID]; ok {
			delete(l.granted, r.ID)
			l.matched++
		} else {
			l.received[r.ID] = r
		}
	}
}

// Follow forgets what the application received so far, and collects its records
// until Close. The application forgets what it hands over, so a collection that
// has begun always finishes.
func Follow(ctx context.Context) {
	_, _ = Collect(ctx)
	following, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	ledger.stop = func() { cancel(); <-done }
	go func() {
		defer close(done)
		for sleep(following, 200*time.Millisecond) == nil {
			ledger.collect(context.WithoutCancel(ctx))
		}
	}()
}

// Close accounts for every request, prints the first problems and fails if there
// are any.
func Close(ctx context.Context) error {
	l := ledger
	l.stop()
	l.collect(context.WithoutCancel(ctx))
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, who := range l.granted {
		l.problemf("%s was granted, but no application recorded request %s", who, id)
	}
	for id, r := range l.received {
		l.problemf("%s received request %s, which no client saw answered", r.App, id)
	}
	fmt.Printf("requests: %v, %d matched to the application\n", l.answers, l.matched)
	for _, p := range l.problems[:min(len(l.problems), 20)] {
		fmt.Println("  PROBLEM:", p)
	}
	if n := len(l.problems); n > 0 {
		return fmt.Errorf("%d problems", n)
	}
	return nil
}
