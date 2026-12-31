package policy

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"
)

// A member is a person with their own connections to each replica.
type member struct {
	name       string
	spec       Person
	user       User
	jar        http.CookieJar
	transports map[string]*http.Transport
}

func newMember(name string, spec Person) *member {
	m := &member{name: name + "-" + RunID, spec: spec, jar: staticJar{}, transports: map[string]*http.Transport{}}
	for replica := range replicas {
		m.transports[replica] = Transport(replica)
	}
	return m
}

func (m *member) stream(app, replica string) *Stream {
	return &Stream{Person: m.name, App: app, Replica: replica, Want: m.spec.Before[app], Transport: m.transports[replica], Jar: m.jar}
}

// signInAll creates everyone who has no account yet and signs them in, half of
// them through each replica.
func signInAll(ctx context.Context, k *Keycloak, members []*member, apps ...string) error {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(12)
	for i, m := range members {
		if m.user.ID != "" || m.spec.SignedOut {
			continue
		}
		g.Go(func() (err error) {
			rt := m.transports[slices.Sorted(maps.Keys(replicas))[i%len(replicas)]]
			defer rt.CloseIdleConnections()
			if m.user, err = k.Create(ctx, m.name, m.spec.Groups); err != nil {
				return err
			}
			ledger.own(m.name, m.user)
			if m.jar, err = SignIn(ctx, rt, m.name, apps...); err != nil {
				return fmt.Errorf("sign in %s: %w", m.name, err)
			}
			return nil
		})
	}
	return g.Wait()
}

// shareCookies sends the session cookie of one application to all of them.
func shareCookies(members []*member, app string) {
	u, _ := url.Parse(Origin(app))
	for _, m := range members {
		jar := staticJar{}
		for _, c := range m.jar.Cookies(u) {
			jar[c.Name] = c.Value
		}
		m.jar = jar
	}
}

// ready waits until both replicas have loaded an application's route, which
// must ask a stranger to sign in.
func ready(ctx context.Context, app string) error {
	stranger := newMember("stranger", Person{})
	for replica, rt := range stranger.transports {
		defer rt.CloseIdleConnections()
		for end := time.Now().Add(5 * time.Minute); ; time.Sleep(10 * time.Millisecond) {
			r := stranger.stream(app, replica).once(ctx)
			if r.Answer == SignInAgain {
				break
			}
			if time.Now().After(end) || ctx.Err() != nil {
				return fmt.Errorf("replica %s never loaded %s: %s %s", replica, app, r.Answer, r.Detail)
			}
		}
	}
	return nil
}
