// Command recorder is the application behind every route. It verifies the
// identity Pomerium signed, answers with what it received, and keeps a record
// of each request until the test collects it.
package main

import (
	"crypto/tls"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	policy "github.com/pomerium/pomerium/internal/acceptance/suites/policy"
)

const maxHeld = 1 << 20

type recorder struct {
	dropEvery int
	keys      func() *jose.JSONWebKeySet

	mu   sync.Mutex
	seq  int
	held []policy.Record
	lost int
}

func main() {
	r := &recorder{keys: sync.OnceValue(fetchKeys)}
	r.dropEvery, _ = strconv.Atoi(os.Getenv("DROP_EVERY"))

	go func() { log.Fatal(http.ListenAndServe(":9100", http.HandlerFunc(r.collect))) }()
	log.Fatal(http.ListenAndServe(":9000", http.HandlerFunc(r.serve)))
}

// fetchKeys asks until Pomerium answers.
func fetchKeys() *jose.JSONWebKeySet {
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: policy.CA}}}
	for ; ; time.Sleep(100 * time.Millisecond) {
		res, err := client.Get("https://app.localhost.pomerium.io:8443/.well-known/pomerium/jwks.json")
		if err != nil {
			continue
		}
		ks := new(jose.JSONWebKeySet)
		err = json.NewDecoder(res.Body).Decode(ks)
		res.Body.Close()
		if err == nil && len(ks.Keys) > 0 {
			return ks
		}
	}
}

func (r *recorder) identity(req *http.Request) (id policy.Identity, err error) {
	token, err := jwt.ParseSigned(req.Header.Get("X-Pomerium-Jwt-Assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return id, err
	}
	var std jwt.Claims
	if err := token.Claims(r.keys(), &std, &id); err != nil {
		return id, err
	}
	host, _, err := net.SplitHostPort(req.Header.Get("X-Forwarded-Host"))
	if err != nil {
		host = req.Header.Get("X-Forwarded-Host")
	}
	return id, std.Validate(jwt.Expected{Issuer: host, AnyAudience: jwt.Audience{host}, Time: time.Now()})
}

func (r *recorder) serve(w http.ResponseWriter, req *http.Request) {
	rec := policy.Record{
		ID:  req.Header.Get(policy.HeaderID),
		App: req.Header.Get(policy.HeaderApp),
	}
	id, err := r.identity(req)
	if err != nil {
		rec.IdentityError = err.Error()
	} else {
		rec.Identity = id
	}

	r.mu.Lock()
	r.seq++
	switch {
	case r.dropEvery > 0 && r.seq%r.dropEvery == 0:
	case len(r.held) == maxHeld:
		r.lost++
	default:
		r.held = append(r.held, rec)
	}
	r.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rec)
}

// collect hands over everything held so far and forgets it.
func (r *recorder) collect(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	batch := policy.Batch{Records: r.held, Lost: r.lost}
	r.held, r.lost = nil, 0
	r.mu.Unlock()
	_ = json.NewEncoder(w).Encode(batch)
}
