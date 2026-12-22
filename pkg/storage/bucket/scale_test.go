package bucket

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

// counter counts the GCS JSON API calls that pass through it.
type counter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *counter) kind(r *http.Request) string {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(p, "/o"):
		return "list"
	case r.Method == http.MethodGet && (r.URL.Query().Get("alt") == "media" || !strings.HasPrefix(p, "/storage/")):
		return "read"
	case r.Method == http.MethodGet:
		return "metadata"
	case r.Method == http.MethodPost || r.Method == http.MethodPut:
		return "write"
	case r.Method == http.MethodDelete:
		return "delete"
	}
	return r.Method
}

func (c *counter) reset() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.n
	c.n = map[string]int{}
	return n
}

func TestScaleGCSEmulator(t *testing.T) {
	if os.Getenv("BUCKET_SCALE") == "" {
		t.Skip("set BUCKET_SCALE=1000,10000 to measure")
	}
	ctx := t.Context()
	container, err := testcontainers.Run(ctx, "gcr.io/cloud-devrel-public-resources/storage-testbench:v0.67.0",
		testcontainers.WithExposedPorts("9000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/").WithPort("9000/tcp")))
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	endpoint, err := container.PortEndpoint(ctx, "9000/tcp", "")
	require.NoError(t, err)
	target, _ := url.Parse("http://" + endpoint)
	c := &counter{n: map[string]int{}}
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.n[c.kind(r)]++
		c.mu.Unlock()
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", strings.TrimPrefix(srv.URL, "http://"))
	key := cryptutil.NewKey()

	for _, s := range strings.Split(os.Getenv("BUCKET_SCALE"), ",") {
		n, err := strconv.Atoi(s)
		require.NoError(t, err)
		func() {
			name := fmt.Sprintf("scale-%d", n)
			res, err := http.Post(srv.URL+"/storage/v1/b?project=test", "application/json", strings.NewReader(`{"name":"`+name+`"}`))
			require.NoError(t, err)
			res.Body.Close()
			open := func() *Backend {
				b, err := Open(ctx, noop.NewTracerProvider(), "gs://"+name+"?access_id=-", key, WithPollInterval(time.Hour))
				require.NoError(t, err)
				return b
			}
			report := func(what string, d time.Duration, calls map[string]int) {
				t.Logf("n=%d %-38s %10s  calls %v", n, what, d.Round(time.Millisecond), calls)
			}

			writer := open()
			defer func() { _ = writer.Close() }()
			c.reset()
			start := time.Now()
			parallel(n, 32, func(i int) { put(ctx, t, writer, i) })
			report("seed (32 writers)", time.Since(start), c.reset())

			start = time.Now()
			require.NoError(t, writer.WriteSnapshot(ctx))
			report("write snapshot (lease holder)", time.Since(start), c.reset())
			if attrs, aerr := writer.objects.bucket.Attributes(ctx, snapshotKey); aerr == nil {
				t.Logf("n=%d snapshot object size: %.2f MiB (%d bytes)", n, float64(attrs.Size)/(1<<20), attrs.Size)
			}

			var before runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			start = time.Now()
			reader := open()
			defer func() { _ = reader.Close() }()
			report("cold start (post-burst)", time.Since(start), c.reset())
			var after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&after)
			t.Logf("n=%d heap growth of one replica: %d MiB", n, (int64(after.HeapAlloc)-int64(before.HeapAlloc))>>20)

			start = time.Now()
			require.NoError(t, reader.poll(ctx))
			report("poll, nothing changed (post-burst)", time.Since(start), c.reset())

			changed := max(n/100, 1)
			parallel(changed, 32, func(i int) { put(ctx, t, writer, i) })
			c.reset()
			start = time.Now()
			require.NoError(t, reader.poll(ctx))
			report(fmt.Sprintf("poll, %d changed", changed), time.Since(start), c.reset())

			workload(ctx, t, n, writer, reader, c)

			// Steady-state poll right after 15s workload at the workload write rate.
			c.reset()
			start = time.Now()
			require.NoError(t, reader.poll(ctx))
			report("poll, steady-state after 15s workload", time.Since(start), c.reset())

			// Refresh snapshot once, then wait longer than markerLagWindow (30s)
			// with zero writes to measure idle poll and cold start after the lag window.
			require.NoError(t, writer.WriteSnapshot(ctx))
			time.Sleep(markerLagWindow + time.Second)

			c.reset()
			start = time.Now()
			require.NoError(t, reader.poll(ctx))
			report("poll, nothing changed (after 30s lag)", time.Since(start), c.reset())

			c.reset()
			start = time.Now()
			coldAfterLag := open()
			report("cold start (after 30s lag)", time.Since(start), c.reset())
			_ = coldAfterLag.Close()
		}()
	}
}

// workload runs sign-ins, renewals, reads and sign-outs on two replicas.
func workload(ctx context.Context, t *testing.T, n int, a, b *Backend, c *counter) {
	const workers, duration = 32, 15 * time.Second
	var mu sync.Mutex
	latency := map[string][]time.Duration{}
	var errs atomic.Int64
	next := atomic.Int64{}
	next.Store(int64(n))
	c.reset()
	deadline := time.Now().Add(duration)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			r := []*Backend{a, b}[w%2]
			for i := 0; time.Now().Before(deadline); i++ {
				var op string
				start := time.Now()
				var err error
				switch id := int(next.Load()) - 1 - (i*7919+w)%n; {
				case i%20 < 14:
					op = "authorize read (local)"
					_, err = r.Get(ctx, "session", strconv.Itoa(id))
				case i%20 < 18:
					op = "session renewal (put)"
					_, err = r.Put(ctx, []*databroker.Record{record(id)})
				case i%20 < 19:
					op = "sign-in (new session)"
					_, err = r.Put(ctx, []*databroker.Record{record(int(next.Add(1)))})
				default:
					op = "sign-out (delete)"
					rec := record(id)
					rec.DeletedAt = rec.ModifiedAt
					_, err = r.Put(ctx, []*databroker.Record{rec})
				}
				if err != nil && !strings.Contains(err.Error(), "not found") {
					errs.Add(1)
				}
				mu.Lock()
				latency[op] = append(latency[op], time.Since(start))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	calls := c.reset()
	for op, l := range latency {
		slices.Sort(l)
		t.Logf("n=%d workload %-24s %6d ops  %6.0f/s  p50 %8s  p99 %8s", n, op, len(l),
			float64(len(l))/duration.Seconds(), l[len(l)/2].Round(time.Microsecond), l[len(l)*99/100].Round(time.Microsecond))
	}
	authOps := len(latency["authorize read (local)"])
	bucketReadsPerAuth := 0.0
	hitRatio := 100.0
	if authOps > 0 {
		bucketReadsPerAuth = float64(calls["read"]) / float64(authOps)
		hitRatio = max(0, (1.0-bucketReadsPerAuth)*100.0)
	}
	t.Logf("n=%d authorize cache: hit_ratio=%.1f%% http_bucket_reads=%d bucket_reads_per_auth=%.4f",
		n, hitRatio, calls["read"], bucketReadsPerAuth)
	t.Logf("n=%d workload errors %d, calls %v", n, errs.Load(), calls)
}

func parallel(n, workers int, f func(int)) {
	var wg sync.WaitGroup
	next := atomic.Int64{}
	for range workers {
		wg.Go(func() {
			for i := int(next.Add(1)) - 1; i < n; i = int(next.Add(1)) - 1 {
				f(i)
			}
		})
	}
	wg.Wait()
}

// record is about the size of a real session: 1.5 KiB of data.
func record(i int) *databroker.Record {
	data := make([]byte, 1536)
	_, _ = rand.Read(data)
	return &databroker.Record{Type: "session", Id: strconv.Itoa(i), Data: must(anypb.New(wrapperspb.Bytes(data)))}
}

func put(ctx context.Context, t *testing.T, b *Backend, i int) {
	_, err := b.Put(ctx, []*databroker.Record{record(i)})
	require.NoError(t, err)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
