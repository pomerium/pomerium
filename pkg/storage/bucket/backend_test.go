package bucket_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.opentelemetry.io/otel/trace/noop"
	"gocloud.dev/blob"
	"gocloud.dev/blob/memblob"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/storage/blob/providers"
	"github.com/pomerium/pomerium/pkg/storage/bucket"
	"github.com/pomerium/pomerium/pkg/storage/file"
	"github.com/pomerium/pomerium/pkg/storage/storagetest"
)

var sharedKey = cryptutil.NewKey()

// replica opens a backend on a bucket that other replicas share. The bucket is
// closed by the first replica to close, so tests close replicas only at cleanup.
func replica(t *testing.T, b *blob.Bucket, opts ...bucket.Option) *bucket.Backend {
	t.Helper()
	backend, err := bucket.New(t.Context(), noop.NewTracerProvider(), b, sharedKey, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	return backend
}

func TestBackend(t *testing.T) {
	t.Parallel()
	storagetest.TestBackend(t, replica(t, memblob.OpenBucket(nil)))
}

func TestIndexing(t *testing.T) {
	t.Parallel()
	storagetest.TestIndexing(t, replica(t, memblob.OpenBucket(nil)))
}

func TestFilter(t *testing.T) {
	t.Parallel()
	storagetest.TestFilter(t, replica(t, memblob.OpenBucket(nil)))
}

func TestSyncOldRecords(t *testing.T) {
	t.Parallel()
	storagetest.TestSyncOldRecords(t, replica(t, memblob.OpenBucket(nil)))
}

func TestClear(t *testing.T) {
	t.Parallel()
	storagetest.TestClear(t, replica(t, memblob.OpenBucket(nil)))
}

func record(id, value string) *databroker.Record {
	return &databroker.Record{Type: "example", Id: id, Data: protoutil.NewAnyString(value)}
}

func value(t *testing.T, r *databroker.Record) string {
	t.Helper()
	var s wrapperspb.StringValue
	require.NoError(t, r.GetData().UnmarshalTo(&s))
	return s.GetValue()
}

func TestReplicas(t *testing.T) {
	t.Parallel()
	shared := memblob.OpenBucket(nil)
	testReplicas(t, shared, func(*testing.T) *blob.Bucket { return shared })
}

func TestGoogleCloudStorageEmulator(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a container")
	}
	t.Setenv("STORAGE_EMULATOR_HOST", startGCSEmulator(t, "replicas"))
	open := func(t *testing.T) *blob.Bucket {
		b, err := providers.OpenBucket(t.Context(), "gs://replicas?access_id=-")
		require.NoError(t, err)
		return b
	}
	testReplicas(t, open(t), open)
}

func TestS3Compatible(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a container")
	}
	uri := startS3Bucket(t, "replicas")
	open := func(t *testing.T) *blob.Bucket {
		b, err := providers.OpenBucket(t.Context(), uri)
		require.NoError(t, err)
		return b
	}
	testReplicas(t, open(t), open)
}

// testReplicas runs two replicas on one bucket. inspect reads the raw objects.
func testReplicas(t *testing.T, inspect *blob.Bucket, open func(*testing.T) *blob.Bucket) {
	ctx := t.Context()
	outer, shared := t, inspect
	a := replica(t, open(t), bucket.WithPollInterval(50*time.Millisecond))
	_, err := a.Put(ctx, []*databroker.Record{record("before", "1")})
	require.NoError(t, err)

	b := replica(t, open(t), bucket.WithPollInterval(time.Hour))
	got, err := b.Get(ctx, "example", "before")
	require.NoError(t, err, "a new replica loads existing records")
	assert.Equal(t, "1", value(t, got))

	t.Run("read through before the next poll", func(t *testing.T) {
		_, err := a.Put(ctx, []*databroker.Record{record("new", "1")})
		require.NoError(t, err)
		got, err := b.Get(ctx, "example", "new")
		require.NoError(t, err)
		assert.Equal(t, "1", value(t, got))
	})

	t.Run("changes and deletes reach other replicas by polling", func(t *testing.T) {
		_, err := b.Put(ctx, []*databroker.Record{record("before", "2")})
		require.NoError(t, err)
		deleted := record("new", "")
		deleted.DeletedAt = timestamppb.Now()
		_, err = b.Put(ctx, []*databroker.Record{deleted})
		require.NoError(t, err)
		assert.EventuallyWithT(t, func(c *assert.CollectT) {
			got, err := a.Get(ctx, "example", "before")
			if assert.NoError(c, err) {
				assert.Equal(c, "2", value(t, got))
			}
			_, err = a.Get(ctx, "example", "new")
			assert.True(c, storage.IsNotFound(err))
		}, 5*time.Second, 10*time.Millisecond)
	})

	t.Run("a conditional put fails after a change on another replica", func(t *testing.T) {
		_, err := a.Put(ctx, []*databroker.Record{record("cas", "1")})
		require.NoError(t, err)
		onB, err := b.Get(ctx, "example", "cas")
		require.NoError(t, err)

		_, err = a.Put(ctx, []*databroker.Record{record("cas", "2")})
		require.NoError(t, err)

		stale := record("cas", "from b")
		stale.Version = onB.GetVersion()
		_, err = b.Put(ctx, []*databroker.Record{stale}, storage.WithIfMatchVersion())
		assert.True(t, databroker.IsRecordVersionMismatch(err), "got %v", err)
		got, err := b.Get(ctx, "example", "cas")
		require.NoError(t, err)
		assert.Equal(t, "2", value(t, got), "the losing replica now has the winning value")
	})

	t.Run("one replica holds a lease", func(t *testing.T) {
		ok, err := a.Lease(ctx, "leader", "a", time.Minute, nil)
		require.NoError(t, err)
		assert.True(t, ok)
		ok, err = b.Lease(ctx, "leader", "b", time.Minute, nil)
		require.NoError(t, err)
		assert.False(t, ok)
		ok, err = a.Lease(ctx, "leader", "a", -1, nil)
		require.NoError(t, err)
		assert.True(t, ok, "release")
		ok, err = b.Lease(ctx, "leader", "b", time.Minute, nil)
		require.NoError(t, err)
		assert.True(t, ok, "acquire after release")
	})

	t.Run("concurrent lease attempts have one winner", func(t *testing.T) {
		replicas := []*bucket.Backend{a, b, replica(outer, open(outer)), replica(outer, open(outer))}
		for round := range 20 {
			name := fmt.Sprintf("race-%d", round)
			// every replica takes the lease first so the race is between renewals
			// of an expired lease, which depend on the provider's precondition
			_, err := a.Lease(ctx, name, "seed", time.Nanosecond, nil)
			require.NoError(t, err)
			time.Sleep(time.Millisecond)
			var wg sync.WaitGroup
			var winners atomic.Int32
			for i, r := range replicas {
				wg.Go(func() {
					ok, err := r.Lease(ctx, name, fmt.Sprint(i), time.Minute, nil)
					assert.NoError(t, err)
					if ok {
						winners.Add(1)
					}
				})
			}
			wg.Wait()
			assert.Equal(t, int32(1), winners.Load(), "round %d", round)
		}
	})

	t.Run("objects are encrypted", func(t *testing.T) {
		_, err := a.Put(ctx, []*databroker.Record{record("secret", "plaintext-marker")})
		require.NoError(t, err)
		it := shared.List(nil)
		for {
			obj, err := it.Next(ctx)
			if errors.Is(err, io.EOF) {
				break
			}
			require.NoError(t, err)
			data, err := shared.ReadAll(ctx, obj.Key)
			require.NoError(t, err)
			assert.NotContains(t, string(data), "plaintext-marker")
		}

		otherKey, err := bucket.New(ctx, noop.NewTracerProvider(), open(outer), cryptutil.NewKey())
		require.NoError(t, err, "objects under another key do not stop a replica")
		outer.Cleanup(func() { _ = otherKey.Close() })
		_, err = otherKey.Get(ctx, "example", "secret")
		assert.True(t, storage.IsNotFound(err))
	})
}

// startGCSEmulator starts the Google Cloud Storage test bench with one bucket
// and returns its address.
func startGCSEmulator(t *testing.T, name string) string {
	container, err := testcontainers.Run(t.Context(), "gcr.io/cloud-devrel-public-resources/storage-testbench:v0.67.0",
		testcontainers.WithExposedPorts("9000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/").WithPort("9000/tcp")))
	testcontainers.CleanupContainer(t, container)
	require.NoError(t, err)
	endpoint, err := container.PortEndpoint(t.Context(), "9000/tcp", "")
	require.NoError(t, err)
	res, err := http.Post("http://"+endpoint+"/storage/v1/b?project=test", "application/json",
		strings.NewReader(`{"name":"`+name+`"}`))
	require.NoError(t, err)
	res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)
	return endpoint
}

// startS3Bucket starts an S3-compatible server with one bucket and returns its
// URI.
func startS3Bucket(t *testing.T, name string) string {
	endpoint, accessKey, secretKey := testutil.StartS3CompatContainer(t)
	client, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(accessKey, secretKey, "")})
	require.NoError(t, err)
	require.NoError(t, client.MakeBucket(t.Context(), name, minio.MakeBucketOptions{}))
	t.Setenv("AWS_ACCESS_KEY_ID", accessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", secretKey)
	t.Setenv("AWS_REGION", "us-east-1")
	return "s3://" + name + "?endpoint=http://" + endpoint + "&use_path_style=true&disable_https=true"
}

func TestImport(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	old := file.New(noop.NewTracerProvider(), "memory://")
	t.Cleanup(func() { _ = old.Close() })
	_, err := old.Put(ctx, []*databroker.Record{record("1", "a"), record("2", "b")})
	require.NoError(t, err)

	shared := memblob.OpenBucket(nil)
	n, err := bucket.Import(ctx, old, replica(t, shared))
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	got, err := replica(t, shared).Get(ctx, "example", "2")
	require.NoError(t, err)
	assert.Equal(t, "b", value(t, got))

	_, err = bucket.Import(ctx, old, replica(t, shared))
	assert.ErrorContains(t, err, "already holds records")
}

func TestSnapshotColdStartAndTrailingMarkers(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	shared := memblob.OpenBucket(nil)

	writer := replica(t, shared, bucket.WithPollInterval(time.Hour))
	for i := range 20 {
		_, err := writer.Put(ctx, []*databroker.Record{record(fmt.Sprintf("k%d", i), fmt.Sprintf("v%d", i))})
		require.NoError(t, err)
	}
	require.NoError(t, writer.WriteSnapshot(ctx))

	// Write an update and a new record AFTER the snapshot.
	_, err := writer.Put(ctx, []*databroker.Record{record("k0", "v0-updated"), record("k20", "v20")})
	require.NoError(t, err)

	// Cold replica must boot from snapshot and replay trailing markers.
	cold := replica(t, shared, bucket.WithPollInterval(time.Hour))
	got0, err := cold.Get(ctx, "example", "k0")
	require.NoError(t, err)
	assert.Equal(t, "v0-updated", value(t, got0))
	got19, err := cold.Get(ctx, "example", "k19")
	require.NoError(t, err)
	assert.Equal(t, "v19", value(t, got19))
	got20, err := cold.Get(ctx, "example", "k20")
	require.NoError(t, err)
	assert.Equal(t, "v20", value(t, got20))
}

func TestPrefixedBucketIncrementalPoll(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a container")
	}
	endpoint := startGCSEmulator(t, "prefixed")
	target, err := url.Parse("http://" + endpoint)
	require.NoError(t, err)

	var mu sync.Mutex
	var startOffsets []string
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if so := r.URL.Query().Get("startOffset"); so != "" {
			mu.Lock()
			startOffsets = append(startOffsets, so)
			mu.Unlock()
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", strings.TrimPrefix(srv.URL, "http://"))

	for _, prefix := range []string{"a/", "z/"} {
		t.Run("gcs_prefix="+prefix, func(t *testing.T) {
			mu.Lock()
			startOffsets = nil
			mu.Unlock()

			ctx := t.Context()
			uri := "gs://prefixed?access_id=-&prefix=" + url.QueryEscape(prefix)
			writer, err := bucket.Open(ctx, noop.NewTracerProvider(), uri, sharedKey,
				bucket.WithPollInterval(time.Hour),
				bucket.WithFullSyncInterval(time.Hour))
			require.NoError(t, err)
			t.Cleanup(func() { _ = writer.Close() })

			_, err = writer.Put(ctx, []*databroker.Record{record("s1", "live")})
			require.NoError(t, err)

			// Disable periodic full sync so only incremental change-marker polls can deliver updates.
			peer, err := bucket.Open(ctx, noop.NewTracerProvider(), uri, sharedKey,
				bucket.WithPollInterval(50*time.Millisecond),
				bucket.WithFullSyncInterval(time.Hour))
			require.NoError(t, err)
			t.Cleanup(func() { _ = peer.Close() })

			got, err := peer.Get(ctx, "example", "s1")
			require.NoError(t, err)
			assert.Equal(t, "live", value(t, got))

			// Delete s1 on writer; peer must observe the delete on its incremental poll.
			del := record("s1", "")
			del.DeletedAt = timestamppb.Now()
			_, err = writer.Put(ctx, []*databroker.Record{del})
			require.NoError(t, err)

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				_, gerr := peer.Get(ctx, "example", "s1")
				assert.True(c, storage.IsNotFound(gerr), "expected s1 deleted, got %v", gerr)
			}, 5*time.Second, 20*time.Millisecond)

			mu.Lock()
			seen := append([]string(nil), startOffsets...)
			mu.Unlock()
			require.NotEmpty(t, seen, "expected incremental list with startOffset")
			for _, so := range seen {
				assert.True(t, strings.HasPrefix(so, prefix+"changes/"),
					"startOffset %q must include bucket prefix %q", so, prefix)
			}
		})
	}
}

func TestPrefixedS3IncrementalPoll(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a container")
	}
	baseURI := startS3Bucket(t, "prefixed")
	for _, prefix := range []string{"a/", "z/"} {
		t.Run("s3_prefix="+prefix, func(t *testing.T) {
			ctx := t.Context()
			uri := baseURI + "&prefix=" + url.QueryEscape(prefix)
			writer, err := bucket.Open(ctx, noop.NewTracerProvider(), uri, sharedKey,
				bucket.WithPollInterval(time.Hour),
				bucket.WithFullSyncInterval(time.Hour))
			require.NoError(t, err)
			t.Cleanup(func() { _ = writer.Close() })

			_, err = writer.Put(ctx, []*databroker.Record{record("s1", "live")})
			require.NoError(t, err)

			peer, err := bucket.Open(ctx, noop.NewTracerProvider(), uri, sharedKey,
				bucket.WithPollInterval(50*time.Millisecond),
				bucket.WithFullSyncInterval(time.Hour))
			require.NoError(t, err)
			t.Cleanup(func() { _ = peer.Close() })

			got, err := peer.Get(ctx, "example", "s1")
			require.NoError(t, err)
			assert.Equal(t, "live", value(t, got))

			del := record("s1", "")
			del.DeletedAt = timestamppb.Now()
			_, err = writer.Put(ctx, []*databroker.Record{del})
			require.NoError(t, err)

			assert.EventuallyWithT(t, func(c *assert.CollectT) {
				_, gerr := peer.Get(ctx, "example", "s1")
				assert.True(c, storage.IsNotFound(gerr), "expected s1 deleted, got %v", gerr)
			}, 5*time.Second, 20*time.Millisecond)
		})
	}
}
