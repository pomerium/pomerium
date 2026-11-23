//go:build linux

package sink

import (
	"bytes"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/pomerium/pomerium/internal/testutil"
	healthv2 "github.com/pomerium/pomerium/pkg/health/v2"
)

type fakeProgress func() time.Time

func (f fakeProgress) LastPoll() time.Time { return f() }

type fakeWriteCloser struct {
	mu sync.Mutex
	io.WriteCloser
	buf *bytes.Buffer
}

var _ io.WriteCloser = (*fakeWriteCloser)(nil)

func (f *fakeWriteCloser) Write(p []byte) (n int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.buf.Write(p)
}

func (f *fakeWriteCloser) read() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.buf.Bytes()
}

func (f *fakeWriteCloser) Close() error {
	return nil
}

func connMessages(in ...string) []byte {
	b := []byte{}
	for _, s := range in {
		b = append(b, []byte(s)...)
	}
	return b
}

func TestSystemdNotifications(t *testing.T) {
	t.Parallel()

	a := healthv2.EvalStatus{
		Service:     healthv2.ServiceProxy,
		Component:   "a",
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condOK(),
	}

	wc := &fakeWriteCloser{
		buf: bytes.NewBuffer([]byte{}),
	}
	sink := NewSystemd(wc, fakeProgress(time.Now), SystemdOptions{WatchdogInterval: time.Hour * 24})
	sink.Run()

	// empty error
	sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
		Service:     healthv2.ServiceProxy,
		Component:   "b",
		Initialized: condFail(""),
		Ready:       condOK(),
		Healthy:     condOK(),
	}}})

	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.Equal(t, []byte("STATUS=Initialization error : Proxy/b"), wc.read())
	}, time.Millisecond*20, time.Millisecond)

	sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
		Service:     healthv2.ServiceProxy,
		Component:   "b",
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condOK(),
	}}})

	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.Equal(t, connMessages(
			"STATUS=Initialization error : Proxy/b",
			"READY=1",
			"STATUS=", // health = ok after init clears the error message
		), wc.read())
	}, time.Millisecond*20, time.Millisecond)

	// systemd doesn't have a good way to fail health checks on ready.
	// I'd assume people are putting an LB (or similar) in front of pomerium with the http
	// probe readiness check in this case.

	sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
		Service:     healthv2.ServiceProxy,
		Component:   "b",
		Initialized: condOK(),
		Ready:       condFail("not ready"),
		Healthy:     condOK(),
	}}})

	testutil.AssertConsistentlyWithT(t, func(t assert.TestingT) {
		assert.Equal(t, connMessages(
			"STATUS=Initialization error : Proxy/b",
			"READY=1",
			"STATUS=",
		), wc.read())
	}, time.Millisecond*20, time.Millisecond)

	sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
		Service:     healthv2.ServiceProxy,
		Component:   "b",
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condFail("databroker not available"),
	}}})

	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.Equal(t, connMessages(
			"STATUS=Initialization error : Proxy/b",
			"READY=1",
			"STATUS=",
			"STATUS=Error : Proxy/b: databroker not available",
		), wc.read())
	}, time.Millisecond*20, time.Millisecond)

	sink.Notify(healthv2.Snapshot{Results: []healthv2.EvalStatus{a, {
		Service:     healthv2.ServiceProxy,
		Component:   "b",
		Initialized: condOK(),
		Ready:       condOK(),
		Healthy:     condOK(),
	}}})

	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.Equal(t, connMessages(
			"STATUS=Initialization error : Proxy/b",
			"READY=1",
			"STATUS=",
			"STATUS=Error : Proxy/b: databroker not available",
			"STATUS=",
		), wc.read())
	}, time.Millisecond*20, time.Millisecond)

	sink.Shutdown(t.Context())

	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		assert.Equal(t, connMessages(
			"STATUS=Initialization error : Proxy/b",
			"READY=1",
			"STATUS=",
			"STATUS=Error : Proxy/b: databroker not available",
			"STATUS=",
			"STOPPING=1",
		), wc.read())
	}, time.Millisecond*20, time.Millisecond)
}

func TestSystemdWatchdog(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const interval = time.Second

		var stalled atomic.Bool
		clockWithStall := fakeProgress(func() time.Time {
			if stalled.Load() {
				return time.Time{}
			}
			return time.Now()
		})

		wc := &fakeWriteCloser{
			buf: bytes.NewBuffer([]byte{}),
		}
		sink := NewSystemd(wc, clockWithStall, SystemdOptions{WatchdogInterval: interval})
		defer sink.stop()

		// not started
		time.Sleep(3 * interval / 2)
		synctest.Wait()
		assert.Equal(t, []byte{}, wc.read())

		sink.Run()

		// polls completing
		time.Sleep(3 * interval / 2)
		synctest.Wait()
		assert.Equal(t, connMessages(
			"WATCHDOG=1",
			"WATCHDOG=1",
			"WATCHDOG=1",
		), wc.read())

		// poll loop stalled
		stalled.Store(true)
		time.Sleep(3 * interval / 2)
		synctest.Wait()
		assert.Equal(t, connMessages(
			"WATCHDOG=1",
			"WATCHDOG=1",
			"WATCHDOG=1",
		), wc.read())

		// polls resumed
		stalled.Store(false)
		time.Sleep(3 * interval / 2)
		synctest.Wait()
		assert.Equal(t, connMessages(
			"WATCHDOG=1",
			"WATCHDOG=1",
			"WATCHDOG=1",
			"WATCHDOG=1",
			"WATCHDOG=1",
			"WATCHDOG=1",
		), wc.read())
	})

	// TODO : shutdown edge case tests
}

// type fakeNotifyConn struct {
// 	mu       sync.Mutex
// 	failOn   string
// 	failures int
// 	msgs     []string
// }

// func (c *fakeNotifyConn) Write(b []byte) (int, error) {
// 	c.mu.Lock()
// 	defer c.mu.Unlock()
// 	c.msgs = append(c.msgs, string(b))
// 	if string(b) == c.failOn && c.failures > 0 {
// 		c.failures--
// 		return 0, errors.New("write failed")
// 	}
// 	return len(b), nil
// }

// func (c *fakeNotifyConn) Close() error { return nil }

// func (c *fakeNotifyConn) sent() []string {
// 	c.mu.Lock()
// 	defer c.mu.Unlock()
// 	return slices.Clone(c.msgs)
// }

func TestSystemdShutdownSendsStopping(t *testing.T) {
	// t.Parallel()

	// shutdownCtx, cancel := context.WithCancel(t.Context())
	// cancel()

	// t.Run("sent", func(t *testing.T) {
	// 	t.Parallel()
	// 	conn := &fakeNotifyConn{}
	// 	sink := newSystemd(conn, fakeProgress(time.Now), SystemdOptions{})
	// 	sink.Shutdown(shutdownCtx)
	// 	assert.Equal(t, []string{"STOPPING=1"}, conn.sent())
	// })
	// t.Run("retry", func(t *testing.T) {
	// 	t.Parallel()
	// 	conn := &fakeNotifyConn{failOn: "STOPPING=1", failures: 1}
	// 	sink := newSystemd(conn, fakeProgress(time.Now), SystemdOptions{})
	// 	sink.Shutdown(shutdownCtx)
	// 	assert.Equal(t, []string{"STOPPING=1", "STOPPING=1"}, conn.sent())
	// 	assert.Zero(t, conn.failures)
	// })
}

func TestSystemdWatchdogContinuesAfterShutdown(t *testing.T) {
	// t.Parallel()

	// const interval = 50 * time.Millisecond
	// addr, conn := listenNotifySocket(t)
	// m, err := healthv2.NewManager(time.Millisecond, 50*time.Millisecond)
	// require.NoError(t, err)
	// m.RegisterEvaluator(newSimpleEvaluator("a"))
	// sink, err := NewSystemd(m, SystemdOptions{Addr: addr, WatchdogInterval: interval})
	// require.NoError(t, err)
	// m.RegisterSink(sink)
	// shutdownCtx, shutdown := context.WithCancel(t.Context())
	// context.AfterFunc(shutdownCtx, func() { sink.Shutdown(shutdownCtx) })

	// runManager(t, m)
	// awaitNotify(t, conn, "WATCHDOG=1", 4*interval)

	// shutdown()
	// awaitNotify(t, conn, "STOPPING=1", 4*interval)
	// time.Sleep(2 * interval)
	// for {
	// 	if _, err := readNotify(t, conn, time.Millisecond); err != nil {
	// 		break
	// 	}
	// }
	// awaitNotify(t, conn, "WATCHDOG=1", 4*interval)
}
