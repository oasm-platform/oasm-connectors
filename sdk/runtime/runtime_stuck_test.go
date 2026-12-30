package runtime

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	pb "github.com/oasm-platform/oasm-connectors/sdk/proto/gen"
)

const (
	testStopTimeout = 200 * time.Millisecond
	stuckError      = "retryable: adapter did not stop within 200ms after cancellation"
)

// stuckAdapter ignores its context: it emits the given findings, then blocks
// until the test ends.
type stuckAdapter struct {
	findings  []connector.Finding
	startedCh chan struct{}
	release   chan struct{}
	runs      atomic.Int32
}

func newStuckAdapter(t *testing.T, findings ...connector.Finding) *stuckAdapter {
	a := &stuckAdapter{findings: findings, startedCh: make(chan struct{}, 4), release: make(chan struct{})}
	t.Cleanup(func() { close(a.release) })
	return a
}

func (a *stuckAdapter) Validate(context.Context, map[string]any) error { return nil }
func (a *stuckAdapter) Execute(_ context.Context, _ map[string]any, out chan<- connector.Finding) error {
	a.runs.Add(1)
	for _, f := range a.findings {
		out <- f
	}
	a.startedCh <- struct{}{}
	<-a.release
	return nil
}

func startStuckRuntime(t *testing.T, srv pb.ConnectorServiceServer, a *stuckAdapter) <-chan error {
	t.Helper()
	t.Setenv("EXECUTION_ID", "exec-stuck")
	t.Setenv("WORKER_GRPC_ADDR", startFakeServer(t, srv))
	rt := New(connector.New(a))
	rt.sendTimeout = testStopTimeout
	_, errCh := runRuntime(t, rt)
	select {
	case <-a.startedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("adapter never started")
	}
	return errCh
}

func waitDone(t *testing.T, ch <-chan *pb.Done) *pb.Done {
	t.Helper()
	select {
	case done := <-ch:
		return done
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Done")
		return nil
	}
}

func waitStuckRun(t *testing.T, errCh <-chan error) {
	t.Helper()
	select {
	case err := <-errCh:
		if err == nil || err.Error() != stuckError {
			t.Fatalf("Run returned %v, want %q", err, stuckError)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return although the adapter was abandoned")
	}
}

func stuckExec() *pb.ExecuteJob {
	return &pb.ExecuteJob{ExecutionId: "exec-stuck", JobId: "job-stuck", Tool: "t"}
}

func TestRunStuckAdapterIsReportedAfterCancel(t *testing.T) {
	sendCancel := make(chan struct{})
	srv := newCancelServer(stuckExec(), sendCancel)
	errCh := startStuckRuntime(t, srv, newStuckAdapter(t))

	start := time.Now()
	close(sendCancel)
	if done := waitDone(t, srv.doneCh); done.Error != stuckError {
		t.Fatalf("Done.Error = %q, want %q", done.Error, stuckError)
	}
	// One shared deadline: the loop and the wait for the adapter together.
	if d := time.Since(start); d > 2*testStopTimeout {
		t.Errorf("Done took %s, want about %s", d, testStopTimeout)
	}
	waitStuckRun(t, errCh)
}

// The worker hangs up while the adapter is stuck: Run must still return.
func TestRunStuckAdapterDoesNotBlockShutdown(t *testing.T) {
	srv := newFakeConnectorServer(stuckExec())
	srv.resultsBeforeClose = 1
	waitStuckRun(t, startStuckRuntime(t, srv, newStuckAdapter(t, connector.Finding{Name: "f", Severity: "info"})))
}

// Paths that stop streaming early (here: an invalid finding) are bounded too,
// and keep their own error on Done.
func TestRunStuckAdapterAfterInvalidFinding(t *testing.T) {
	srv := newFakeConnectorServer(stuckExec())
	errCh := startStuckRuntime(t, srv, newStuckAdapter(t, connector.Finding{Severity: "info"}))
	if done := waitDone(t, srv.doneCh); !strings.Contains(done.Error, "fatal: finding 0 invalid") {
		t.Fatalf("Done.Error = %q, want the invalid finding", done.Error)
	}
	waitStuckRun(t, errCh)
}

// A worker may answer Done with the next job at once: it must not run beside
// the adapter that is still going.
func TestRunStuckAdapterServesNoFurtherJob(t *testing.T) {
	srv := &twoExecServer{
		registerCh: make(chan *pb.Register, 1),
		doneCh:     make(chan *pb.Done, 2),
		exec1:      stuckExec(),
		ex2:        &pb.ExecuteJob{ExecutionId: "exec-next", JobId: "job-next", Tool: "t"},
	}
	a := newStuckAdapter(t, connector.Finding{Severity: "info"}) // invalid: cancels the run
	waitStuckRun(t, startStuckRuntime(t, srv, a))
	if n := a.runs.Load(); n != 1 {
		t.Fatalf("adapter ran %d times, want 1", n)
	}
}
