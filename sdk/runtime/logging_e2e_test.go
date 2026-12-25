package runtime

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	pb "github.com/oasm-platform/oasm-connectors/sdk/proto/gen"
)

// TestExecuteLogsAreTraceable pins the tracing contract of a connector's
// container log: one execution must leave its identity, the inputs the adapter
// actually saw, the first emitted finding and the terminal outcome — all on
// lines a warm-pool container shares with every other job.
func TestExecuteLogsAreTraceable(t *testing.T) {
	// LOG_LEVEL=debug so the preview lines, which are the deepest trace, are on.
	t.Setenv("LOG_LEVEL", "debug")
	t.Setenv("EXECUTION_ID", "exec-log")
	t.Setenv("JOB_ID", "job-log")
	t.Setenv("TOOL", "nmap")
	t.Setenv("TRACE_ID", "trace-log")
	t.Setenv("OASM_CONFIG", `{"token":"super-secret","ports":"80"}`)

	var buf syncBuffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	srv := newFakeConnectorServer(&pb.ExecuteJob{
		ExecutionId: "exec-log",
		JobId:       "job-log",
		Tool:        "nmap",
		Image:       "ghcr.io/oasm-platform/connector-nmap:7.97",
		Inputs:      map[string]string{"target": "example.com", "token": "leak-me"},
		Config:      map[string]string{"oasm_config": `{"providerConfig":"securitytrails:\n- super-secret-key"}`},
	})
	t.Setenv("WORKER_GRPC_ADDR", startFakeServer(t, srv))

	adapter := &fakeAdapter{chunk: &connector.Finding{Name: "open tcp/443 (https)", Severity: "info", MatchedAt: "example.com:443"}}
	_, _ = runRuntime(t, New(connector.New(adapter)))

	select {
	case <-srv.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Done")
	}
	// The log write happens just before Done is returned, so wait for the
	// terminal line rather than reading a buffer that may still be filling.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "execution done") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	logs := buf.String()

	for _, want := range []string{
		"trace_id=trace-log",
		"execution_id=exec-log",
		"job_id=job-log",
		"tool=nmap",
		"image=ghcr.io/oasm-platform/connector-nmap:7.97",
		"execute start:",
		"target=example.com",
		"effective inputs:",
		"config override applied:",
		"first finding:",
		`"open tcp/443 (https)"`,
		"streamed batch of 1 result(s), total=1",
		"emitted preview:",
		"execution done: results=1",
		"SUCCESS",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("container log missing %q\n--- log ---\n%s", want, logs)
		}
	}
	// Credentials are persisted by the platform: they must never appear.
	for _, leak := range []string{"leak-me", "super-secret", "super-secret-key"} {
		if strings.Contains(logs, leak) {
			t.Errorf("secret %q leaked into the container log\n--- log ---\n%s", leak, logs)
		}
	}
	if !strings.Contains(logs, "<redacted>") {
		t.Errorf("expected redaction markers for credential-shaped inputs\n--- log ---\n%s", logs)
	}
}

// TestExecuteLogsFailureContext: a failing job's log must say which execution
// failed, how far it got, and why — that is what an operator traces.
func TestExecuteLogsFailureContext(t *testing.T) {
	t.Setenv("EXECUTION_ID", "exec-fail")
	t.Setenv("JOB_ID", "job-fail")
	t.Setenv("TOOL", "nmap")

	var buf syncBuffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	srv := newFakeConnectorServer(&pb.ExecuteJob{ExecutionId: "exec-fail", JobId: "job-fail", Tool: "nmap"})
	t.Setenv("WORKER_GRPC_ADDR", startFakeServer(t, srv))

	_, errCh := runRuntime(t, New(connector.New(&fakeAdapter{err: errors.New("fatal: nmap: unrecognized option")})))

	// The outcome line ("execution done: results=0") is written after Done is
	// sent, so seeing Done or the "adapter error" line is not enough. The fake
	// server hangs up after Done, and Run returns only once execute finished
	// logging: wait for that.
	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Run to return")
	}
	logs := buf.String()
	for _, want := range []string{"execution_id=exec-fail", "adapter error after 0 result(s)", "unrecognized option", "results=0"} {
		if !strings.Contains(logs, want) {
			t.Errorf("failure log missing %q\n--- log ---\n%s", want, logs)
		}
	}
}

// TestRunReturnsAfterExecutionFinishes: when the worker hangs up mid-run, Run
// must not return while the execution goroutine is still running: its
// outcome would be logged (or lost) after the caller considers the stream
// finished, and the process may exit first.
func TestRunReturnsAfterExecutionFinishes(t *testing.T) {
	t.Setenv("EXECUTION_ID", "exec-hangup")

	srv := newFakeConnectorServer(&pb.ExecuteJob{ExecutionId: "exec-hangup", JobId: "job-hangup", Tool: "nmap"})
	srv.resultsBeforeClose = 1
	t.Setenv("WORKER_GRPC_ADDR", startFakeServer(t, srv))

	adapter := &slowAdapter{}
	_, errCh := runRuntime(t, New(connector.New(adapter)))
	select {
	case <-errCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Run to return")
	}
	if !adapter.finished.Load() {
		t.Fatal("Run returned while the execution was still running")
	}
}

// slowAdapter emits one finding, then keeps running past the worker hang-up.
type slowAdapter struct{ finished atomic.Bool }

func (a *slowAdapter) Validate(context.Context, map[string]any) error { return nil }
func (a *slowAdapter) Execute(ctx context.Context, _ map[string]any, out chan<- connector.Finding) error {
	defer a.finished.Store(true)
	out <- connector.Finding{Name: "open tcp/80", Severity: "info", MatchedAt: "example.com:80"}
	// Outlive the batch flush (250ms) and the hang-up it triggers, unless
	// cancelled.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
		return nil
	}
}

// syncBuffer is a bytes.Buffer safe for the log writer and the test reader
// to use concurrently: the runtime keeps logging while the test polls.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
