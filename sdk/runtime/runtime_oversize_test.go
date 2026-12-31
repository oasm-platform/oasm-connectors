package runtime

import (
	"context"
	"strings"
	"testing"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	pb "github.com/oasm-platform/oasm-connectors/sdk/proto/gen"
	"github.com/oasm-platform/oasm-connectors/sdk/transport"
)

// oversizeAdapter emits a small finding, then on its first run one that does
// not fit in a gRPC message.
type oversizeAdapter struct{ ran bool }

func (a *oversizeAdapter) Validate(context.Context, map[string]any) error { return nil }
func (a *oversizeAdapter) Execute(ctx context.Context, _ map[string]any, out chan<- connector.Finding) error {
	out <- connector.Finding{Name: "small", Severity: "info"}
	if a.ran {
		return nil
	}
	a.ran = true
	out <- connector.Finding{
		Name:     "shot-" + strings.Repeat("n", 500),
		Severity: "info",
		Data:     `"` + strings.Repeat("x", transport.MaxMessageBytes) + `"`,
	}
	<-ctx.Done()
	return ctx.Err()
}

// A finding too large for one message fails its job with the reason, and the
// stream survives for the next job.
func TestRunOversizeFindingFailsJobAndKeepsStream(t *testing.T) {
	t.Setenv("EXECUTION_ID", "exec-big")
	srv := &twoExecServer{
		registerCh: make(chan *pb.Register, 1),
		doneCh:     make(chan *pb.Done, 2),
		resultCh:   make(chan *pb.Result, 4),
		exec1:      &pb.ExecuteJob{ExecutionId: "exec-big", JobId: "job-1", Tool: "t"},
		ex2:        &pb.ExecuteJob{ExecutionId: "exec-next", JobId: "job-2", Tool: "t"},
	}
	t.Setenv("WORKER_GRPC_ADDR", startFakeServer(t, srv))
	_, _ = runRuntime(t, New(connector.New(&oversizeAdapter{})))

	done := waitDone(t, srv.doneCh)
	for _, want := range []string{"fatal: finding 1 ", "shot-nnn", "16777"} {
		if !strings.Contains(done.Error, want) {
			t.Errorf("Done.Error = %.300q, want it to contain %q", done.Error, want)
		}
	}
	if len(done.Error) > 300 {
		t.Errorf("Done.Error is %d bytes, want the name truncated", len(done.Error))
	}
	if done = waitDone(t, srv.doneCh); done.ExecutionId != "exec-next" || done.Error != "" {
		t.Fatalf("second job: Done = %v, want a clean exec-next", done)
	}
	close(srv.resultCh)
	var got []string
	for res := range srv.resultCh {
		for _, f := range res.Findings {
			got = append(got, res.ExecutionId+"/"+f.Name)
		}
	}
	if s := strings.Join(got, " "); s != "exec-big/small exec-next/small" {
		t.Fatalf("findings = %q, want the valid one of each job", s)
	}
}
