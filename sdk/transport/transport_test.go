package transport

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/oasm-platform/oasm-connectors/sdk/proto/gen"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDialPlaintextIsLazy(t *testing.T) {
	c, err := Dial("localhost:0", nil)
	if err != nil {
		t.Fatalf("expected lazy dial to succeed, got %v", err)
	}
	_ = c.Close()
}

func TestDialRequiresTarget(t *testing.T) {
	if _, err := Dial("", nil); err == nil {
		t.Fatal("expected error for empty target")
	}
}

func TestLoadMTLSMissingCAFails(t *testing.T) {
	if _, err := LoadMTLS("does-not-exist.pem", "c", "k", ""); err == nil {
		t.Fatal("expected error for missing CA file")
	}
}

const sixMiB = 6 << 20

// echoWorker mirrors the Worker side: it accepts MaxMessageBytes, records the
// first Result it gets and answers with an ExecuteJob of the same size, so
// both directions of the connector's dial are exercised.
type echoWorker struct {
	pb.UnimplementedConnectorServiceServer
	got chan []byte
}

func (w *echoWorker) Connect(stream pb.ConnectorService_ConnectServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	data := msg.GetResult().GetData()
	w.got <- data
	return stream.Send(&pb.WorkerMessage{Message: &pb.WorkerMessage_Execute{
		Execute: &pb.ExecuteJob{Inputs: map[string]string{"blob": strings.Repeat("y", len(data))}},
	}})
}

func startWorker(t *testing.T) (string, *echoWorker) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.MaxRecvMsgSize(MaxMessageBytes), grpc.MaxSendMsgSize(MaxMessageBytes))
	w := &echoWorker{got: make(chan []byte, 1)}
	pb.RegisterConnectorServiceServer(srv, w)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), w
}

func openStream(t *testing.T, addr string) pb.ConnectorService_ConnectClient {
	t.Helper()
	conn, err := Dial(addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	stream, err := pb.NewConnectorServiceClient(conn).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

func resultOf(n int) *pb.ConnectorMessage {
	return &pb.ConnectorMessage{Message: &pb.ConnectorMessage_Result{
		Result: &pb.Result{ExecutionId: "e1", Data: bytes.Repeat([]byte("x"), n)},
	}}
}

func TestDialSendsLargeMessage(t *testing.T) {
	addr, w := startWorker(t)
	stream := openStream(t, addr)

	if err := stream.Send(resultOf(sixMiB)); err != nil {
		t.Fatalf("send 6 MiB result: %v", err)
	}
	select {
	case data := <-w.got:
		if len(data) != sixMiB {
			t.Fatalf("worker got %d bytes, want %d", len(data), sixMiB)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker never received the result")
	}

	reply, err := stream.Recv()
	if err != nil {
		t.Fatalf("receive 6 MiB reply: %v", err)
	}
	if got := len(reply.GetExecute().GetInputs()["blob"]); got != sixMiB {
		t.Fatalf("reply blob %d bytes, want %d", got, sixMiB)
	}
}

func TestDialRejectsOversizedMessage(t *testing.T) {
	addr, _ := startWorker(t)
	stream := openStream(t, addr)

	err := stream.Send(resultOf(MaxMessageBytes + 1))
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("send over MaxMessageBytes: got %v, want ResourceExhausted from the client", err)
	}
}
