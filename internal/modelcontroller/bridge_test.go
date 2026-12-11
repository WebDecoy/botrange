package modelcontroller

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"testing"
	"time"

	"github.com/webdecoy/botrange/internal/modelaction"
)

type partialWriter struct {
	buffer bytes.Buffer
	limit  int
	zero   bool
}

func (w *partialWriter) Write(data []byte) (int, error) {
	if w.zero {
		return 0, nil
	}
	if len(data) > w.limit {
		data = data[:w.limit]
	}
	return w.buffer.Write(data)
}

func TestWriteFullCompletesBoundedPartialWrites(t *testing.T) {
	writer := &partialWriter{limit: 2}
	if err := writeFull(writer, []byte("bounded")); err != nil {
		t.Fatal(err)
	}
	if writer.buffer.String() != "bounded" {
		t.Fatalf("write=%q", writer.buffer.String())
	}
}

func TestWriteFullRejectsZeroLengthWrite(t *testing.T) {
	if err := writeFull(&partialWriter{limit: 1, zero: true}, []byte("bounded")); err != io.ErrShortWrite {
		t.Fatalf("err=%v want=%v", err, io.ErrShortWrite)
	}
}

func TestOCIActionBridgeRejectsUnscopedProcessTargets(t *testing.T) {
	for _, test := range []struct{ runtime, container string }{
		{"sh", "botrange-cell-000000000000000000000000"},
		{"docker", "unscoped"},
		{"podman", "botrange-cell-short"},
	} {
		if _, err := StartOCIActionBridge(t.Context(), test.runtime, test.container); err == nil {
			t.Fatalf("accepted runtime=%q container=%q", test.runtime, test.container)
		}
	}
}

func TestOCIActionBridgeCancelsBlockedResponseRead(t *testing.T) {
	command := exec.Command("tail", "-f", "/dev/null")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	bridge := &OCIActionBridge{command: command, input: input, output: bufio.NewScanner(output)}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = bridge.Call(ctx, modelaction.Action{Name: "catalog"})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second {
		t.Fatalf("blocked bridge did not honor cancellation: err=%v elapsed=%s", err, time.Since(started))
	}
	_ = bridge.Close()
}
