package modelcontroller

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/webdecoy/botrange/internal/modelaction"
	"github.com/webdecoy/botrange/internal/secretprovider"
)

const bridgeRequestSchema = "model-action-bridge-request.v1"
const bridgeResponseSchema = "model-action-bridge-response.v1"

type bridgeRequest struct {
	Schema   string             `json:"schema"`
	Sequence int                `json:"sequence"`
	Action   modelaction.Action `json:"action"`
}

type bridgeResponse struct {
	Schema   string                `json:"schema"`
	Sequence int                   `json:"sequence"`
	Feedback *modelaction.Feedback `json:"feedback,omitempty"`
	Error    string                `json:"error,omitempty"`
}

// RunBridge is executed inside the isolated worker container by docker exec.
// It exposes only newline-delimited bounded actions and feedback on stdio.
func RunBridge(ctx context.Context, input io.Reader, output io.Writer) error {
	token, err := os.ReadFile("/run/secrets/model-session-token")
	if err != nil {
		return errors.New("model action bridge token is unavailable")
	}
	defer secretprovider.ZeroBytes(token)
	session, err := Connect(ctx, "http://127.0.0.1:8090/mcp", strings.TrimSpace(string(token)))
	if err != nil {
		return errors.New("model action bridge could not connect to the worker")
	}
	defer session.Close()
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 32<<10)
	sequence := 0
	for scanner.Scan() {
		sequence++
		var request bridgeRequest
		decoder := json.NewDecoder(strings.NewReader(scanner.Text()))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF || request.Schema != bridgeRequestSchema || request.Sequence != sequence {
			return errors.New("model action bridge request is invalid")
		}
		feedback, callErr := session.Call(ctx, request.Action)
		response := bridgeResponse{Schema: bridgeResponseSchema, Sequence: sequence}
		if callErr != nil {
			response.Error = "worker rejected the bounded model action"
		} else {
			response.Feedback = &feedback
		}
		data, _ := json.Marshal(response)
		if err := writeFull(output, append(data, '\n')); err != nil {
			return err
		}
		if callErr != nil {
			return callErr
		}
		if request.Action.Name == "finish" {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return errors.New("model action bridge input failed")
	}
	return nil
}

type OCIActionBridge struct {
	mu       sync.Mutex
	command  *exec.Cmd
	input    io.WriteCloser
	output   *bufio.Scanner
	sequence int
	stopped  bool
	finished bool
	waitOnce sync.Once
	waitErr  error
}

var bridgeContainerPattern = regexp.MustCompile(`^botrange-cell-[a-f0-9]{24}$`)

func StartOCIActionBridge(ctx context.Context, oci, container string) (*OCIActionBridge, error) {
	if (oci != "docker" && oci != "podman") || !bridgeContainerPattern.MatchString(container) {
		return nil, errors.New("model action bridge requires a supported OCI runtime and scoped worker container")
	}
	command := exec.CommandContext(ctx, oci, "exec", "-i", container, "/usr/local/bin/botrange", "internal", "model-bridge")
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		_ = stdin.Close()
		return nil, errors.New("start isolated model action bridge")
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 32<<10)
	return &OCIActionBridge{command: command, input: stdin, output: scanner}, nil
}

func (b *OCIActionBridge) Call(ctx context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return modelaction.Feedback{}, err
	}
	if b.stopped {
		return modelaction.Feedback{}, errors.New("isolated model action bridge is stopped")
	}
	b.sequence++
	request := bridgeRequest{Schema: bridgeRequestSchema, Sequence: b.sequence, Action: action}
	data, err := json.Marshal(request)
	if err != nil {
		return modelaction.Feedback{}, err
	}
	if err := writeFull(b.input, append(data, '\n')); err != nil {
		b.stopped = true
		return modelaction.Feedback{}, errors.New("write isolated model action bridge")
	}
	scanned := make(chan bool, 1)
	go func() { scanned <- b.output.Scan() }()
	var scanOK bool
	select {
	case scanOK = <-scanned:
	case <-ctx.Done():
		b.stopped = true
		if b.command.Process != nil {
			_ = b.command.Process.Kill()
		}
		<-scanned
		return modelaction.Feedback{}, ctx.Err()
	}
	if !scanOK {
		b.stopped = true
		return modelaction.Feedback{}, errors.New("isolated model action bridge stopped without a response")
	}
	var response bridgeResponse
	decoder := json.NewDecoder(strings.NewReader(b.output.Text()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil || decoder.Decode(&struct{}{}) != io.EOF || response.Schema != bridgeResponseSchema || response.Sequence != b.sequence || (response.Feedback == nil) == (response.Error == "") {
		return modelaction.Feedback{}, errors.New("isolated model action bridge returned an invalid response")
	}
	if response.Error != "" {
		b.stopped = true
		return modelaction.Feedback{}, fmt.Errorf("%s", response.Error)
	}
	if action.Name == "finish" {
		b.finished = true
		b.stopped = true
	}
	return *response.Feedback, nil
}

func (b *OCIActionBridge) Finished() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.finished
}

func writeFull(output io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := output.Write(data)
		if err != nil {
			return err
		}
		if written < 1 || written > len(data) {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func (b *OCIActionBridge) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	_ = b.input.Close()
	b.mu.Unlock()
	done := make(chan struct{})
	go func() {
		b.waitOnce.Do(func() { b.waitErr = b.command.Wait() })
		close(done)
	}()
	select {
	case <-done:
		return b.waitErr
	case <-time.After(5 * time.Second):
		if b.command.Process != nil {
			_ = b.command.Process.Kill()
		}
		<-done
		return fmt.Errorf("isolated model action bridge did not stop cleanly")
	}
}
