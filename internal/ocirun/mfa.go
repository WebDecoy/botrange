package ocirun

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/webdecoy/botrange/internal/authflow"
)

type mfaLine struct {
	text  string
	ready bool
	step  int
}

func outputMFACommandContext(ctx context.Context, provider authflow.MFAProvider, name string, args ...string) (string, error) {
	return outputMFACommandContextWithEnv(ctx, provider, nil, name, args...)
}

func outputMFACommandContextWithEnv(ctx context.Context, provider authflow.MFAProvider, secrets map[string][]byte, name string, args ...string) (string, error) {
	if provider == nil {
		return "", errors.New("interactive MFA worker requires a one-time input provider")
	}
	command := exec.CommandContext(ctx, name, args...)
	command.Env = mergedSecretEnvironment(os.Environ(), secrets)
	stdin, err := command.StdinPipe()
	if err != nil {
		return "", err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return "", err
	}
	stderr, err := command.StderrPipe()
	if err != nil {
		return "", err
	}
	if err := command.Start(); err != nil {
		return "", err
	}

	lines := make(chan mfaLine, 16)
	var buffer bytes.Buffer
	var bufferMu sync.Mutex
	var scanGroup sync.WaitGroup
	scan := func(reader io.Reader) {
		defer scanGroup.Done()
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 1<<20)
		for scanner.Scan() {
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, authflow.MFAReadyMarker) {
				step := 0
				if value, found := strings.CutPrefix(trimmed, authflow.MFAReadyMarker+" step="); found {
					step, _ = strconv.Atoi(value)
				}
				lines <- mfaLine{ready: true, step: step}
				continue
			}
			bufferMu.Lock()
			buffer.WriteString(line)
			buffer.WriteByte('\n')
			bufferMu.Unlock()
		}
		if scanErr := scanner.Err(); scanErr != nil {
			lines <- mfaLine{text: "read worker output: " + scanErr.Error()}
		}
	}
	scanGroup.Add(2)
	go scan(stdout)
	go scan(stderr)
	waited := make(chan error, 1)
	go func() {
		scanGroup.Wait()
		waited <- command.Wait()
	}()
	bufferText := func() string {
		bufferMu.Lock()
		defer bufferMu.Unlock()
		return buffer.String()
	}
	killAndWait := func() {
		_ = stdin.Close()
		if command.Process != nil {
			_ = command.Process.Kill()
		}
		<-waited
	}

	for {
		select {
		case <-ctx.Done():
			killAndWait()
			return bufferText(), ctx.Err()
		case line := <-lines:
			if line.text != "" {
				killAndWait()
				return bufferText(), errors.New(line.text)
			}
			if !line.ready {
				continue
			}
			code, provideErr := provider(ctx, line.step)
			if provideErr != nil {
				killAndWait()
				return bufferText(), fmt.Errorf("obtain one-time MFA code: %w", provideErr)
			}
			if len(code) == 0 || len(code) > 128 || bytes.ContainsAny(code, "\r\n") {
				zeroBytes(code)
				killAndWait()
				return bufferText(), errors.New("one-time MFA code must be 1..128 bytes without line breaks")
			}
			payload := make([]byte, len(code)+1)
			copy(payload, code)
			payload[len(payload)-1] = '\n'
			_, writeErr := stdin.Write(payload)
			zeroBytes(payload)
			zeroBytes(code)
			if writeErr != nil {
				killAndWait()
				return bufferText(), fmt.Errorf("send one-time MFA code: %w", writeErr)
			}
		case waitErr := <-waited:
			_ = stdin.Close()
			return bufferText(), waitErr
		}
	}
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
