package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/webdecoy/botrange/internal/authflow"
	"golang.org/x/term"
)

func interactiveMFAProvider(input io.Reader, output io.Writer) authflow.MFAProvider {
	buffered := bufio.NewReaderSize(input, 256)
	return func(ctx context.Context, step int) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(output, "MFA step %d is ready. Enter the one-time code: ", step); err != nil {
			return nil, err
		}
		if file, ok := input.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
			value, err := term.ReadPassword(int(file.Fd()))
			_, _ = fmt.Fprintln(output)
			if err != nil {
				return nil, err
			}
			return validatePromptedCode(value)
		}
		value, err := buffered.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return validatePromptedCode([]byte(strings.TrimRight(value, "\r\n")))
	}
}

func validatePromptedCode(value []byte) ([]byte, error) {
	if len(value) == 0 || len(value) > 128 {
		zeroPromptedCode(value)
		return nil, errors.New("one-time MFA code must be 1..128 bytes")
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			zeroPromptedCode(value)
			return nil, errors.New("one-time MFA code contains a control character")
		}
	}
	return value, nil
}

func zeroPromptedCode(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
