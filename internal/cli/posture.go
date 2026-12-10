package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

func requirePostureConfirmation(input io.Reader, output io.Writer, posture, provided, operation string) error {
	interactive := false
	if file, ok := input.(*os.File); ok {
		interactive = term.IsTerminal(int(file.Fd()))
	}
	return confirmPosture(input, output, posture, provided, operation, interactive)
}

func confirmPosture(input io.Reader, output io.Writer, posture, provided, operation string, interactive bool) error {
	if posture == "observe" {
		return nil
	}
	if provided == posture {
		return nil
	}
	flag := "--confirm-escalate=" + posture
	if provided != "" {
		return fmt.Errorf("%s posture %s received a mismatched confirmation; use %s", operation, posture, flag)
	}
	if !interactive {
		return fmt.Errorf("%s posture %s requires an interactive terminal or %s", operation, posture, flag)
	}
	if _, err := fmt.Fprintf(output, "Confirm %s posture for %s by typing %q: ", posture, operation, posture); err != nil {
		return err
	}
	scanner := bufio.NewScanner(io.LimitReader(input, 129))
	scanner.Buffer(make([]byte, 64), 128)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("read posture confirmation: %w", err)
		}
		return errors.New("posture confirmation was empty")
	}
	if scanner.Text() != posture {
		return fmt.Errorf("posture confirmation did not exactly match %q; no traffic was sent", posture)
	}
	return nil
}
