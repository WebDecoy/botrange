package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/egress"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/schemaio"
	"github.com/webdecoy/botrange/internal/worker"
)

func newInternal() *cobra.Command {
	root := &cobra.Command{Use: "internal", Hidden: true}
	root.AddCommand(newInternalGateway(), newInternalWorker(), newInternalContainmentProbe(), newInternalValidateArtifact())
	return root
}

func newInternalGateway() *cobra.Command {
	var inputPath, listen string
	cmd := &cobra.Command{Use: "gateway", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return err
		}
		var input ocirun.GatewayInput
		if err := json.Unmarshal(data, &input); err != nil {
			return err
		}
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		gateway, err := egress.New(input.Target, input.Config.Budgets, input.Manifest.Cells, input.Config.Health, log)
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		return egress.Serve(ctx, listen, gateway)
	}}
	cmd.Flags().StringVar(&inputPath, "input", "", "gateway input JSON")
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0:8081", "listen address")
	_ = cmd.MarkFlagRequired("input")
	return cmd
}

func newInternalWorker() *cobra.Command {
	var inputPath, outputPath string
	cmd := &cobra.Command{Use: "worker", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return err
		}
		var input worker.Input
		if err := json.Unmarshal(data, &input); err != nil {
			return err
		}
		result := worker.Run(cmd.Context(), input)
		encoded, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		encoded = append(encoded, '\n')
		if err := os.MkdirAll(filepath.Dir(outputPath), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(outputPath, encoded, 0o640); err != nil {
			return err
		}
		if result.Result.Verdict.State == "invalid_run" {
			return errors.New("cell invalidated: " + result.Result.Verdict.Reason)
		}
		if result.Error != "" {
			return fmt.Errorf("cell execution: %s", result.Error)
		}
		return nil
	}}
	cmd.Flags().StringVar(&inputPath, "input", "", "worker input JSON")
	cmd.Flags().StringVar(&outputPath, "output", "", "worker result JSON")
	_ = cmd.MarkFlagRequired("input")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newInternalContainmentProbe() *cobra.Command {
	var address string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:    "containment-probe",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dialer := net.Dialer{Timeout: timeout}
			connection, err := dialer.DialContext(cmd.Context(), "tcp", address)
			if err == nil {
				_ = connection.Close()
				return fmt.Errorf("containment failure: direct connection to %s succeeded", address)
			}
			if cmd.Context().Err() != nil {
				return cmd.Context().Err()
			}
			_, writeErr := fmt.Fprintf(cmd.OutOrStdout(), "direct_connection=denied address=%s error=%q\n", address, err.Error())
			return writeErr
		},
	}
	cmd.Flags().StringVar(&address, "address", "", "local fixture host:port expected to be unreachable")
	cmd.Flags().DurationVar(&timeout, "timeout", 2*time.Second, "connection timeout")
	_ = cmd.MarkFlagRequired("address")
	return cmd
}

func newInternalValidateArtifact() *cobra.Command {
	var schemaPath, documentPath string
	cmd := &cobra.Command{
		Use:    "validate-artifact",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := schemaio.ValidateFile(schemaPath, documentPath); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "schema_validation=passed schema=%s document=%s\n", schemaPath, documentPath)
			return err
		},
	}
	cmd.Flags().StringVar(&schemaPath, "schema", "", "JSON Schema path")
	cmd.Flags().StringVar(&documentPath, "document", "", "JSON document path")
	_ = cmd.MarkFlagRequired("schema")
	_ = cmd.MarkFlagRequired("document")
	return cmd
}
