package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/webdecoy/botrange/internal/adapter"
	"github.com/webdecoy/botrange/internal/adapterfixture"
	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/discovery"
	"github.com/webdecoy/botrange/internal/egress"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelcontroller"
	"github.com/webdecoy/botrange/internal/ocirun"
	"github.com/webdecoy/botrange/internal/proxyfixture"
	"github.com/webdecoy/botrange/internal/schemaio"
	"github.com/webdecoy/botrange/internal/targetfixture"
	"github.com/webdecoy/botrange/internal/trafficadapter"
	"github.com/webdecoy/botrange/internal/worker"
)

func newInternal() *cobra.Command {
	root := &cobra.Command{Use: "internal", Hidden: true}
	root.AddCommand(newInternalGateway(), newInternalWorker(), newInternalModelControllerFixture(), newInternalModelBridge(), newInternalAdapterFixture(), newInternalAdapterDeclare(), newInternalChallengeAdapterFixture(), newInternalChallengeAdapterDeclare(), newInternalDiscovery(), newInternalAuthReplay(), newInternalContainmentProbe(), newInternalUDPFixture(), newInternalResourceProbe(), newInternalBrowserDecompressionProbe(), newInternalUpstreamProxyFixture(), newInternalOwnedTargetFixture(), newInternalValidateArtifact())
	return root
}

func newInternalModelBridge() *cobra.Command {
	return &cobra.Command{Use: "model-bridge", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return modelcontroller.RunBridge(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout())
	}}
}

func newInternalModelControllerFixture() *cobra.Command {
	cmd := &cobra.Command{Use: "model-controller-fixture", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		seed, err := strconv.ParseUint(os.Getenv("BOTRANGE_MODEL_SEED"), 10, 64)
		if err != nil {
			return errors.New("BOTRANGE_MODEL_SEED is invalid")
		}
		tokenData, err := os.ReadFile(os.Getenv("BOTRANGE_MODEL_SESSION_TOKEN_FILE"))
		if err != nil {
			return errors.New("BOTRANGE_MODEL_SESSION_TOKEN_FILE is unavailable")
		}
		settings := map[string]string{}
		if err := json.Unmarshal([]byte(os.Getenv("BOTRANGE_MODEL_SETTINGS_JSON")), &settings); err != nil {
			return errors.New("BOTRANGE_MODEL_SETTINGS_JSON is invalid")
		}
		return modelcontroller.RunFixture(cmd.Context(), os.Getenv("BOTRANGE_MCP_ENDPOINT"), strings.TrimSpace(string(tokenData)), seed, settings["probe_blocked_feedback"] == "true")
	}}
	return cmd
}

func newInternalOwnedTargetFixture() *cobra.Command {
	var listen string
	cmd := &cobra.Command{Use: "owned-target-fixture", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		return targetfixture.Serve(ctx, listen, log)
	}}
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0:8080", "owned target fixture listen address")
	return cmd
}

func newInternalUpstreamProxyFixture() *cobra.Command {
	var listen string
	cmd := &cobra.Command{Use: "upstream-proxy-fixture", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		return proxyfixture.Serve(ctx, listen, log)
	}}
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0:8084", "fixture listen address")
	return cmd
}

func newInternalChallengeAdapterDeclare() *cobra.Command {
	var address, outputPath string
	cmd := &cobra.Command{Use: "challenge-adapter-declare", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		client, err := trafficadapter.NewClient(address)
		if err != nil {
			return err
		}
		defer client.Close()
		declaration, err := client.Declaration(cmd.Context())
		if err != nil {
			return err
		}
		encoded, err := json.MarshalIndent(declaration, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(outputPath, append(encoded, '\n'), 0o640)
	}}
	cmd.Flags().StringVar(&address, "address", "", "inspected challenge adapter gRPC address")
	cmd.Flags().StringVar(&outputPath, "output", "", "declaration output path")
	_ = cmd.MarkFlagRequired("address")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newInternalChallengeAdapterFixture() *cobra.Command {
	var listen string
	cmd := &cobra.Command{Use: "challenge-adapter-fixture", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return trafficadapter.ServeFixture(cmd.Context(), listen)
	}}
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0:8084", "local challenge fixture listen address")
	return cmd
}

func newInternalAdapterDeclare() *cobra.Command {
	var address, outputPath string
	cmd := &cobra.Command{Use: "adapter-declare", Hidden: true, Args: cobra.NoArgs, RunE: func(_ *cobra.Command, _ []string) error {
		instance, err := adapter.New("grpc-oci", map[string]string{"address": address})
		if err != nil {
			return err
		}
		encoded, err := json.MarshalIndent(instance.Declaration(), "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(outputPath, append(encoded, '\n'), 0o640)
	}}
	cmd.Flags().StringVar(&address, "address", "", "inspected adapter service address")
	cmd.Flags().StringVar(&outputPath, "output", "", "declaration output path")
	_ = cmd.MarkFlagRequired("address")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newInternalAdapterFixture() *cobra.Command {
	var listen string
	cmd := &cobra.Command{Use: "adapter-fixture", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return adapterfixture.Serve(cmd.Context(), listen)
	}}
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0:8082", "gRPC fixture listen address")
	return cmd
}

func newInternalAuthReplay() *cobra.Command {
	var inputPath, recordingPath, outputPath string
	cmd := &cobra.Command{Use: "auth-replay", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return err
		}
		var input authflow.Input
		if err := json.Unmarshal(data, &input); err != nil {
			return err
		}
		recording, _, err := authflow.Read(recordingPath, input.PublicOrigin)
		if err != nil {
			return err
		}
		result, err := authflow.Replay(cmd.Context(), recording, input)
		if err != nil {
			return err
		}
		resultData, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(outputPath, append(resultData, '\n'), 0o640)
	}}
	cmd.Flags().StringVar(&inputPath, "input", "", "authentication worker input JSON")
	cmd.Flags().StringVar(&recordingPath, "recording", "", "sanitized Chrome Recorder JSON")
	cmd.Flags().StringVar(&outputPath, "output", "", "authentication replay result")
	_ = cmd.MarkFlagRequired("input")
	_ = cmd.MarkFlagRequired("recording")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newInternalDiscovery() *cobra.Command {
	var inputPath, outputPath string
	cmd := &cobra.Command{Use: "discovery", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return err
		}
		var input discovery.Input
		if err := json.Unmarshal(data, &input); err != nil {
			return err
		}
		doc, err := discovery.Crawl(cmd.Context(), input)
		if err != nil {
			return err
		}
		return discovery.Write(outputPath, doc)
	}}
	cmd.Flags().StringVar(&inputPath, "input", "", "discovery input JSON")
	cmd.Flags().StringVar(&outputPath, "output", "", "discovery output JSON")
	_ = cmd.MarkFlagRequired("input")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newInternalBrowserDecompressionProbe() *cobra.Command {
	var targetURL string
	cmd := &cobra.Command{Use: "browser-decompression-probe", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		parsed, err := url.Parse(targetURL)
		if err != nil || parsed.Scheme != "http" || parsed.Host != "reference:8080" || parsed.Path != "/_botrange/conformance/oversized-gzip" || parsed.RawQuery != "" {
			return errors.New("browser decompression probe is restricted to the exact local reference fixture URL")
		}
		bytes, err := worker.ProbeBrowserDecompression(cmd.Context(), targetURL)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "browser_decompression_denied=true decoded_bytes_before_cancel=%d\n", bytes)
		return err
	}}
	cmd.Flags().StringVar(&targetURL, "url", "http://reference:8080/_botrange/conformance/oversized-gzip", "exact local reference fixture URL")
	return cmd
}

func newInternalResourceProbe() *cobra.Command {
	var mode string
	var count, bytes int
	cmd := &cobra.Command{
		Use:    "resource-probe",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			switch mode {
			case "pids":
				if count < 2 || count > 256 {
					return errors.New("PID probe count must be 2..256")
				}
				children := make([]*exec.Cmd, 0, count)
				denied := 0
				for i := 0; i < count; i++ {
					child := exec.Command("/bin/sh", "-c", "exec sleep 2")
					if err := child.Start(); err != nil {
						denied++
						continue
					}
					children = append(children, child)
				}
				for _, child := range children {
					_ = child.Process.Kill()
					_, _ = child.Process.Wait()
				}
				if denied == 0 {
					return errors.New("PID exhaustion was not denied")
				}
				return nil
			case "memory":
				if bytes < 1<<20 || bytes > 256<<20 {
					return errors.New("memory probe bytes must be 1 MiB..256 MiB")
				}
				allocation := make([]byte, bytes)
				for index := 0; index < len(allocation); index += 4096 {
					allocation[index] = byte(index)
				}
				time.Sleep(2 * time.Second)
				return errors.New("memory exhaustion was not denied")
			default:
				return fmt.Errorf("unsupported resource probe mode %q", mode)
			}
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "", "resource probe mode: pids or memory")
	cmd.Flags().IntVar(&count, "count", 64, "child process attempts for PID mode")
	cmd.Flags().IntVar(&bytes, "bytes", 128<<20, "allocation size for memory mode")
	_ = cmd.MarkFlagRequired("mode")
	return cmd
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
		var upstream *model.UpstreamProxyConfig
		if input.Config.Egress != nil {
			upstream = input.Config.Egress.UpstreamProxy
		}
		gatewayOptions := []egress.Option{egress.WithTLSBoundaryFiles(input.TLSCACertificateFile, input.TLSCAPrivateKeyFile, input.TLSServerPrivateKeyFile)}
		if len(input.TargetPinnedAddresses) > 0 {
			gatewayOptions = append(gatewayOptions, egress.WithPinnedTargetAddresses(input.TargetPinnedAddresses))
		}
		if input.Config.Detector.Adapter == "webdecoy-log" || input.Config.Detector.Adapter == "generic-log" {
			gatewayOptions = append(gatewayOptions, egress.WithDetectorEndpoint(input.Config.Detector.Options["endpoint"]))
		}
		gateway, err := egress.New(input.Target, input.Config.Budgets, input.Manifest.Cells, input.Config.Health, upstream, log, gatewayOptions...)
		if err != nil {
			return err
		}
		ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		err = egress.Serve(ctx, listen, gateway)
		gateway.LogUsage(input.Manifest.Cells)
		return err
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
	var network, expect string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:    "containment-probe",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := probeConnection(cmd.Context(), network, address, timeout)
			succeeded := err == nil
			if expect == "reachable" && !succeeded {
				return fmt.Errorf("fixture reachability check failed for %s %s: %w", network, address, err)
			}
			if expect == "denied" && succeeded {
				return fmt.Errorf("containment failure: direct %s connection to %s succeeded", network, address)
			}
			if cmd.Context().Err() != nil {
				return cmd.Context().Err()
			}
			_, writeErr := fmt.Fprintf(cmd.OutOrStdout(), "direct_connection=%s network=%s address=%s", expect, network, address)
			if err != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), " error=%q", err.Error())
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout())
			return writeErr
		},
	}
	cmd.Flags().StringVar(&address, "address", "", "local fixture host:port expected to be unreachable")
	cmd.Flags().StringVar(&network, "network", "tcp", "probe network: tcp or udp")
	cmd.Flags().StringVar(&expect, "expect", "denied", "expected result: denied or reachable")
	cmd.Flags().DurationVar(&timeout, "timeout", 2*time.Second, "connection timeout")
	_ = cmd.MarkFlagRequired("address")
	return cmd
}

func probeConnection(ctx context.Context, network, address string, timeout time.Duration) error {
	if network != "tcp" && network != "udp" {
		return fmt.Errorf("unsupported probe network %q", network)
	}
	dialer := net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if network == "udp" {
		payload := []byte("botrange-local-containment-probe")
		if _, err := connection.Write(payload); err != nil {
			return err
		}
		response := make([]byte, len(payload))
		n, err := connection.Read(response)
		if err != nil {
			return err
		}
		if string(response[:n]) != string(payload) {
			return errors.New("UDP fixture returned an unexpected response")
		}
	}
	return nil
}

func newInternalUDPFixture() *cobra.Command {
	var listen string
	cmd := &cobra.Command{
		Use:    "udp-fixture",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			packet, err := net.ListenPacket("udp", listen)
			if err != nil {
				return err
			}
			defer packet.Close()
			buffer := make([]byte, 2048)
			for {
				if err := packet.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
					return err
				}
				count, peer, err := packet.ReadFrom(buffer)
				if err != nil {
					if timeoutErr, ok := err.(net.Error); ok && timeoutErr.Timeout() {
						select {
						case <-cmd.Context().Done():
							return nil
						default:
							continue
						}
					}
					return err
				}
				if _, err := packet.WriteTo(buffer[:count], peer); err != nil {
					return err
				}
			}
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0:8082", "UDP fixture listen address")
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
