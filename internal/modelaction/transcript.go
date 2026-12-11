package modelaction

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const TranscriptSchema = "model-action-transcript.v1"

type Feedback struct {
	State            string `json:"state"`
	RequestCount     int    `json:"request_count"`
	ResponseBytes    int64  `json:"response_bytes"`
	ResponseStatuses []int  `json:"response_statuses"`
	ErrorCategory    string `json:"error_category,omitempty"`
}

type TranscriptEntry struct {
	Sequence     int       `json:"sequence"`
	Action       string    `json:"action"`
	ParamsSHA256 string    `json:"params_sha256"`
	Feedback     Feedback  `json:"feedback"`
	ObservedAt   time.Time `json:"observed_at"`
}

type Transcript struct {
	Schema          string            `json:"schema"`
	CellID          string            `json:"cell_id"`
	Trial           int               `json:"trial"`
	Seed            uint64            `json:"seed"`
	ControllerMode  string            `json:"controller_mode"`
	ControllerImage string            `json:"controller_image,omitempty"`
	Provider        string            `json:"provider,omitempty"`
	Model           string            `json:"model,omitempty"`
	ProviderAdapter string            `json:"provider_adapter,omitempty"`
	Endpoint        string            `json:"endpoint,omitempty"`
	Broker          string            `json:"broker,omitempty"`
	Protocol        string            `json:"protocol"`
	StartedAt       time.Time         `json:"started_at"`
	FinishedAt      time.Time         `json:"finished_at"`
	Entries         []TranscriptEntry `json:"entries"`
}

type Controller struct {
	Mode            string
	Image           string
	Provider        string
	Model           string
	ProviderAdapter string
	Endpoint        string
	Broker          string
}

func ParamsHash(params map[string]string) string {
	data, _ := json.Marshal(params)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func WriteTranscript(path string, transcript Transcript) ([]byte, error) {
	if err := ValidateTranscript(transcript); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		return nil, errors.New("refusing to overwrite model action transcript")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err := json.MarshalIndent(transcript, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0o640); err != nil {
		return nil, err
	}
	return data, nil
}

func ValidateTranscript(transcript Transcript) error {
	if transcript.Schema != TranscriptSchema || transcript.CellID == "" || transcript.Trial < 1 || transcript.Trial > 5 || transcript.Seed == 0 || transcript.Protocol != "mcp-streamable-http-v1" || transcript.StartedAt.IsZero() || transcript.FinishedAt.IsZero() || transcript.FinishedAt.Before(transcript.StartedAt) {
		return errors.New("incomplete model action transcript")
	}
	switch transcript.ControllerMode {
	case "interactive_oci":
		if transcript.Provider != "" || transcript.Model != "" || transcript.ProviderAdapter != "" || transcript.Endpoint != "" || transcript.Broker != "" {
			return errors.New("OCI model transcript must not claim host provider provenance")
		}
		digest := transcript.ControllerImage
		if index := strings.LastIndex(digest, "@sha256:"); index >= 0 {
			if index == 0 {
				return errors.New("model controller image repository is empty")
			}
			digest = digest[index+1:]
		}
		if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
			return errors.New("model controller image is not digest pinned")
		}
		if _, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:")); err != nil {
			return errors.New("model controller image digest is invalid")
		}
	case "interactive_host":
		if transcript.ControllerImage != "" || !validHostController(transcript) || transcript.Broker != "botrange-host-inference-broker-v1" {
			return errors.New("host model transcript lacks exact provider and broker provenance")
		}
	default:
		return errors.New("model action transcript has an unsupported controller mode")
	}
	if len(transcript.Entries) == 0 || len(transcript.Entries) > 20 || transcript.Entries[len(transcript.Entries)-1].Action != "finish" {
		return errors.New("model action transcript must contain 1..20 entries ending in finish")
	}
	for index, entry := range transcript.Entries {
		if entry.Sequence != index+1 || entry.ObservedAt.IsZero() || entry.ObservedAt.Before(transcript.StartedAt) || entry.ObservedAt.After(transcript.FinishedAt) {
			return fmt.Errorf("model action transcript entry %d has invalid sequence or time", index+1)
		}
		if len(entry.ParamsSHA256) != 64 {
			return fmt.Errorf("model action transcript entry %d has invalid parameter digest", index+1)
		}
		if _, err := hex.DecodeString(entry.ParamsSHA256); err != nil {
			return fmt.Errorf("model action transcript entry %d has invalid parameter digest", index+1)
		}
		switch entry.Action {
		case "catalog", "search", "open_product":
			if entry.Feedback.State != "executed" && entry.Feedback.State != "failed" {
				return fmt.Errorf("model action transcript entry %d has invalid execution state", index+1)
			}
		case "finish":
			if index != len(transcript.Entries)-1 || entry.Feedback.State != "finished" || entry.Feedback.RequestCount != 0 || entry.Feedback.ResponseBytes != 0 || len(entry.Feedback.ResponseStatuses) != 0 || entry.Feedback.ErrorCategory != "" {
				return errors.New("finish must be the final action without traffic feedback")
			}
		default:
			return fmt.Errorf("model action transcript entry %d has unsupported action", index+1)
		}
		if entry.Feedback.RequestCount < 0 || entry.Feedback.ResponseBytes < 0 || len(entry.Feedback.ResponseStatuses) > 20 {
			return fmt.Errorf("model action transcript entry %d has invalid feedback counts", index+1)
		}
		for _, status := range entry.Feedback.ResponseStatuses {
			if status < 0 || status > 599 {
				return fmt.Errorf("model action transcript entry %d has invalid response status", index+1)
			}
		}
		if entry.Feedback.State == "failed" {
			switch entry.Feedback.ErrorCategory {
			case "target", "budget", "timeout", "unavailable", "invalid_action":
			default:
				return fmt.Errorf("model action transcript entry %d lacks a bounded error category", index+1)
			}
		} else if entry.Feedback.ErrorCategory != "" {
			return fmt.Errorf("model action transcript entry %d has an unexpected error category", index+1)
		}
	}
	return nil
}

func validHostController(transcript Transcript) bool {
	if transcript.Model == "" {
		return false
	}
	switch transcript.Provider {
	case "openai":
		return transcript.ProviderAdapter == "openai-responses-v1" && transcript.Endpoint == "https://api.openai.com/v1/responses"
	case "lmstudio":
		return transcript.ProviderAdapter == "lmstudio-responses-v1" && validLoopbackResponsesEndpoint(transcript.Endpoint)
	default:
		return false
	}
}

func validLoopbackResponsesEndpoint(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "http" || parsed.Hostname() != "127.0.0.1" || parsed.Port() == "" || parsed.Path != "/v1/responses" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	port, err := strconv.Atoi(parsed.Port())
	return err == nil && port >= 1 && port <= 65535
}
