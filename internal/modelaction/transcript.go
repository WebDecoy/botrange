package modelaction

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	ControllerImage string            `json:"controller_image"`
	Protocol        string            `json:"protocol"`
	StartedAt       time.Time         `json:"started_at"`
	FinishedAt      time.Time         `json:"finished_at"`
	Entries         []TranscriptEntry `json:"entries"`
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
