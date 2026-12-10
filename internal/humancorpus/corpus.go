package humancorpus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	CorpusSchema   = "human-corpus.v1"
	ReportSchema   = "human-baseline-report.v1"
	minimumSamples = 3
)

type Corpus struct {
	Schema            string    `json:"schema"`
	CorpusID          string    `json:"corpus_id"`
	TargetOrigin      string    `json:"target_origin"`
	CollectedAt       time.Time `json:"collected_at"`
	ConsentRecordHash string    `json:"consent_record_sha256"`
	ConsentReviewedBy string    `json:"consent_reviewed_by"`
	Sessions          []Session `json:"sessions"`
}

type Session struct {
	PseudonymousID  string `json:"pseudonymous_id"`
	Stratum         string `json:"stratum"`
	DetectorOutcome string `json:"detector_outcome"`
	EvidenceSHA256  string `json:"evidence_sha256"`
	RequestCount    int    `json:"request_count"`
}

type Interval struct {
	Lower      float64 `json:"lower"`
	Upper      float64 `json:"upper"`
	Method     string  `json:"method"`
	Confidence float64 `json:"confidence"`
}

type Metric struct {
	State          string    `json:"state"`
	Numerator      int       `json:"numerator"`
	Denominator    int       `json:"denominator"`
	MinimumSamples int       `json:"minimum_samples"`
	Value          *float64  `json:"value,omitempty"`
	Interval       *Interval `json:"interval,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}

type Report struct {
	Schema                        string            `json:"schema"`
	CorpusID                      string            `json:"corpus_id"`
	TargetOrigin                  string            `json:"target_origin"`
	GeneratedAt                   time.Time         `json:"generated_at"`
	SeparateFromAutomatedBaseline bool              `json:"separate_from_automated_baseline"`
	Sessions                      int               `json:"sessions"`
	FalsePositiveRate             Metric            `json:"false_positive_rate"`
	ByStratum                     map[string]Metric `json:"by_stratum"`
	ConsentGate                   string            `json:"consent_gate"`
	Limitations                   []string          `json:"limitations"`
}

func Read(path string) (Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Corpus{}, err
	}
	var corpus Corpus
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&corpus); err != nil {
		return corpus, err
	}
	return corpus, Validate(corpus)
}

func Validate(corpus Corpus) error {
	if corpus.Schema != CorpusSchema {
		return fmt.Errorf("schema must be %q", CorpusSchema)
	}
	if corpus.CorpusID == "" || corpus.ConsentReviewedBy == "" || corpus.CollectedAt.IsZero() {
		return errors.New("corpus ID, collection time, and named human consent reviewer are required")
	}
	origin, err := url.Parse(corpus.TargetOrigin)
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" && origin.Path != "/" {
		return errors.New("target_origin must be an exact HTTP or HTTPS origin")
	}
	if origin.Scheme != "http" && origin.Scheme != "https" {
		return errors.New("target_origin must be HTTP or HTTPS")
	}
	if !hex64(corpus.ConsentRecordHash) {
		return errors.New("consent_record_sha256 must be a SHA-256 digest of an externally retained consent record")
	}
	if len(corpus.Sessions) == 0 || len(corpus.Sessions) > 10000 {
		return errors.New("corpus must contain 1..10000 sessions")
	}
	seen := map[string]bool{}
	for index, session := range corpus.Sessions {
		if session.PseudonymousID == "" || seen[session.PseudonymousID] {
			return fmt.Errorf("session %d has a missing or duplicate pseudonymous ID", index+1)
		}
		seen[session.PseudonymousID] = true
		if session.Stratum == "" || session.RequestCount < 1 || session.RequestCount > 10000 || !hex64(session.EvidenceSHA256) {
			return fmt.Errorf("session %d has invalid bounded metadata", index+1)
		}
		if session.DetectorOutcome != "human" && session.DetectorOutcome != "automation" && session.DetectorOutcome != "unknown" {
			return fmt.Errorf("session %d detector outcome is invalid", index+1)
		}
	}
	return nil
}

func Summarize(corpus Corpus, now time.Time) Report {
	by := map[string][]bool{}
	flagged, total := 0, 0
	for _, session := range corpus.Sessions {
		if session.DetectorOutcome == "unknown" {
			continue
		}
		isFlagged := session.DetectorOutcome == "automation"
		by[session.Stratum] = append(by[session.Stratum], isFlagged)
		total++
		if isFlagged {
			flagged++
		}
	}
	byStratum := map[string]Metric{}
	keys := make([]string, 0, len(by))
	for key := range by {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		count := 0
		for _, value := range by[key] {
			if value {
				count++
			}
		}
		byStratum[key] = metric(count, len(by[key]))
	}
	return Report{Schema: ReportSchema, CorpusID: corpus.CorpusID, TargetOrigin: corpus.TargetOrigin, GeneratedAt: now.UTC(), SeparateFromAutomatedBaseline: true, Sessions: len(corpus.Sessions), FalsePositiveRate: metric(flagged, total), ByStratum: byStratum, ConsentGate: "A named human reviewer attested that the external consent record hash applies to this corpus. BotRange cannot independently verify consent from the digest alone.", Limitations: []string{"This report is separate from automated baseline metrics and must never be merged into them.", "Unknown detector outcomes are excluded with an explicit denominator, not counted as passes.", "No raw credentials, cookies, IP addresses, user agents, or consent documents are accepted by human-corpus.v1."}}
}

func Write(path string, report Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o640)
}

func metric(numerator, denominator int) Metric {
	out := Metric{State: "unavailable", Numerator: numerator, Denominator: denominator, MinimumSamples: minimumSamples}
	if denominator < minimumSamples {
		out.Reason = "denominator below published minimum sample count"
		return out
	}
	value := float64(numerator) / float64(denominator)
	out.State, out.Value = "observed", &value
	z, n, p := 1.959963984540054, float64(denominator), value
	den := 1 + z*z/n
	center := (p + z*z/(2*n)) / den
	margin := z * math.Sqrt((p*(1-p)+z*z/(4*n))/n) / den
	out.Interval = &Interval{Lower: math.Max(0, center-margin), Upper: math.Min(1, center+margin), Method: "Wilson score", Confidence: 0.95}
	return out
}

func hex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}
