package exporter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"
	"github.com/webdecoy/botrange/internal/model"
)

const TraceParquetSchema = "botrange.trace.parquet.v1"

type runResults struct {
	Results          []model.CellResult `json:"results"`
	Errors           []string           `json:"errors"`
	EnvironmentFacts map[string]string  `json:"environment_facts"`
}

var traceSchema = arrow.NewSchema([]arrow.Field{
	{Name: "run_id", Type: arrow.BinaryTypes.String}, {Name: "plan_id", Type: arrow.BinaryTypes.String}, {Name: "scoring_version", Type: arrow.BinaryTypes.String},
	{Name: "cell_id", Type: arrow.BinaryTypes.String}, {Name: "kind", Type: arrow.BinaryTypes.String}, {Name: "corpus_stratum", Type: arrow.BinaryTypes.String},
	{Name: "scenario_id", Type: arrow.BinaryTypes.String}, {Name: "scenario_version", Type: arrow.PrimitiveTypes.Int64}, {Name: "route_selector", Type: arrow.BinaryTypes.String},
	{Name: "oat", Type: arrow.BinaryTypes.String}, {Name: "runtime", Type: arrow.BinaryTypes.String}, {Name: "controller", Type: arrow.BinaryTypes.String},
	{Name: "identity", Type: arrow.BinaryTypes.String}, {Name: "condition_id", Type: arrow.BinaryTypes.String}, {Name: "posture", Type: arrow.BinaryTypes.String},
	{Name: "label_mode", Type: arrow.BinaryTypes.String}, {Name: "expected_traffic_class", Type: arrow.BinaryTypes.String}, {Name: "plan_state", Type: arrow.BinaryTypes.String},
	{Name: "verdict_state", Type: arrow.BinaryTypes.String}, {Name: "classification", Type: arrow.BinaryTypes.String}, {Name: "identity_outcome", Type: arrow.BinaryTypes.String},
	{Name: "action", Type: arrow.BinaryTypes.String}, {Name: "business_effect", Type: arrow.BinaryTypes.String}, {Name: "raw_score", Type: arrow.PrimitiveTypes.Float64, Nullable: true},
	{Name: "threshold", Type: arrow.PrimitiveTypes.Float64, Nullable: true}, {Name: "latency_millis", Type: arrow.PrimitiveTypes.Int64, Nullable: true},
	{Name: "requests_to_first_verdict", Type: arrow.PrimitiveTypes.Int64, Nullable: true}, {Name: "requests", Type: arrow.PrimitiveTypes.Int64},
	{Name: "bytes", Type: arrow.PrimitiveTypes.Int64}, {Name: "mutations", Type: arrow.PrimitiveTypes.Int64}, {Name: "state_reset", Type: arrow.BinaryTypes.String},
	{Name: "evidence_count", Type: arrow.PrimitiveTypes.Int64}, {Name: "observer", Type: arrow.BinaryTypes.String}, {Name: "implementation", Type: arrow.BinaryTypes.String},
}, nil)

func WriteTraceParquet(manifestPath, resultsPath, outputPath string) (int, error) {
	manifestData, err := readBounded(manifestPath, 64<<20)
	if err != nil {
		return 0, err
	}
	resultsData, err := readBounded(resultsPath, 64<<20)
	if err != nil {
		return 0, err
	}
	var manifest model.Manifest
	if err := decodeExact(manifestData, &manifest); err != nil {
		return 0, fmt.Errorf("manifest: %w", err)
	}
	if manifest.Schema != model.ManifestSchema {
		return 0, fmt.Errorf("unsupported manifest schema %q", manifest.Schema)
	}
	var results runResults
	if err := decodeExact(resultsData, &results); err != nil {
		return 0, fmt.Errorf("results: %w", err)
	}
	byCell := make(map[string]model.CellResult, len(results.Results))
	planned := make(map[string]model.Cell, len(manifest.Cells))
	for _, cell := range manifest.Cells {
		if cell.ID == "" || planned[cell.ID].ID != "" {
			return 0, fmt.Errorf("manifest contains an empty or duplicate cell ID")
		}
		planned[cell.ID] = cell
	}
	for _, result := range results.Results {
		cell, ok := planned[result.Cell.ID]
		if !ok {
			return 0, fmt.Errorf("results contain unknown cell %q", result.Cell.ID)
		}
		if byCell[result.Cell.ID].Cell.ID != "" {
			return 0, fmt.Errorf("results contain duplicate cell %q", result.Cell.ID)
		}
		if !reflect.DeepEqual(cell, result.Cell) {
			return 0, fmt.Errorf("result cell %q differs from manifest", result.Cell.ID)
		}
		byCell[result.Cell.ID] = result
	}

	builder := array.NewRecordBuilder(memory.NewGoAllocator(), traceSchema)
	defer builder.Release()
	for _, cell := range manifest.Cells {
		appendTraceRow(builder, manifest, cell, byCell[cell.ID])
	}
	record := builder.NewRecordBatch()
	defer record.Release()
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o750); err != nil {
		return 0, err
	}
	file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return 0, err
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(outputPath)
		}
	}()
	writer, err := pqarrow.NewFileWriter(traceSchema, file, parquet.NewWriterProperties(), pqarrow.DefaultWriterProps())
	if err != nil {
		return 0, err
	}
	if err := writer.AppendKeyValueMetadata("botrange_schema", TraceParquetSchema); err != nil {
		return 0, err
	}
	if err := writer.AppendKeyValueMetadata("run_id", manifest.RunID); err != nil {
		return 0, err
	}
	if err := writer.AppendKeyValueMetadata("plan_id", manifest.PlanID); err != nil {
		return 0, err
	}
	if err := writer.Write(record); err != nil {
		return 0, err
	}
	if err := writer.Close(); err != nil {
		return 0, err
	}
	complete = true
	return len(manifest.Cells), nil
}

func appendTraceRow(builder *array.RecordBuilder, manifest model.Manifest, cell model.Cell, result model.CellResult) {
	stringsOut := []string{manifest.RunID, manifest.PlanID, manifest.ScoringVersion, cell.ID, cell.Kind, cell.CorpusStratum, cell.ScenarioID}
	for index, value := range stringsOut {
		builder.Field(index).(*array.StringBuilder).Append(value)
	}
	builder.Field(7).(*array.Int64Builder).Append(int64(cell.ScenarioVersion))
	for index, value := range []string{cell.RouteSelector, strings.Join(cell.OAT, ","), cell.Runtime, cell.Controller, cell.Identity, cell.Condition.ID, cell.Posture, cell.LabelMode, cell.ExpectedTrafficClass, cell.PlanState} {
		builder.Field(8 + index).(*array.StringBuilder).Append(value)
	}
	verdict := result.Verdict
	if result.Cell.ID == "" {
		verdict.State = "missing"
	}
	for index, value := range []string{verdict.State, verdict.Classification, verdict.Identity, verdict.Action, verdict.BusinessEffect} {
		builder.Field(18 + index).(*array.StringBuilder).Append(value)
	}
	appendFloat(builder.Field(23).(*array.Float64Builder), verdict.RawScore)
	appendFloat(builder.Field(24).(*array.Float64Builder), verdict.Threshold)
	appendInt64(builder.Field(25).(*array.Int64Builder), verdict.LatencyMillis)
	appendInt(builder.Field(26).(*array.Int64Builder), verdict.RequestsToFirst)
	builder.Field(27).(*array.Int64Builder).Append(int64(result.Requests))
	builder.Field(28).(*array.Int64Builder).Append(result.Bytes)
	builder.Field(29).(*array.Int64Builder).Append(int64(result.Mutations))
	builder.Field(30).(*array.StringBuilder).Append(result.StateReset)
	builder.Field(31).(*array.Int64Builder).Append(int64(len(result.Evidence)))
	builder.Field(32).(*array.StringBuilder).Append(string(verdict.Provenance.Observer))
	builder.Field(33).(*array.StringBuilder).Append(verdict.Provenance.Implementation)
}

func appendFloat(builder *array.Float64Builder, value *float64) {
	if value == nil {
		builder.AppendNull()
		return
	}
	builder.Append(*value)
}

func appendInt(builder *array.Int64Builder, value *int) {
	if value == nil {
		builder.AppendNull()
		return
	}
	builder.Append(int64(*value))
}

func appendInt64(builder *array.Int64Builder, value *int64) {
	if value == nil {
		builder.AppendNull()
		return
	}
	builder.Append(*value)
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

func decodeExact(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}
