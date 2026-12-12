package assessment

import "github.com/webdecoy/botrange/internal/model"

// ClassifyBrowserFailure records the observed symptom, not an attributed root
// cause. The caller may override stage when it has stronger structured data.
func ClassifyBrowserFailure(id, runID, attemptID, message string, targetResponseSeen bool, refs []string) ToolingFailure {
	fact := model.ClassifyBrowserFailure(message, runID, attemptID, targetResponseSeen)
	return ToolingFailure{ID: id, Stage: fact.Stage, Category: fact.Category, Symptom: sanitizeText(message, 512), RunID: runID, AttemptID: attemptID, TargetResponseSeen: targetResponseSeen, LastSuccessfulStage: fact.LastSuccessfulStage, SourceRefs: append([]string{}, refs...), Cause: fact.Cause}
}
