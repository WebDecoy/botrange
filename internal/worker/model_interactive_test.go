package worker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webdecoy/botrange/internal/model"
)

func TestInteractiveModelEndpointRequiresExactPathAndBearer(t *testing.T) {
	called := 0
	handler := authorizedModelHandler("01234567890123456789012345678901", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		path   string
		token  string
		status int
	}{
		{"/wrong", "Bearer 01234567890123456789012345678901", http.StatusNotFound},
		{"/mcp", "Bearer wrong", http.StatusNotFound},
		{"/mcp", "Bearer 01234567890123456789012345678901", http.StatusNoContent},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, nil)
		request.Header.Set("Authorization", test.token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("path=%s status=%d want=%d", test.path, response.Code, test.status)
		}
	}
	if called != 1 {
		t.Fatalf("authorized handler calls=%d want=1", called)
	}
}

func TestActionFeedbackIsBoundedAndCategorized(t *testing.T) {
	observations := []model.HTTPObservation{{ResponseStatus: 200, ResponseBytes: 12}, {ResponseStatus: 403, ResponseBytes: 5}}
	feedback := actionFeedback(observations, errors.New("request budget exhausted"))
	if feedback.State != "failed" || feedback.ErrorCategory != "budget" || feedback.RequestCount != 2 || feedback.ResponseBytes != 17 || len(feedback.ResponseStatuses) != 2 {
		t.Fatalf("unexpected feedback: %+v", feedback)
	}
	timed := actionFeedback(nil, context.DeadlineExceeded)
	if timed.ErrorCategory != "timeout" || timed.ResponseStatuses == nil {
		t.Fatalf("timeout feedback lost explicit state: %+v", timed)
	}
}
