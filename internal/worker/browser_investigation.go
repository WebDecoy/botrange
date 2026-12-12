package worker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/webdecoy/botrange/internal/fcaptcha"
	"github.com/webdecoy/botrange/internal/model"
)

// investigateBrowser uses the existing isolated browser and egress boundary.
// It never executes model-authored script or accepts a model-authored URL.
func (b *browserExecutor) investigateBrowser(parent context.Context, spec requestSpec) model.HTTPObservation {
	b.sequence++
	started := time.Now().UTC()
	target := *b.base
	target.Path = spec.Path
	target.RawQuery = ""
	obs := model.HTTPObservation{Sequence: b.sequence, ScenarioAction: spec.Action, Method: spec.Method, URL: target.String(), RequestHeaders: model.NewHeaders(b.requestHeaders), ResponseHeaders: model.NewHeaders(http.Header{}), StartedAt: started}
	finish := func(err error) model.HTTPObservation {
		obs.FinishedAt = time.Now().UTC()
		obs.Provenance = model.Provenance{Observer: model.PlaneWorker, Implementation: "Chromium FCaptcha response capture", ImplementationVer: "1", CapturedAt: obs.FinishedAt, ConnectionAltered: true, ConnectionAlteredBy: b.alteredBy, TransportAttribution: workerTransportAttribution(b.alteredBy, "browser response only; no worker TLS attribution")}
		if err != nil {
			obs.Error = err.Error()
			failure := classifyBrowserFailure(err, b.cell.ID, spec.Action, obs.ResponseStatus > 0)
			obs.BrowserFailure = &failure
		}
		return obs
	}
	if b.runtime != "R2" {
		return finish(errors.New("browser investigation requires stock R2"))
	}
	ctx, cancel := context.WithTimeout(b.ctx, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	// Bound CDP response storage. Eviction or a missing body is an unavailable
	// observation, never an inferred allow or deny.
	totalLimit, resourceLimit := int64(2*fcaptcha.MaxResponseBytes), int64(fcaptcha.MaxResponseBytes)
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{MaxTotalBufferSize: &totalLimit, MaxResourceBufferSize: &resourceLimit}); err != nil {
		return finish(err)
	}
	pageURL := *b.base
	pageURL.Path = spec.Browser.PagePath
	pageURL.RawQuery = ""
	if _, err := chromedp.Run(ctx, chromedp.Navigate(pageURL.String())); err != nil {
		return finish(err)
	}
	for _, step := range spec.Browser.Steps[:len(spec.Browser.Steps)-1] {
		if _, err := chromedp.Run(ctx, chromedp.SetValue(step.Selector, step.Value)); err != nil {
			return finish(err)
		}
	}
	// Arm only after navigation/preparation, so a page-load score cannot be
	// mistaken for the response to the selected action.
	var mu sync.Mutex
	ids := map[network.RequestID]bool{}
	responses := map[network.RequestID]*network.Response{}
	done := make(chan network.RequestID, 2)
	if err := chromedp.Listen(ctx, func(event any) {
		mu.Lock()
		defer mu.Unlock()
		switch e := event.(type) {
		case *network.EventRequestWillBeSent:
			if e.Request.URL == target.String() && e.Request.Method == spec.Method {
				ids[e.RequestID] = true
			}
		case *network.EventResponseReceived:
			if ids[e.RequestID] && e.Response.URL == target.String() {
				responses[e.RequestID] = e.Response
			}
		case *network.EventLoadingFinished:
			if responses[e.RequestID] != nil {
				select {
				case done <- e.RequestID:
				default:
				}
			}
		}
	}); err != nil {
		return finish(err)
	}
	last := spec.Browser.Steps[len(spec.Browser.Steps)-1]
	if _, err := chromedp.Run(ctx, chromedp.Click(last.Selector)); err != nil {
		return finish(err)
	}
	var id network.RequestID
	select {
	case id = <-done:
	case <-ctx.Done():
		return finish(errors.New("browser verification response unavailable before deadline"))
	}
	mu.Lock()
	response := responses[id]
	count := len(ids)
	mu.Unlock()
	if count != 1 {
		return finish(errors.New("ambiguous browser verification responses"))
	}
	body, err := chromedp.Call(ctx, network.GetResponseBody, network.GetResponseBodyParams{RequestID: id})
	if err != nil {
		return finish(err)
	}
	obs.ResponseStatus = int(response.Status)
	obs.ResponseBytes = int64(len(body.Body))
	// GetResponseBody exposes raw bytes in the protocol result. Retain only the
	// explicit normalized decision, never the bearer token or arbitrary fields.
	normalized, err := fcaptcha.Normalize([]byte(body.Body))
	if err != nil {
		return finish(err)
	}
	var decision fcaptcha.Decision
	if err := json.Unmarshal(normalized, &decision); err != nil {
		return finish(err)
	}
	obs.ResponseHeaders = model.NewHeaders(http.Header{"Content-Type": []string{"application/json"}})
	obs.ResponseBody = captureBody("application/json", normalized, 4096)
	effect := "prevented"
	reason := "The adapter observed that no challenge token was issued."
	if decision.TokenIssued {
		effect = "completed"
		reason = "The adapter observed challenge token issuance; downstream application acceptance was not observed."
	}
	obs.NormalizedOutcome = &model.NormalizedOutcomeEvidence{Objective: "challenge_issuance", Effect: effect, Reason: reason, TokenPresence: decision.TokenIssued, DownstreamConfirmed: false}
	obs.Runtime, _ = b.captureRuntimeObservation()
	return finish(nil)
}

func classifyBrowserFailure(err error, runID, attemptID string, responseSeen bool) model.BrowserFailure {
	return model.ClassifyBrowserFailure(err.Error(), runID, attemptID, responseSeen)
}
