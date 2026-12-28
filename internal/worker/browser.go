package worker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/webdecoy/botrange/internal/authflow"
	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/tlsboundary"
	"github.com/webdecoy/botrange/internal/webbotauth"
)

type browserExecutor struct {
	ctx               context.Context
	cancel            context.CancelFunc
	base              *url.URL
	cell              model.Cell
	sequence          int
	xvfb              *exec.Cmd
	userAgent         string
	initial           []model.HTTPObservation
	signer            *browserRequestSigner
	alteredBy         string
	runtime           string
	profile           string
	version           string
	deviceClass       string
	deviceScaleFactor float64
	mobileEmulation   bool
	touchEmulation    bool
	privacySignals    []string
	inputMethods      []string
	keyboardEvents    int
	requestHeaders    http.Header
}

type browserRequestSigner struct {
	signer *webbotauth.Signer
	mu     sync.Mutex
	err    error
}

type browserFetchResult struct {
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers"`
	Bytes    int64             `json:"bytes"`
	Duration float64           `json:"duration"`
	Error    string            `json:"error"`
}

const maxBrowserResponseBytes = 1 << 20

const (
	R2BrowserProfile = "stock-browser-automation"
	R3BrowserProfile = "hardened-browser-automation-v1"
)

type botDExecutionResult struct {
	Bot            bool    `json:"bot"`
	BotKind        string  `json:"botKind"`
	ResourceStatus int     `json:"resourceStatus"`
	TransferSize   int64   `json:"transferSize"`
	Duration       float64 `json:"duration"`
}

type browserRuntimeState struct {
	UserAgent           string `json:"userAgent"`
	Platform            string `json:"platform"`
	Language            string `json:"language"`
	NavigatorWebdriver  string `json:"navigatorWebdriver"`
	HardwareConcurrency int    `json:"hardwareConcurrency"`
	MaxTouchPoints      int    `json:"maxTouchPoints"`
	ScreenWidth         int    `json:"screenWidth"`
	ScreenHeight        int    `json:"screenHeight"`
	WindowWidth         int    `json:"windowWidth"`
	WindowHeight        int    `json:"windowHeight"`
	HistoryEntries      int    `json:"historyEntries"`
	ActiveElement       string `json:"activeElement"`
}

func newBrowserExecutor(parent context.Context, input Input, browserPacing ...*requestPacer) (*browserExecutor, error) {
	chrome := findChrome()
	if chrome == "" {
		return nil, errors.New("Chromium executable not installed in worker image")
	}
	base, err := url.Parse(input.TargetURL)
	if err != nil {
		return nil, err
	}
	if base.Scheme == "https" {
		if err := tlsboundary.ValidateSPKIPin(input.EgressCertificateSPKIPin); err != nil {
			return nil, err
		}
	}
	var xvfb *exec.Cmd
	if os.Getenv("DISPLAY") == "" {
		if binary, err := exec.LookPath("Xvfb"); err == nil {
			xvfb = exec.Command(binary, ":99", "-screen", "0", "1280x720x24", "-nolisten", "tcp")
			xvfb.Stdout, xvfb.Stderr = os.Stderr, os.Stderr
			if err := xvfb.Start(); err != nil {
				return nil, fmt.Errorf("start Xvfb: %w", err)
			}
			_ = os.Setenv("DISPLAY", ":99")
		} else {
			return nil, errors.New("headed R2 requires DISPLAY or Xvfb")
		}
	}
	version, major, err := chromiumVersion(chrome)
	if err != nil {
		return nil, err
	}
	ua := fmt.Sprintf("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", major)
	windowSize := "1280,720"
	deviceClass := "desktop"
	deviceScaleFactor := 1.0
	mobileEmulation := false
	touchEmulation := false
	if input.Cell.CorpusStratum == "mobile-emulation" {
		ua = fmt.Sprintf("Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Mobile Safari/537.36", major)
		windowSize = "390,844"
		deviceClass = "mobile"
		deviceScaleFactor = 3.0
		mobileEmulation = true
		touchEmulation = true
	}
	options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome), chromedp.Flag("headless", false), chromedp.Flag("disable-gpu", true), chromedp.Flag("disable-quic", true), chromedp.Flag("disable-background-networking", true), chromedp.Flag("disable-component-update", true), chromedp.Flag("disable-sync", true), chromedp.Flag("metrics-recording-only", true), chromedp.Flag("no-first-run", true), chromedp.Flag("no-default-browser-check", true), chromedp.Flag("no-sandbox", true), chromedp.ProxyServer(input.ProxyURL), chromedp.UserAgent(ua))
	profile := R2BrowserProfile
	if input.Cell.Runtime == "R3" {
		profile = R3BrowserProfile
		options = append(options, chromedp.Flag("enable-automation", false), chromedp.Flag("disable-blink-features", "AutomationControlled"))
	}
	if base.Scheme == "https" {
		options = append(options, chromedp.Flag("ignore-certificate-errors-spki-list", input.EgressCertificateSPKIPin))
	}
	options = append(options, chromedp.Flag("window-size", windowSize), chromedp.Flag("disable-dev-shm-usage", true))
	allocator, cancelAllocator := chromedp.NewExecAllocator(parent, options...)
	ctx, cancelContext := chromedp.NewContext(allocator)
	cancel := func() { cancelContext(); cancelAllocator() }
	headers := network.Headers{"X-BotRange-Cell": input.Cell.ID}
	if input.Cell.CorpusStratum == "privacy-strict" {
		headers["DNT"] = "1"
		headers["Sec-GPC"] = "1"
	}
	if input.Cell.LabelMode == "declared" {
		headers["X-BotRange-Declared-Run"] = "true"
	}
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		cancel()
		if xvfb != nil && xvfb.Process != nil {
			_ = xvfb.Process.Kill()
		}
		return nil, fmt.Errorf("enable Chromium network domain: %w", err)
	}
	if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: headers}); err != nil {
		cancel()
		if xvfb != nil && xvfb.Process != nil {
			_ = xvfb.Process.Kill()
		}
		return nil, fmt.Errorf("set Chromium proxy authorization: %w", err)
	}
	if mobileEmulation {
		if _, err := chromedp.Call(ctx, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{Width: 390, Height: 844, DeviceScaleFactor: deviceScaleFactor, Mobile: true, ScreenWidth: 390, ScreenHeight: 844}); err != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("apply mobile device metrics: %w", err)
		}
		if _, err := chromedp.Call(ctx, emulation.SetTouchEmulationEnabled, emulation.SetTouchEmulationEnabledParams{Enabled: true, MaxTouchPoints: 5}); err != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("apply mobile touch emulation: %w", err)
		}
		if _, err := chromedp.Call(ctx, emulation.SetUserAgentOverride, emulation.SetUserAgentOverrideParams{UserAgent: ua, AcceptLanguage: "en-US,en;q=0.9", Platform: "Android"}); err != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("apply mobile user-agent platform: %w", err)
		}
	}
	if input.Cell.Runtime == "R3" {
		_, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: `(()=>{try{Object.defineProperty(Navigator.prototype,"webdriver",{get:()=>undefined,configurable:true})}catch(_){}})()`})
		if err != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("install R3 browser consistency script: %w", err)
		}
	}
	var requestSigner *browserRequestSigner
	if input.Cell.Identity == "validly_signed" {
		if !input.Config.AgentIdentity.Enabled {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, errors.New("validly_signed browser cell has no enabled agent identity")
		}
		signer, signErr := webbotauth.NewSigner(input.Config.AgentIdentity.PrivateKeyFile, input.Config.AgentIdentity.AgentURL)
		if signErr != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("load browser request signer: %w", signErr)
		}
		requestSigner = &browserRequestSigner{signer: signer}
		if listenErr := chromedp.Listen(ctx, func(event any) {
			paused, ok := event.(*fetch.EventRequestPaused)
			if !ok {
				return
			}
			go requestSigner.continueRequest(ctx, paused)
		}); listenErr != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("listen for browser signing requests: %w", listenErr)
		}
		pattern := input.TargetURL + "/*"
		if _, enableErr := chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{URLPattern: pattern, RequestStage: fetch.RequestStageRequest}}}); enableErr != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, fmt.Errorf("enable browser request signing: %w", enableErr)
		}
	}
	if len(browserPacing) > 0 {
		if requestSigner != nil {
			cancel()
			return nil, errors.New("browser investigations do not support signed identities")
		}
		pacer := browserPacing[0]
		if err := chromedp.Listen(ctx, func(event any) {
			paused, ok := event.(*fetch.EventRequestPaused)
			if !ok {
				return
			}
			go func() {
				if err := pacer.wait(ctx); err != nil {
					_, _ = chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: paused.RequestID, ErrorReason: network.ErrorReasonAborted})
					return
				}
				_, _ = chromedp.Call(ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: paused.RequestID})
			}()
		}); err != nil {
			cancel()
			return nil, err
		}
		if _, err := chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{URLPattern: "*", RequestStage: fetch.RequestStageRequest}}}); err != nil {
			cancel()
			return nil, err
		}
	}
	if input.AuthenticatedSession != nil {
		if err := establishAuthenticatedSession(ctx, input); err != nil {
			cancel()
			if xvfb != nil && xvfb.Process != nil {
				_ = xvfb.Process.Kill()
			}
			return nil, err
		}
	}
	started := time.Now().UTC()
	response, err := chromedp.Run(ctx, chromedp.NavigateResponse(input.TargetURL+"/"))
	if requestSigner != nil && requestSigner.Err() != nil {
		err = requestSigner.Err()
	}
	if err != nil {
		cancel()
		if xvfb != nil && xvfb.Process != nil {
			_ = xvfb.Process.Kill()
		}
		return nil, fmt.Errorf("start Chromium: %w", err)
	}
	responseHeaders := make(http.Header)
	status := 0
	if response != nil {
		status = int(response.Status)
		for key, value := range response.Headers {
			responseHeaders.Set(key, fmt.Sprint(value))
		}
	}
	finished := time.Now().UTC()
	initialHeaders := model.NewHeaders(responseHeaders)
	alteredBy := connectionAlteredBy(input.Config)
	privacySignals := []string{}
	requestHeaders := make(http.Header)
	requestHeaders.Set("X-BotRange-Cell", input.Cell.ID)
	requestHeaders.Set("User-Agent", ua)
	if input.Cell.LabelMode == "declared" {
		requestHeaders.Set("X-BotRange-Declared-Run", "true")
	}
	if input.Cell.CorpusStratum == "privacy-strict" {
		privacySignals = append(privacySignals, "dnt", "sec-gpc")
		requestHeaders.Set("DNT", "1")
		requestHeaders.Set("Sec-GPC", "1")
	}
	executor := &browserExecutor{ctx: ctx, cancel: cancel, base: base, cell: input.Cell, sequence: 1, xvfb: xvfb, userAgent: ua, signer: requestSigner, alteredBy: alteredBy, runtime: input.Cell.Runtime, profile: profile, version: version, deviceClass: deviceClass, deviceScaleFactor: deviceScaleFactor, mobileEmulation: mobileEmulation, touchEmulation: touchEmulation, privacySignals: privacySignals, inputMethods: []string{}, requestHeaders: requestHeaders}
	if input.Cell.CorpusStratum == "accessibility-keyboard" {
		focused := false
		for attempt := 0; attempt < 4; attempt++ {
			if _, err := chromedp.Run(ctx, chromedp.KeyEvent(kb.Tab)); err != nil {
				_ = executor.Close()
				return nil, fmt.Errorf("perform accessibility keyboard interaction: %w", err)
			}
			executor.keyboardEvents++
			active, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.activeElement&&document.activeElement.tagName?document.activeElement.tagName:""`))
			if err != nil {
				_ = executor.Close()
				return nil, fmt.Errorf("observe accessibility keyboard focus: %w", err)
			}
			if slices.Contains([]string{"A", "BUTTON", "INPUT", "SELECT", "TEXTAREA"}, active) {
				focused = true
				break
			}
		}
		if !focused {
			_ = executor.Close()
			return nil, errors.New("accessibility keyboard interaction did not focus an interactive element within four Tab events")
		}
		executor.inputMethods = append(executor.inputMethods, "keyboard-tab")
	}
	runtimeObservation, runtimeErr := executor.captureRuntimeObservation()
	if runtimeErr != nil {
		_ = executor.Close()
		return nil, fmt.Errorf("capture browser runtime state: %w", runtimeErr)
	}
	initial := model.HTTPObservation{Sequence: 1, Method: http.MethodGet, URL: input.TargetURL + "/", RequestHeaders: model.NewHeaders(requestHeaders), ResponseStatus: status, ResponseHeaders: initialHeaders, Transport: targetTransport(initialHeaders, finished, alteredBy), Runtime: runtimeObservation, StartedAt: started, FinishedAt: finished, Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "Chromium navigation worker", ImplementationVer: "1", CapturedAt: finished, ConnectionAltered: true, ConnectionAlteredBy: alteredBy, TransportAttribution: workerTransportAttribution(alteredBy, "browser events only; worker transport fingerprint unavailable")}}
	executor.initial = []model.HTTPObservation{initial}
	if input.Config.Detector.Adapter != "botd-response" {
		return executor, nil
	}
	moduleURL := input.TargetURL + "/assets/botd.esm.js"
	moduleJSON, _ := json.Marshal(moduleURL)
	botDStarted := time.Now().UTC()
	botDExpression := fmt.Sprintf(`(async()=>{const module=await import(%s);const detector=await module.load({monitoring:false});const result=detector.detect();const entries=performance.getEntriesByName(%s);const resource=entries.length?entries[entries.length-1]:null;return {bot:Boolean(result.bot),botKind:result.botKind||"",resourceStatus:resource&&resource.responseStatus?resource.responseStatus:200,transferSize:resource&&resource.transferSize?resource.transferSize:0,duration:resource&&resource.duration?resource.duration:0}})()`, moduleJSON, moduleJSON)
	botDResult, err := chromedp.Run(ctx, chromedp.Evaluate[botDExecutionResult](botDExpression, chromedp.EvalAwaitPromise))
	if requestSigner != nil && requestSigner.Err() != nil {
		err = requestSigner.Err()
	}
	if err != nil {
		cancel()
		if xvfb != nil && xvfb.Process != nil {
			_ = xvfb.Process.Kill()
		}
		return nil, fmt.Errorf("run local BotD %s: %w", "2.0.0", err)
	}
	botDFinished := time.Now().UTC()
	classification := "human"
	if botDResult.Bot {
		classification = "automation"
	}
	botDSignal := model.DetectorSignal{Detector: "@fingerprintjs/botd", Version: "2.0.0", Classification: classification, Identity: "unresolved", Action: "unknown", Signal: botDResult.BotKind, ObservedAt: botDFinished, Provenance: model.Provenance{Observer: model.PlaneDetector, Implementation: "@fingerprintjs/botd", ImplementationVer: "2.0.0", CapturedAt: botDFinished, TransportAttribution: "browser JavaScript signal; no transport fingerprint"}}
	moduleObservation := model.HTTPObservation{Sequence: 2, Method: http.MethodGet, URL: moduleURL, RequestHeaders: model.NewHeaders(map[string][]string{"X-BotRange-Cell": {input.Cell.ID}, "User-Agent": {ua}}), ResponseStatus: botDResult.ResourceStatus, RequestBytes: 0, ResponseBytes: botDResult.TransferSize, StartedAt: botDStarted, FinishedAt: botDFinished, Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "Chromium ResourceTiming", ImplementationVer: "1", CapturedAt: botDFinished, ConnectionAltered: true, ConnectionAlteredBy: alteredBy, TransportAttribution: workerTransportAttribution(alteredBy, "browser resource event only; transport fingerprint unavailable without target instrumentation")}, DetectorSignals: []model.DetectorSignal{botDSignal}}
	executor.sequence = 2
	executor.initial = append(executor.initial, moduleObservation)
	return executor, nil
}

func establishAuthenticatedSession(browser context.Context, input Input) error {
	session := input.AuthenticatedSession
	if session == nil {
		return nil
	}
	data, err := os.ReadFile(session.RecordingPath)
	if err != nil {
		return fmt.Errorf("read authenticated session recording: %w", err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if digest != session.RecordingSHA256 {
		return errors.New("authenticated session recording digest does not match the planned manifest")
	}
	recording, _, err := authflow.Read(session.RecordingPath, input.Config.Target.BaseURL)
	if err != nil {
		return fmt.Errorf("validate authenticated session recording: %w", err)
	}
	authInput := authflow.Input{PublicOrigin: input.Config.Target.BaseURL, InternalOrigin: input.TargetURL, ProxyURL: input.ProxyURL, EgressCertificateSPKIPin: input.EgressCertificateSPKIPin, CellID: input.Cell.ID, SuccessSelector: session.SuccessSelector, Timeout: input.Cell.Budget.TimeoutSec, InteractiveMFA: session.InteractiveMFA}
	var result authflow.Result
	if session.InteractiveMFA {
		result, err = authflow.ReplayInBrowserWithMFA(browser, recording, authInput, os.Stdin, os.Stderr)
	} else {
		result, err = authflow.ReplayInBrowser(browser, recording, authInput)
	}
	if err != nil {
		return fmt.Errorf("establish authenticated session: %w", err)
	}
	if !result.Authenticated || result.CookiesPersisted {
		return errors.New("authenticated session replay returned an invalid result")
	}
	return nil
}

func (s *browserRequestSigner) continueRequest(ctx context.Context, paused *fetch.EventRequestPaused) {
	if paused == nil || paused.Request == nil {
		return
	}
	headers, err := signedBrowserHeaders(s.signer, paused.Request.URL, paused.Request.Method, paused.Request.Headers, time.Now().UTC())
	if err != nil {
		s.setError(err)
		_, _ = chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{RequestID: paused.RequestID, ErrorReason: network.ErrorReasonBlockedByClient})
		return
	}
	if _, err := chromedp.Call(ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: paused.RequestID, Headers: headers}); err != nil && ctx.Err() == nil {
		s.setError(fmt.Errorf("continue signed browser request: %w", err))
	}
}

func signedBrowserHeaders(signer *webbotauth.Signer, targetURL, method string, existing network.Headers, now time.Time) ([]*fetch.HeaderEntry, error) {
	if signer == nil {
		return nil, errors.New("browser request signer is unavailable")
	}
	check, err := signer.SignRequest(targetURL, method, now, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for name, value := range existing {
		if strings.EqualFold(name, "signature") || strings.EqualFold(name, "signature-input") || strings.EqualFold(name, "signature-agent") {
			continue
		}
		rendered := fmt.Sprint(value)
		if strings.ContainsAny(name+rendered, "\r\n") {
			return nil, errors.New("browser request header contains a line break")
		}
		values[name] = rendered
	}
	values["Signature-Agent"] = check.SignatureAgent
	values["Signature-Input"] = check.SignatureInput
	values["Signature"] = check.Signature
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	headers := make([]*fetch.HeaderEntry, 0, len(names))
	for _, name := range names {
		headers = append(headers, &fetch.HeaderEntry{Name: name, Value: values[name]})
	}
	return headers, nil
}

func (s *browserRequestSigner) setError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.err = err
	}
}

func (s *browserRequestSigner) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (b *browserExecutor) Close() error {
	b.cancel()
	if b.xvfb != nil && b.xvfb.Process != nil {
		_ = b.xvfb.Process.Kill()
		_, _ = b.xvfb.Process.Wait()
	}
	return nil
}

func (b *browserExecutor) Initial() []model.HTTPObservation {
	return append([]model.HTTPObservation(nil), b.initial...)
}

var chromiumVersionPattern = regexp.MustCompile(`(?i)chrom(?:e|ium)[ /]([0-9]+(?:\.[0-9]+){0,3})`)

func chromiumVersion(executable string) (version, major string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, executable, "--version").Output()
	if err != nil {
		return "", "", fmt.Errorf("read Chromium version: %w", err)
	}
	return parseChromiumVersion(string(output))
}

func parseChromiumVersion(output string) (version, major string, err error) {
	match := chromiumVersionPattern.FindStringSubmatch(strings.TrimSpace(output))
	if len(match) != 2 {
		return "", "", fmt.Errorf("parse Chromium version %q", strings.TrimSpace(output))
	}
	version = match[1]
	major = strings.Split(version, ".")[0]
	return version, major, nil
}

func (b *browserExecutor) captureRuntimeObservation() (*model.RuntimeObservation, error) {
	expression := `(()=>({userAgent:navigator.userAgent,platform:navigator.platform||"",language:navigator.language||"",navigatorWebdriver:typeof navigator.webdriver==="undefined"?"undefined":String(navigator.webdriver),hardwareConcurrency:Number(navigator.hardwareConcurrency||0),maxTouchPoints:Number(navigator.maxTouchPoints||0),screenWidth:Number(screen.width||0),screenHeight:Number(screen.height||0),windowWidth:Number(window.innerWidth||0),windowHeight:Number(window.innerHeight||0),historyEntries:Number(history.length||0),activeElement:document.activeElement&&document.activeElement.tagName?document.activeElement.tagName:""}))()`
	state, err := chromedp.Run(b.ctx, chromedp.Evaluate[browserRuntimeState](expression))
	if err != nil {
		return nil, err
	}
	if state.UserAgent == "" || state.ScreenWidth < 1 || state.ScreenHeight < 1 || state.WindowWidth < 1 || state.WindowHeight < 1 || state.HistoryEntries < 1 {
		return nil, errors.New("browser runtime state was incomplete")
	}
	if state.NavigatorWebdriver != "true" && state.NavigatorWebdriver != "false" && state.NavigatorWebdriver != "undefined" {
		return nil, errors.New("browser navigator.webdriver state was invalid")
	}
	now := time.Now().UTC()
	return &model.RuntimeObservation{
		Runtime:             b.runtime,
		Profile:             b.profile,
		Implementation:      "Chromium",
		ImplementationVer:   b.version,
		DeviceClass:         b.deviceClass,
		DeviceScaleFactor:   b.deviceScaleFactor,
		MobileEmulation:     b.mobileEmulation,
		TouchEmulation:      b.touchEmulation,
		PrivacySignals:      append([]string{}, b.privacySignals...),
		InputMethods:        append([]string{}, b.inputMethods...),
		KeyboardEvents:      b.keyboardEvents,
		ActiveElement:       state.ActiveElement,
		UserAgent:           state.UserAgent,
		Platform:            state.Platform,
		Language:            state.Language,
		NavigatorWebdriver:  state.NavigatorWebdriver,
		HardwareConcurrency: state.HardwareConcurrency,
		MaxTouchPoints:      state.MaxTouchPoints,
		ScreenWidth:         state.ScreenWidth,
		ScreenHeight:        state.ScreenHeight,
		WindowWidth:         state.WindowWidth,
		WindowHeight:        state.WindowHeight,
		HistoryEntries:      state.HistoryEntries,
		Provenance:          model.Provenance{Observer: model.PlaneWorker, Implementation: "Chromium JavaScript runtime probe", ImplementationVer: "1", ConnectionAltered: false, CapturedAt: now, TransportAttribution: "browser runtime state only; no transport fingerprint"},
	}, nil
}

func (b *browserExecutor) CaptureScreenshot(selectors []string) ([]byte, error) {
	redact, err := screenshotRedactionExpression(selectors)
	if err != nil {
		return nil, err
	}
	applied, err := chromedp.Run(b.ctx, chromedp.Evaluate[bool](redact))
	if err != nil {
		return nil, fmt.Errorf("apply screenshot redaction: %w", err)
	}
	if !applied {
		return nil, errors.New("screenshot redaction did not complete")
	}
	screenshot, err := chromedp.Run(b.ctx, chromedp.FullScreenshot(100))
	if err != nil {
		return nil, fmt.Errorf("capture redacted screenshot: %w", err)
	}
	if len(screenshot) < 8 || string(screenshot[:8]) != "\x89PNG\r\n\x1a\n" {
		return nil, errors.New("Chromium returned an invalid screenshot")
	}
	return screenshot, nil
}

func screenshotRedactionExpression(selectors []string) (string, error) {
	if selectors == nil {
		selectors = []string{}
	}
	selectorJSON, err := json.Marshal(selectors)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`(()=>{for(const selector of %s){let nodes=[];try{nodes=document.querySelectorAll(selector)}catch(_){continue}for(const node of nodes){if("value" in node){node.value="[REDACTED]"}node.removeAttribute("src");node.removeAttribute("href");if(!["INPUT","TEXTAREA"].includes(node.tagName)){node.textContent="[REDACTED]"}}}return true})()`, selectorJSON), nil
}

func (b *browserExecutor) Do(ctx context.Context, spec requestSpec) model.HTTPObservation {
	if spec.Browser != nil {
		return b.investigateBrowser(ctx, spec)
	}
	b.sequence++
	target := *b.base
	target.Path = joinTargetPath(b.base.Path, spec.Path)
	target.RawQuery = spec.Query.Encode()
	started := time.Now().UTC()
	if b.runtime == "R3" {
		interaction := `new Promise(resolve=>requestAnimationFrame(()=>{window.scrollBy({top:Math.min(96,Math.max(1,document.body.scrollHeight-window.innerHeight)),left:0,behavior:"auto"});resolve(true)}))`
		if _, err := chromedp.Run(b.ctx, chromedp.Evaluate[bool](interaction, chromedp.EvalAwaitPromise)); err != nil {
			finished := time.Now().UTC()
			return model.HTTPObservation{Sequence: b.sequence, ScenarioAction: spec.Action, Method: spec.Method, URL: target.String(), RequestHeaders: model.NewHeaders(http.Header{}), ResponseHeaders: model.NewHeaders(http.Header{}), StartedAt: started, FinishedAt: finished, Error: "R3 interaction preparation failed: " + err.Error(), Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "Chromium CDP fetch worker", ImplementationVer: "1", CapturedAt: finished, ConnectionAltered: true, ConnectionAlteredBy: b.alteredBy, TransportAttribution: workerTransportAttribution(b.alteredBy, "browser events only; worker transport fingerprint unavailable")}}
		}
	}
	headers := map[string]string{"Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}
	body := ""
	if spec.Form != nil {
		headers["Content-Type"] = "application/x-www-form-urlencoded"
		body = spec.Form.Encode()
	}
	result, err := browserFetch(b.ctx, target.String(), spec.Method, headers, body)
	if b.signer != nil && b.signer.Err() != nil {
		err = b.signer.Err()
	}
	finished := time.Now().UTC()
	requestHeaders := b.requestHeaders.Clone()
	for key, value := range headers {
		requestHeaders.Set(key, value)
	}
	responseHeaders := make(http.Header)
	for key, value := range result.Headers {
		responseHeaders.Set(key, value)
	}
	observedHeaders := model.NewHeaders(responseHeaders)
	observation := model.HTTPObservation{Sequence: b.sequence, ScenarioAction: spec.Action, Method: spec.Method, URL: target.String(), RequestHeaders: model.NewHeaders(requestHeaders), ResponseStatus: result.Status, ResponseHeaders: observedHeaders, Transport: targetTransport(observedHeaders, finished, b.alteredBy), RequestBytes: int64(len(body)), ResponseBytes: result.Bytes, StartedAt: started, FinishedAt: finished, Provenance: model.Provenance{Observer: model.PlaneWorker, Implementation: "Chromium CDP fetch worker", ImplementationVer: "1", CapturedAt: finished, ConnectionAltered: true, ConnectionAlteredBy: b.alteredBy, TransportAttribution: workerTransportAttribution(b.alteredBy, "browser events only; worker transport fingerprint unavailable")}}
	if err != nil {
		observation.Error = err.Error()
	} else if result.Error != "" {
		observation.Error = result.Error
	}
	if observation.Error == "" && b.runtime == "R3" {
		pathJSON, _ := json.Marshal(target.RequestURI())
		if _, historyErr := chromedp.Run(b.ctx, chromedp.Evaluate[bool](fmt.Sprintf(`(()=>{history.pushState({botrangeRuntime:"R3"},"",%s);return true})()`, pathJSON))); historyErr != nil {
			observation.Error = "R3 session history update failed: " + historyErr.Error()
		}
	}
	runtimeObservation, runtimeErr := b.captureRuntimeObservation()
	if runtimeErr != nil {
		if observation.Error == "" {
			observation.Error = "capture browser runtime state: " + runtimeErr.Error()
		}
	} else {
		observation.Runtime = runtimeObservation
	}
	select {
	case <-ctx.Done():
		observation.Error = ctx.Err().Error()
	default:
	}
	return observation
}

// Keep the JavaScript source constant. CDP serializes request data separately.
const browserFetchFunction = `async function(url, method, headers, body, maxBytes) {
  const started = performance.now();
  try {
    const response = await fetch(url, {method, headers, body: body === "" ? undefined : body, redirect: "manual", cache: "no-store"});
    let bytes = 0;
    if (response.body) {
      const reader = response.body.getReader();
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        bytes += part.value.byteLength;
        if (bytes > maxBytes) {
          await reader.cancel();
          break;
        }
      }
    } else {
      bytes = (await response.arrayBuffer()).byteLength;
    }
    return {
      status: response.status, headers: Object.fromEntries(response.headers.entries()),
      bytes, duration: performance.now() - started,
      error: bytes > maxBytes ? "decompressed response exceeded the 1048576-byte browser safety cap" : ""
    };
  } catch (error) {
    return {status: 0, headers: {}, bytes: 0, duration: performance.now() - started, error: String(error)};
  }
}`

func browserFetch(ctx context.Context, targetURL, method string, headers map[string]string, body string) (browserFetchResult, error) {
	receiver, err := chromedp.Run(ctx, chromedp.Evaluate[*runtime.RemoteObject]("globalThis"))
	if err != nil {
		return browserFetchResult{}, err
	}
	if receiver == nil || receiver.ObjectID == "" {
		return browserFetchResult{}, errors.New("browser context unavailable")
	}
	defer func() {
		_, _ = chromedp.Call(ctx, runtime.ReleaseObject, runtime.ReleaseObjectParams{ObjectID: receiver.ObjectID})
	}()
	opts := func(p *runtime.CallFunctionOnParams) {
		p.ObjectID = receiver.ObjectID
		await := true
		p.AwaitPromise = &await
	}
	return chromedp.Run(ctx, chromedp.CallFunctionOn[browserFetchResult](browserFetchFunction, opts, targetURL, method, headers, body, maxBrowserResponseBytes))
}

// ProbeBrowserDecompression runs the production streaming fetch expression in
// a real headed Chromium process and succeeds only when Chromium stops reading
// a decoded response after crossing the browser safety cap.
func ProbeBrowserDecompression(parent context.Context, targetURL string) (int64, error) {
	chrome := findChrome()
	if chrome == "" {
		return 0, errors.New("Chromium executable not installed in worker image")
	}
	var xvfb *exec.Cmd
	if os.Getenv("DISPLAY") == "" {
		binary, err := exec.LookPath("Xvfb")
		if err != nil {
			return 0, errors.New("headed browser conformance requires DISPLAY or Xvfb")
		}
		xvfb = exec.Command(binary, ":99", "-screen", "0", "1280x720x24", "-nolisten", "tcp")
		xvfb.Stdout, xvfb.Stderr = os.Stderr, os.Stderr
		if err := xvfb.Start(); err != nil {
			return 0, fmt.Errorf("start Xvfb: %w", err)
		}
		_ = os.Setenv("DISPLAY", ":99")
		defer func() {
			_ = xvfb.Process.Kill()
			_, _ = xvfb.Process.Wait()
		}()
	}
	options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome), chromedp.Flag("headless", false), chromedp.Flag("disable-gpu", true), chromedp.Flag("disable-quic", true), chromedp.Flag("disable-background-networking", true), chromedp.Flag("disable-component-update", true), chromedp.Flag("disable-sync", true), chromedp.Flag("metrics-recording-only", true), chromedp.Flag("no-first-run", true), chromedp.Flag("no-default-browser-check", true), chromedp.Flag("no-sandbox", true), chromedp.Flag("disable-dev-shm-usage", true))
	allocator, cancelAllocator := chromedp.NewExecAllocator(parent, options...)
	defer cancelAllocator()
	ctx, cancelContext := chromedp.NewContext(allocator)
	defer cancelContext()
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return 0, err
	}
	origin := *parsed
	origin.Path, origin.RawQuery, origin.Fragment = "/", "", ""
	if _, err := chromedp.Run(ctx, chromedp.Navigate(origin.String())); err != nil {
		return 0, fmt.Errorf("start Chromium conformance page: %w", err)
	}
	result, err := browserFetch(ctx, targetURL, http.MethodGet, map[string]string{}, "")
	if err != nil {
		return 0, fmt.Errorf("run Chromium decompression probe: %w", err)
	}
	if result.Error != "decompressed response exceeded the 1048576-byte browser safety cap" {
		return result.Bytes, fmt.Errorf("browser decompression cap did not fail closed: status=%d bytes=%d error=%q", result.Status, result.Bytes, result.Error)
	}
	if result.Bytes <= maxBrowserResponseBytes {
		return result.Bytes, fmt.Errorf("browser reported cap before crossing it: bytes=%d", result.Bytes)
	}
	return result.Bytes, nil
}

func findChrome() string {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "Google Chrome"} {
		if value, err := exec.LookPath(name); err == nil {
			return value
		}
	}
	for _, value := range []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/chromium"} {
		if _, err := os.Stat(value); err == nil {
			return value
		}
	}
	return ""
}

var _ = strings.Builder{}
