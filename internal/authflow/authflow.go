package authflow

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/webdecoy/botrange/internal/tlsboundary"
)

const Schema = "auth-replay.v1"

const MFAReadyMarker = "BOTRANGE_MFA_READY"

const maxMFACodeBytes = 128

type MFAProvider func(context.Context, int) ([]byte, error)

var secretReference = regexp.MustCompile(`^\{\{secret:([A-Z][A-Z0-9_]{0,63})\}\}$`)

type Recording struct {
	Title string `json:"title"`
	Steps []Step `json:"steps"`
}

type Step struct {
	Type      string     `json:"type"`
	URL       string     `json:"url,omitempty"`
	Selectors [][]string `json:"selectors,omitempty"`
	Value     string     `json:"value,omitempty"`
	Key       string     `json:"key,omitempty"`
	Width     int        `json:"width,omitempty"`
	Height    int        `json:"height,omitempty"`
	Timeout   int        `json:"timeout,omitempty"`
}

type Validation struct {
	SecretNames []string `json:"secret_names"`
	NeedsMFA    bool     `json:"needs_mfa"`
	StepCount   int      `json:"step_count"`
}

type Input struct {
	PublicOrigin             string `json:"public_origin"`
	InternalOrigin           string `json:"internal_origin"`
	ProxyURL                 string `json:"proxy_url"`
	EgressCertificateSPKIPin string `json:"egress_certificate_spki_pin,omitempty"`
	CellID                   string `json:"cell_id"`
	SuccessSelector          string `json:"success_selector"`
	Timeout                  int    `json:"timeout_seconds"`
	InteractiveMFA           bool   `json:"interactive_mfa"`
}

type Result struct {
	Schema           string    `json:"schema"`
	CompletedAt      time.Time `json:"completed_at"`
	Authenticated    bool      `json:"authenticated"`
	StepsExecuted    int       `json:"steps_executed"`
	FinalPath        string    `json:"final_path"`
	CookiesPersisted bool      `json:"cookies_persisted"`
	InteractiveMFA   bool      `json:"interactive_mfa"`
	MFACompleted     bool      `json:"mfa_completed"`
	Limitations      []string  `json:"limitations"`
}

func Read(path, publicOrigin string) (Recording, Validation, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Recording{}, Validation{}, err
	}
	var recording Recording
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&recording); err != nil {
		return Recording{}, Validation{}, fmt.Errorf("decode Chrome Recorder JSON: %w", err)
	}
	validation, err := Validate(recording, publicOrigin)
	return recording, validation, err
}

func Validate(recording Recording, publicOrigin string) (Validation, error) {
	origin, err := url.Parse(publicOrigin)
	if err != nil || origin.Scheme == "" || origin.Host == "" || origin.Path != "" && origin.Path != "/" {
		return Validation{}, errors.New("public origin must contain only an HTTP or HTTPS origin")
	}
	if origin.Scheme != "http" && origin.Scheme != "https" {
		return Validation{}, errors.New("public origin must be HTTP or HTTPS")
	}
	if len(recording.Steps) == 0 || len(recording.Steps) > 100 {
		return Validation{}, errors.New("recording must contain 1..100 bounded steps")
	}
	secrets := map[string]bool{}
	validation := Validation{StepCount: len(recording.Steps)}
	for index, step := range recording.Steps {
		prefix := fmt.Sprintf("step %d", index+1)
		switch step.Type {
		case "setViewport":
			if step.Width < 320 || step.Width > 2560 || step.Height < 240 || step.Height > 1600 {
				return Validation{}, fmt.Errorf("%s viewport exceeds compiled limits", prefix)
			}
		case "navigate":
			target, parseErr := url.Parse(step.URL)
			if parseErr != nil || !sameOrigin(origin, target) || target.User != nil || target.Fragment != "" {
				return Validation{}, fmt.Errorf("%s navigation must use the exact configured origin without userinfo or fragment", prefix)
			}
			for name := range target.Query() {
				if sensitiveName(name) {
					return Validation{}, fmt.Errorf("%s URL contains sensitive query key %q", prefix, name)
				}
			}
		case "click", "waitForElement":
			if _, selectErr := cssSelector(step.Selectors); selectErr != nil {
				return Validation{}, fmt.Errorf("%s: %w", prefix, selectErr)
			}
		case "change":
			if _, selectErr := cssSelector(step.Selectors); selectErr != nil {
				return Validation{}, fmt.Errorf("%s: %w", prefix, selectErr)
			}
			match := secretReference.FindStringSubmatch(step.Value)
			if len(match) != 2 {
				return Validation{}, fmt.Errorf("%s change value must be a {{secret:ENV_NAME}} reference, never a literal", prefix)
			}
			secrets[match[1]] = true
		case "keyDown", "keyUp":
			if !allowedKey(step.Key) {
				return Validation{}, fmt.Errorf("%s key %q is not allowed", prefix, step.Key)
			}
		case "botrangeMFA":
			if _, selectErr := cssSelector(step.Selectors); selectErr != nil {
				return Validation{}, fmt.Errorf("%s: %w", prefix, selectErr)
			}
			if step.Value != "" {
				return Validation{}, fmt.Errorf("%s must not contain an MFA code or other literal value", prefix)
			}
			validation.NeedsMFA = true
		default:
			return Validation{}, fmt.Errorf("%s type %q is not supported by the bounded recorder replay", prefix, step.Type)
		}
	}
	for name := range secrets {
		validation.SecretNames = append(validation.SecretNames, name)
	}
	sort.Strings(validation.SecretNames)
	return validation, nil
}

func Replay(parent context.Context, recording Recording, input Input) (Result, error) {
	if input.Timeout < 1 || input.Timeout > 300 {
		return Result{}, errors.New("auth replay timeout must be 1..300 seconds")
	}
	if err := ValidateSuccessSelector(input.SuccessSelector); err != nil {
		return Result{}, err
	}
	validation, err := Validate(recording, input.PublicOrigin)
	if err != nil {
		return Result{}, err
	}
	if validation.NeedsMFA && !input.InteractiveMFA {
		return Result{}, errors.New("interactive MFA completion was not explicitly enabled")
	}
	internalOrigin, err := url.Parse(input.InternalOrigin)
	if err != nil || (internalOrigin.Scheme != "http" && internalOrigin.Scheme != "https") || internalOrigin.Host == "" {
		return Result{}, errors.New("isolated internal origin must be an absolute HTTP or HTTPS origin")
	}
	if internalOrigin.Scheme == "https" {
		if err := tlsboundary.ValidateSPKIPin(input.EgressCertificateSPKIPin); err != nil {
			return Result{}, err
		}
	}
	ctx, cancelTimeout := context.WithTimeout(parent, time.Duration(input.Timeout)*time.Second)
	defer cancelTimeout()
	xvfb, err := startXvfb()
	if err != nil {
		return Result{}, err
	}
	if xvfb != nil {
		defer func() { _ = xvfb.Process.Kill(); _, _ = xvfb.Process.Wait() }()
	}
	chrome := chromePath()
	if chrome == "" {
		return Result{}, errors.New("Chromium executable not installed")
	}
	options := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome), chromedp.Flag("headless", false), chromedp.Flag("disable-gpu", true), chromedp.Flag("disable-quic", true), chromedp.Flag("disable-background-networking", true), chromedp.Flag("disable-component-update", true), chromedp.Flag("disable-sync", true), chromedp.Flag("no-first-run", true), chromedp.Flag("no-default-browser-check", true), chromedp.Flag("no-sandbox", true), chromedp.Flag("disable-dev-shm-usage", true), chromedp.ProxyServer(input.ProxyURL))
	if internalOrigin.Scheme == "https" {
		options = append(options, chromedp.Flag("ignore-certificate-errors-spki-list", input.EgressCertificateSPKIPin))
	}
	allocator, cancelAllocator := chromedp.NewExecAllocator(ctx, options...)
	defer cancelAllocator()
	browser, cancelBrowser := chromedp.NewContext(allocator)
	defer cancelBrowser()
	if _, err := chromedp.Call(browser, network.Enable, network.EnableParams{}); err != nil {
		return Result{}, err
	}
	if _, err := chromedp.Call(browser, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"X-BotRange-Cell": input.CellID}}); err != nil {
		return Result{}, err
	}
	return ReplayInBrowserWithMFA(browser, recording, input, os.Stdin, os.Stderr)
}

func ReplayInBrowser(browser context.Context, recording Recording, input Input) (Result, error) {
	return ReplayInBrowserWithMFA(browser, recording, input, nil, nil)
}

func ReplayInBrowserWithMFA(browser context.Context, recording Recording, input Input, mfaReader io.Reader, mfaWriter io.Writer) (Result, error) {
	successSelector, err := cssSelector([][]string{{input.SuccessSelector}})
	if err != nil {
		return Result{}, fmt.Errorf("authentication success selector: %w", err)
	}
	validation, err := Validate(recording, input.PublicOrigin)
	if err != nil {
		return Result{}, err
	}
	if validation.NeedsMFA && (!input.InteractiveMFA || mfaReader == nil || mfaWriter == nil) {
		return Result{}, errors.New("interactive MFA completion requires an explicitly enabled one-time input channel")
	}
	publicOrigin, _ := url.Parse(input.PublicOrigin)
	internalOrigin, err := url.Parse(input.InternalOrigin)
	if err != nil || internalOrigin.Scheme != "http" || internalOrigin.Host == "" {
		return Result{}, errors.New("isolated internal origin must be an absolute HTTP origin")
	}
	executed := 0
	mfaCompleted := false
	for index, step := range recording.Steps {
		var action chromedp.Action[chromedp.Void]
		switch step.Type {
		case "setViewport":
			action = chromedp.EmulateViewport(int64(step.Width), int64(step.Height))
		case "navigate":
			target, _ := url.Parse(step.URL)
			target.Scheme, target.Host = internalOrigin.Scheme, internalOrigin.Host
			action = chromedp.Navigate(target.String())
		case "click":
			selector, _ := cssSelector(step.Selectors)
			action = chromedp.Click(selector)
		case "change":
			selector, _ := cssSelector(step.Selectors)
			name := secretReference.FindStringSubmatch(step.Value)[1]
			value, ok := os.LookupEnv(name)
			if !ok || value == "" {
				return Result{}, fmt.Errorf("required secret environment variable %s is unavailable", name)
			}
			action = chromedp.SetValue(selector, value)
		case "waitForElement":
			selector, _ := cssSelector(step.Selectors)
			action = chromedp.WaitVisible(selector)
		case "keyDown", "keyUp":
			if step.Type == "keyDown" {
				action = chromedp.KeyEvent(step.Key)
			}
		case "botrangeMFA":
			selector, _ := cssSelector(step.Selectors)
			if _, err := fmt.Fprintf(mfaWriter, "%s step=%d\n", MFAReadyMarker, index+1); err != nil {
				return Result{}, fmt.Errorf("signal MFA readiness: %w", err)
			}
			code, err := ReadMFACode(mfaReader)
			if err != nil {
				return Result{}, fmt.Errorf("read one-time MFA code: %w", err)
			}
			codeValue := string(code)
			zero(code)
			action = chromedp.SetValue(selector, codeValue)
			mfaCompleted = true
		}
		if action != nil {
			if _, err := chromedp.Run(browser, action); err != nil {
				return Result{}, fmt.Errorf("execute recorder step %d (%s): %w", executed+1, step.Type, err)
			}
			executed++
		}
	}
	if _, err := chromedp.Run(browser, chromedp.WaitVisible(successSelector)); err != nil {
		return Result{}, fmt.Errorf("authentication success selector was not visible: %w", err)
	}
	finalURL, err := chromedp.Run(browser, chromedp.Location())
	if err != nil {
		return Result{}, err
	}
	final, _ := url.Parse(finalURL)
	if final != nil && final.Host == internalOrigin.Host {
		final.Scheme, final.Host = publicOrigin.Scheme, publicOrigin.Host
	}
	return Result{Schema: Schema, CompletedAt: time.Now().UTC(), Authenticated: true, StepsExecuted: executed, FinalPath: final.RequestURI(), CookiesPersisted: false, InteractiveMFA: validation.NeedsMFA, MFACompleted: mfaCompleted, Limitations: []string{"The browser profile and session cookies are destroyed with the isolated worker.", "The one-time MFA code is accepted only through worker standard input and is not persisted by BotRange.", "This replay result is not a detector finding and is not included in scoring."}}, nil
}

func ReadMFACode(reader io.Reader) ([]byte, error) {
	buffered := bufio.NewReaderSize(reader, maxMFACodeBytes+2)
	value, err := buffered.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(value) > maxMFACodeBytes+1 {
		zero(value)
		return nil, fmt.Errorf("MFA code exceeds %d bytes", maxMFACodeBytes)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		zero(value)
		return nil, err
	}
	value = bytesTrimLine(value)
	if len(value) == 0 {
		return nil, errors.New("MFA code is empty")
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			zero(value)
			return nil, errors.New("MFA code contains a control character")
		}
	}
	return value, nil
}

func bytesTrimLine(value []byte) []byte {
	for len(value) > 0 && (value[len(value)-1] == '\n' || value[len(value)-1] == '\r') {
		value = value[:len(value)-1]
	}
	return value
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func ValidateSuccessSelector(value string) error {
	if _, err := cssSelector([][]string{{value}}); err != nil {
		return fmt.Errorf("authentication success selector: %w", err)
	}
	return nil
}

func cssSelector(groups [][]string) (string, error) {
	for _, group := range groups {
		for _, selector := range group {
			selector = strings.TrimSpace(selector)
			if selector != "" && len(selector) <= 512 && !strings.HasPrefix(selector, "aria/") && !strings.HasPrefix(selector, "text/") && !strings.HasPrefix(selector, "xpath/") && !strings.HasPrefix(selector, "pierce/") {
				return selector, nil
			}
		}
	}
	return "", errors.New("at least one bounded CSS selector is required")
}

func sameOrigin(left, right *url.URL) bool {
	return right != nil && strings.EqualFold(left.Scheme, right.Scheme) && strings.EqualFold(left.Host, right.Host)
}

func sensitiveName(name string) bool {
	name = strings.ToLower(name)
	for _, value := range []string{"password", "passwd", "token", "secret", "cookie", "code", "otp", "key"} {
		if strings.Contains(name, value) {
			return true
		}
	}
	return false
}

func allowedKey(key string) bool {
	switch key {
	case "Enter", "Tab", "Escape", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight":
		return true
	default:
		return false
	}
}

func startXvfb() (*exec.Cmd, error) {
	if os.Getenv("DISPLAY") != "" {
		return nil, nil
	}
	binary, err := exec.LookPath("Xvfb")
	if err != nil {
		return nil, errors.New("headed authentication replay requires DISPLAY or Xvfb")
	}
	command := exec.Command(binary, ":99", "-screen", "0", "1280x720x24", "-nolisten", "tcp")
	command.Stdout, command.Stderr = os.Stderr, os.Stderr
	if err := command.Start(); err != nil {
		return nil, err
	}
	_ = os.Setenv("DISPLAY", ":99")
	return command, nil
}

func chromePath() string {
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if path, err := exec.LookPath(name); err == nil {
			return filepath.Clean(path)
		}
	}
	return ""
}
