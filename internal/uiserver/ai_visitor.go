package uiserver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/modelaction"
	"github.com/webdecoy/botrange/internal/modelprovider"
	"github.com/webdecoy/botrange/internal/reference"
	"github.com/webdecoy/botrange/internal/sitecheck"
)

// visitTarget carries out the model's actions and remembers how each was
// answered, one entry per action that sent a request.
type visitTarget interface {
	modelprovider.ActionClient
	answers() ([]int, []string, []string)
}

// Without a site address, each visit gets its own reference store. Dispatch
// the four CLI visitor tools directly to its handler so there is no listener.
type storeVisit struct {
	store    http.Handler
	statuses []int
}

func (v *storeVisit) Call(ctx context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	var path string
	switch action.Name {
	case "finish":
		return modelaction.Feedback{State: "finished"}, nil
	case "catalog":
		path = "/catalog"
	case "search":
		path = "/search?q=" + url.QueryEscape(action.Params["query"])
	case "open_product":
		path = "/products/" + url.PathEscape(action.Params["id"])
	default:
		return modelaction.Feedback{}, errors.New("unknown store action")
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	w := httptest.NewRecorder()
	v.store.ServeHTTP(w, r)
	v.statuses = append(v.statuses, w.Code)
	return modelaction.Feedback{State: "executed", RequestCount: 1, ResponseBytes: int64(w.Body.Len()), ResponseStatuses: []int{w.Code}}, nil
}

func (v *storeVisit) answers() ([]int, []string, []string) { return v.statuses, nil, nil }

// siteVisit carries out the same four actions on a site the user entered.
// The model still chooses only an action, a search phrase and a product
// number. It never receives an address or page content, so BotRange decides
// which page each action requests:
//
//   - catalog requests the entered page and reads its links;
//   - search submits the entered page's search form, or adds q= to its address;
//   - open_product requests one of the pages the entered page links to.
//
// Every request is a GET on the entered site with Chrome's headers.
type siteVisit struct {
	get   func(context.Context, *url.URL) (sitecheck.Response, error)
	start *url.URL
	// repeat above 1 sends each action's request that many times in a row.
	repeat   int
	home     *sitecheck.Response
	links    []string
	statuses []int
	pages    []string
	// findings says how the site answered each action, in sitecheck's terms:
	// allowed, challenged, blocked or inconclusive, with the reason and any
	// bot defense the response showed.
	findings []string
}

const siteVisitLinks = 50

func (v *siteVisit) answers() ([]int, []string, []string) { return v.statuses, v.pages, v.findings }

// load requests the entered page once and keeps its links for later actions.
func (v *siteVisit) load(ctx context.Context) (sitecheck.Response, error) {
	page, err := v.get(ctx, v.start)
	if err != nil {
		return page, err
	}
	if page.Status >= 200 && page.Status < 300 {
		v.home, v.links = &page, sitecheck.PageLinks(page, siteVisitLinks)
	}
	return page, nil
}

func (v *siteVisit) Call(ctx context.Context, action modelaction.Action) (modelaction.Feedback, error) {
	if action.Name == "finish" {
		return modelaction.Feedback{State: "finished"}, nil
	}
	requests, size := 0, int64(0)
	var page sitecheck.Response
	var err error
	target := v.start
	switch action.Name {
	case "catalog":
		requests++
		page, err = v.load(ctx)
	case "search", "open_product":
		if v.home == nil {
			// The model skipped the catalog, so read the entered page first.
			requests++
			if page, err = v.load(ctx); err != nil || v.home == nil {
				break
			}
			size += int64(len(page.Body))
		}
		if action.Name == "search" {
			target, err = sitecheck.SearchURL(*v.home, action.Params["query"])
		} else if len(v.links) > 0 {
			target, err = url.Parse(v.links[productIndex(action.Params["id"], len(v.links))])
		}
		if err != nil {
			return modelaction.Feedback{}, errors.New("could not address the site action")
		}
		requests++
		page, err = v.get(ctx, target)
	default:
		return modelaction.Feedback{}, errors.New("unknown site action")
	}
	if err != nil {
		return modelaction.Feedback{}, errors.New("the site did not answer")
	}
	size += int64(len(page.Body))
	// In a burst the same request follows at once. The answer reported is the
	// first one the site did not allow, or the last if it allowed them all.
	burst := []string{strconv.Itoa(page.Status)}
	codes := []int{page.Status}
	for sent := 1; sent < v.repeat; sent++ {
		again, err := v.get(ctx, target)
		if err != nil {
			burst = append(burst, "no answer")
			break
		}
		requests++
		size += int64(len(again.Body))
		burst, codes = append(burst, strconv.Itoa(again.Status)), append(codes, again.Status)
		if outcome, _ := sitecheck.Classify(page); outcome == sitecheck.Allowed {
			page = again
		}
	}
	outcome, reason := sitecheck.Classify(page)
	finding := string(outcome) + ": " + reason
	if defenses := sitecheck.DefensesSeen(page); len(defenses) > 0 {
		finding += "; defenses seen: " + strings.Join(defenses, ", ")
	}
	if len(burst) > 1 {
		finding += "; " + strconv.Itoa(len(burst)) + " requests in a row answered HTTP " + strings.Join(burst, ", ")
	}
	v.statuses, v.pages, v.findings = append(v.statuses, page.Status), append(v.pages, page.URL), append(v.findings, finding)
	return modelaction.Feedback{State: "executed", RequestCount: requests, ResponseBytes: size, ResponseStatuses: codes}, nil
}

// productIndex turns the product ID the model chose into one of count links.
// IDs 1, 2, 3 are the first, second and third link. Any other text still
// selects the same link every time it is given.
func productIndex(id string, count int) int {
	if n, err := strconv.Atoi(id); err == nil && n >= 1 {
		return (n - 1) % count
	}
	sum := 0
	for _, b := range []byte(id) {
		sum = (sum*31 + int(b)) % count
	}
	return sum
}

// visitTest is one way the harness can run a visit on an entered site. Each
// differs from the first, "chrome", in one respect, so a change in how the
// site answers has one cause.
type visitTest struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// says describes the requests to the model that writes the analysis.
	says   string
	probe  sitecheck.Probe
	repeat int
	// deep starts the visit on an inner page an earlier run reached.
	deep bool
}

const visitBurst = 5

var visitTests = []visitTest{
	{ID: "chrome", Name: "Chrome headers", probe: sitecheck.ProbeChrome,
		says: "every request was a GET with Chrome's headers and TLS handshake, no browser and no AI name in the User-Agent"},
	{ID: "ai-agent", Name: "Named AI agent", probe: sitecheck.ProbeAIAgent,
		says: "every request was a GET from a plain HTTP client whose User-Agent names ChatGPT's browsing agent, from an address its operator does not own"},
	{ID: "script", Name: "Plain script", probe: sitecheck.ProbeScript,
		says: "every request was a GET from a plain HTTP client that says it is curl"},
	{ID: "burst", Name: "Burst of requests", probe: sitecheck.ProbeChrome, repeat: visitBurst,
		says: "Chrome's headers and TLS handshake, with each action's request sent 5 times in a row without a pause"},
	{ID: "deep-link", Name: "Deep link first", probe: sitecheck.ProbeChrome, deep: true,
		says: "Chrome's headers and TLS handshake, starting on an inner page an earlier run reached and never requesting the entered page"},
}

// visitRun is one finished run in a series.
type visitRun struct {
	Test     visitTest `json:"test"`
	Outcome  string    `json:"outcome"`
	Statuses []int     `json:"statuses"`
	// lines and pages are kept for later runs: lines for the model's
	// comparison, pages for the deep-link test.
	lines []string
	pages []string
}

// visitSeries is the runs made so far on one entered site.
type visitSeries struct {
	target string
	runs   []visitRun
}

// deepPage is the first page an earlier run reached whose path is not the
// entered page's.
func (s *visitSeries) deepPage(site *url.URL) *url.URL {
	for _, run := range s.runs {
		for _, address := range run.pages {
			page, err := url.Parse(address)
			if err == nil && strings.TrimSuffix(page.Path, "/") != strings.TrimSuffix(site.Path, "/") {
				return page
			}
		}
	}
	return nil
}

// remaining lists the tests not yet run in this series, in menu order.
func (s *visitSeries) remaining(site *url.URL) []visitTest {
	left := []visitTest{}
	for _, test := range visitTests {
		done := false
		for _, run := range s.runs {
			done = done || run.Test.ID == test.ID
		}
		if !done && (!test.deep || s.deepPage(site) != nil) {
			left = append(left, test)
		}
	}
	return left
}

var nextTestLine = regexp.MustCompile(`(?im)^\W*next test\W*:\W*([a-z-]+)\W*$`)

func (v *viewer) aiVisitor(w http.ResponseWriter, r *http.Request, endpoint string) {
	var input struct {
		Model string `json:"model"`
		URL   string `json:"url"`
		Test  string `json:"test"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "Choose an LM Studio language model.", http.StatusBadRequest)
		return
	}
	var site *url.URL
	if input.URL != "" {
		var err error
		if site, err = sitecheck.NormalizeTarget(input.URL); err != nil {
			http.Error(w, "Enter an HTTP or HTTPS site address without credentials.", http.StatusBadRequest)
			return
		}
	}
	var seedBytes [8]byte
	rand.Read(seedBytes[:])
	seed := max(uint64(1), binary.BigEndian.Uint64(seedBytes[:]))
	provider, err := modelprovider.NewStoreVisitor(input.Model, seed, endpoint)
	if err != nil {
		http.Error(w, "Choose a valid LM Studio model ID.", http.StatusBadRequest)
		return
	}
	defer provider.Close()
	if !v.checking.CompareAndSwap(false, true) {
		http.Error(w, "Another check is running.", http.StatusConflict)
		return
	}
	defer v.checking.Store(false)
	// A request without a test starts a new series with the first test. A
	// request that names one continues the series on the same site, and only
	// with a test that series has not run.
	test := visitTests[0]
	if input.Test == "" {
		v.visits = nil
		if site != nil {
			v.visits = &visitSeries{target: site.String()}
		}
	} else {
		found := false
		if site != nil && v.visits != nil && v.visits.target == site.String() {
			for _, left := range v.visits.remaining(site) {
				if left.ID == input.Test {
					test, found = left, true
				}
			}
		}
		if !found {
			http.Error(w, "Start a new visit to this site before running that test.", http.StatusConflict)
			return
		}
	}
	limits := model.ModelLimits{MaxTurns: 8, MaxInputTokens: 24000, MaxOutputTokens: 4000, TimeoutSeconds: 120}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(200 * time.Second))
	var visit visitTarget
	cell := "workbench-store"
	if site != nil {
		visitor, err := sitecheck.NewVisitor(test.probe)
		if err != nil {
			http.Error(w, "Could not prepare the site visitor.", http.StatusInternalServerError)
			return
		}
		defer visitor.Close()
		start := site
		if test.deep {
			start = v.visits.deepPage(site)
		}
		visit, cell = &siteVisit{get: visitor.Get, start: start, repeat: test.repeat}, "workbench-site"
	} else {
		store, err := reference.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			http.Error(w, "Could not start the built-in store.", http.StatusInternalServerError)
			return
		}
		visit = &storeVisit{store: store.Handler()}
	}
	session, runErr := modelprovider.Run(r.Context(), provider, visit, modelprovider.SessionInput{
		CellID: cell, Trial: 1, Seed: seed, Provider: "lmstudio", Model: input.Model,
		Endpoint: endpoint, CredentialSource: "none", Limits: limits,
	})
	if runErr != nil && session.Outcome == "" {
		http.Error(w, "Could not start the AI visitor.", http.StatusInternalServerError)
		return
	}
	detail := ""
	if errors.Is(runErr, modelprovider.ErrMultipleToolCalls) {
		detail = fmt.Sprintf("On turn %d, the model requested multiple actions. The visitor stopped before executing that batch.", len(session.Turns)+1)
	}
	statuses, pages, findings := visit.answers()
	lines := actionLines(session, statuses, findings)
	target := ""
	var earlier []visitRun
	var left []visitTest
	if site != nil {
		target, earlier = site.String(), v.visits.runs
		v.visits.runs = append(v.visits.runs, visitRun{Test: test, Outcome: session.Outcome, Statuses: statuses, lines: lines, pages: pages})
		left = v.visits.remaining(site)
	}
	// The same model writes up the visit from a bounded summary: actions,
	// status codes and how each answer was classified, for this run and the
	// earlier ones in the series. It gets no address, page content or tools,
	// and a failure here leaves the visit intact. It also picks the next
	// test, but only from the ones the harness lists.
	analysis := ""
	var next *struct {
		visitTest
		By string `json:"by"`
	}
	if len(left) > 0 {
		next = &struct {
			visitTest
			By string `json:"by"`
		}{left[0], "harness"}
	}
	if len(session.Turns) > 0 && r.Context().Err() == nil {
		analysisCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		text, usage, err := provider.Analyze(analysisCtx, visitSummary(site != nil, test, session, lines, earlier, left), 1200)
		cancel()
		if err == nil {
			if picks := nextTestLine.FindAllStringSubmatch(text, -1); len(picks) > 0 {
				for _, candidate := range left {
					if candidate.ID == strings.ToLower(picks[len(picks)-1][1]) {
						next.visitTest, next.By = candidate, "model"
					}
				}
				text = strings.TrimSpace(nextTestLine.ReplaceAllString(text, ""))
			}
			analysis = text
			session.Usage.InputTokens += usage.InputTokens
			session.Usage.OutputTokens += usage.OutputTokens
			session.Usage.TotalTokens += usage.TotalTokens
		}
	}
	var runs []visitRun
	var ran *visitTest
	if site != nil {
		runs, ran = v.visits.runs, &test
	}
	json.NewEncoder(w).Encode(struct {
		Detail   string                `json:"detail,omitempty"`
		Session  modelprovider.Session `json:"session"`
		Statuses []int                 `json:"statuses"`
		Target   string                `json:"target,omitempty"`
		Pages    []string              `json:"pages,omitempty"`
		Findings []string              `json:"findings,omitempty"`
		Analysis string                `json:"analysis,omitempty"`
		Test     *visitTest            `json:"test,omitempty"`
		Runs     []visitRun            `json:"runs,omitempty"`
		Next     any                   `json:"next,omitempty"`
	}{detail, session, statuses, target, pages, findings, analysis, ran, runs, nextOrNil(next)})
}

func nextOrNil[T any](next *T) any {
	if next == nil {
		return nil
	}
	return next
}

// actionLines is one line per action: its number, name, status and how the
// site answered. It names no address and no search phrase.
func actionLines(session modelprovider.Session, statuses []int, findings []string) []string {
	lines, answered := []string{}, 0
	for _, turn := range session.Turns {
		line := fmt.Sprintf("%d. %s", turn.Sequence, turn.Action)
		if turn.Action != "finish" && answered < len(statuses) {
			line += fmt.Sprintf(": HTTP %d", statuses[answered])
			if answered < len(findings) {
				line += ", " + findings[answered]
			}
			answered++
		}
		lines = append(lines, line)
	}
	return lines
}

// visitSummary is everything the model reads to write its analysis.
func visitSummary(site bool, test visitTest, session modelprovider.Session, lines []string, earlier []visitRun, left []visitTest) string {
	var b strings.Builder
	if !site {
		b.WriteString("Target: BotRange's built-in reference store, a practice target with no bot defenses. Its answers say nothing about any real site.\n")
	} else {
		b.WriteString("Target: a site the operator entered.\n")
		for index, run := range earlier {
			fmt.Fprintf(&b, "Earlier run %d, test %q: %s. Outcome: %s.\n", index+1, run.Test.ID, run.Test.says, run.Outcome)
			for _, line := range run.lines {
				b.WriteString("  " + line + "\n")
			}
		}
		fmt.Fprintf(&b, "This run, test %q: %s.\n", test.ID, test.says)
	}
	fmt.Fprintf(&b, "Visit outcome: %s", session.Outcome)
	if session.Reason != "" {
		fmt.Fprintf(&b, " (%s)", session.Reason)
	}
	b.WriteString("\nActions in order:\n" + strings.Join(lines, "\n") + "\n")
	if site {
		b.WriteString("Meaning of the actions on this site: catalog requested the starting page, search submitted its search, open_product requested a page it links to.\n")
		if len(earlier) > 0 {
			b.WriteString("Compare this run with the earlier ones and say what the one change did.\n")
			// Tests share one address, so a site that began refusing it during an
			// earlier test may still be refusing it now.
			b.WriteString("All runs came from the same address within minutes. If this run was refused from its first request, the site may still be refusing the address because of an earlier run: say so, and do not credit the refusal to this run's change.\n")
		}
		if len(left) > 0 {
			b.WriteString("Tests the harness can run next:\n")
			for _, option := range left {
				fmt.Fprintf(&b, "- %s: %s\n", option.ID, option.says)
			}
			b.WriteString("Recommend exactly one of them, say why, and end your answer with a last line of the form: Next test: <id>\n")
		} else {
			b.WriteString("The harness has no further test to run. Do not recommend one it cannot run; give the conclusion across all runs.\n")
		}
	}
	return b.String()
}
