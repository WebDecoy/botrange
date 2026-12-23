package uiserver

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/webdecoy/botrange/internal/modelprovider"
)

const analysisReply = `{"id":"a1","status":"completed","output":[{"type":"reasoning","content":[]},{"type":"message","content":[{"type":"output_text","text":"The site served every page."}]}],"usage":{"input_tokens":50,"output_tokens":9,"total_tokens":59}}`

func TestAIVisitorUsesSelectedModelAndReferenceStore(t *testing.T) {
	turn := 0
	lm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model string            `json:"model"`
			Tools []json.RawMessage `json:"tools"`
			Input []struct {
				Type   string
				CallID string `json:"call_id"`
			} `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Model != "test/visitor" || r.URL.Path != "/v1/responses" {
			t.Errorf("unexpected provider call: %s, %+v, %v", r.URL.Path, body, err)
		}
		if len(body.Tools) == 0 {
			fmt.Fprint(w, analysisReply)
			return
		}
		if turn == 2 {
			calls := []string{}
			for _, item := range body.Input {
				if item.Type == "function_call" || item.Type == "function_call_output" {
					calls = append(calls, item.CallID)
				}
			}
			if strings.Join(calls, ",") != "c1,c1,p1,p1" {
				t.Errorf("unexpected tool history: %v", calls)
			}
		}
		if turn == 1 {
			turn++
			output := []map[string]string{}
			for id := 1; id <= 4; id++ {
				output = append(output, map[string]string{"type": "function_call", "name": "open_product", "call_id": fmt.Sprintf("p%d", id), "arguments": fmt.Sprintf(`{"id":"%d"}`, id)})
			}
			json.NewEncoder(w).Encode(map[string]any{"id": "products", "status": "completed", "output": output, "usage": map[string]int{"input_tokens": 610, "output_tokens": 142, "total_tokens": 752}})
			return
		}
		action := "finish"
		if turn == 0 {
			action = "catalog"
		}
		turn++
		fmt.Fprintf(w, `{"id":"r%d","status":"completed","output":[{"type":"function_call","call_id":"c%d","name":%q,"arguments":"{}"}],"usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}`, turn, turn, action)
	}))
	defer lm.Close()
	v := &viewer{}
	req := httptest.NewRequest("POST", "/api/ai-visitor", strings.NewReader(`{"model":"test/visitor"}`))
	resp := httptest.NewRecorder()
	v.aiVisitor(resp, req, lm.URL+"/v1/responses")
	var result struct {
		Session  modelprovider.Session
		Statuses []int
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
		t.Fatal(resp.Body.String(), err)
	}
	if resp.Code != 200 || result.Session.Outcome != "completed" || result.Session.Model != "test/visitor" || len(result.Session.Turns) != 3 || result.Session.Turns[1].Action != "open_product" || result.Session.Usage.TotalTokens != 823 || len(result.Statuses) != 2 || result.Statuses[0] != 200 || result.Statuses[1] != 200 {
		t.Fatalf("unexpected AI visit: %s", resp.Body.String())
	}
	req = httptest.NewRequest("POST", "/api/ai-visitor", strings.NewReader(`{"model":"test/visitor","url":"ftp://example.com"}`))
	resp = httptest.NewRecorder()
	v.aiVisitor(resp, req, lm.URL+"/v1/responses")
	if resp.Code != 400 || turn != 3 {
		t.Fatalf("unexpected response %d or provider calls %d", resp.Code, turn)
	}
}

// With a site address, the same four actions request pages of that site: the
// entered page, its own search form and a page it links to.
func TestAIVisitorVisitsTheEnteredSite(t *testing.T) {
	var mu sync.Mutex
	requested, agents := []string{}, []string{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested, agents = append(requested, r.URL.RequestURI()), append(agents, r.UserAgent())
		mu.Unlock()
		switch r.URL.Path {
		case "/shop":
			fmt.Fprint(w, `<a href="/style.css">css</a><a href="/items/one">One</a><a href="/items/two#reviews">Two</a><a href="https://elsewhere.example/x">Away</a><a href="/logout">Out</a>
<form action="/find" method="get"><input type="hidden" name="lang" value="en"><input type="search" name="s"></form>`)
		case "/items/two":
			w.WriteHeader(http.StatusForbidden)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer site.Close()
	calls := []string{`"catalog","arguments":"{}"`, `"search","arguments":"{\"query\":\"red boots\"}"`, `"open_product","arguments":"{\"id\":\"2\"}"`, `"finish","arguments":"{}"`}
	turn := 0
	summary := ""
	lm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(data), `"tools"`) {
			summary = string(data)
			fmt.Fprint(w, analysisReply)
			return
		}
		fmt.Fprintf(w, `{"id":"r%d","status":"completed","output":[{"type":"function_call","call_id":"c%d","name":%s}],"usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}`, turn, turn, calls[min(turn, len(calls)-1)])
		turn++
	}))
	defer lm.Close()
	v := &viewer{}
	req := httptest.NewRequest("POST", "/api/ai-visitor", strings.NewReader(fmt.Sprintf(`{"model":"test/visitor","url":%q}`, site.URL+"/shop")))
	resp := httptest.NewRecorder()
	v.aiVisitor(resp, req, lm.URL+"/v1/responses")
	var result struct {
		Session  modelprovider.Session
		Statuses []int
		Target   string
		Pages    []string
		Findings []string
		Analysis string
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
		t.Fatal(resp.Body.String(), err)
	}
	if resp.Code != 200 || result.Session.Outcome != "completed" || result.Target != site.URL+"/shop" {
		t.Fatalf("unexpected AI visit: %d %s", resp.Code, resp.Body.String())
	}
	if got, want := strings.Join(requested, " "), "/shop /find?lang=en&s=red+boots /items/two"; got != want {
		t.Fatalf("requested %q, want %q", got, want)
	}
	if fmt.Sprint(result.Statuses) != "[200 200 403]" || len(result.Pages) != 3 || result.Pages[2] != site.URL+"/items/two" {
		t.Fatalf("unexpected answers: %v %v", result.Statuses, result.Pages)
	}
	if result.Analysis != "The site served every page." || len(result.Findings) != 3 || !strings.HasPrefix(result.Findings[2], "blocked: ") {
		t.Fatalf("unexpected analysis or findings: %q %v", result.Analysis, result.Findings)
	}
	// The model's summary names actions and answers, never an address or a search phrase.
	if !strings.Contains(summary, "3. open_product: HTTP 403, blocked") || strings.Contains(summary, "/items") || strings.Contains(summary, "127.0.0.1") || strings.Contains(summary, "red boots") {
		t.Fatalf("unexpected analysis summary: %s", summary)
	}
	for _, agent := range agents {
		if !strings.Contains(agent, "Chrome/") || strings.Contains(agent, "BotRange") {
			t.Fatalf("visitor did not send Chrome's User-Agent: %q", agent)
		}
	}
}

func TestAIVisitorRunsTheNextTestInASeries(t *testing.T) {
	var mu sync.Mutex
	requested, agents := []string{}, []string{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested, agents = append(requested, r.URL.RequestURI()), append(agents, r.UserAgent())
		mu.Unlock()
		if r.URL.Path == "/shop" {
			fmt.Fprint(w, `<a href="/items/one">One</a><form action="/find"><input name="q"></form>`)
			return
		}
		fmt.Fprint(w, `<a href="/items/one">One</a>`)
	}))
	defer site.Close()
	calls := []string{`"catalog","arguments":"{}"`, `"open_product","arguments":"{\"id\":\"1\"}"`, `"finish","arguments":"{}"`}
	turn, summary, reply := 0, "", "Chrome headers got through.\n\n**Next test: script**"
	lm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(data), `"tools"`) {
			summary = string(data)
			text, _ := json.Marshal(reply)
			fmt.Fprintf(w, `{"id":"a","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":%s}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`, text)
			return
		}
		fmt.Fprintf(w, `{"id":"r%d","status":"completed","output":[{"type":"function_call","call_id":"c%d","name":%s}],"usage":{"input_tokens":4,"output_tokens":2,"total_tokens":6}}`, turn, turn, calls[turn%len(calls)])
		turn++
	}))
	defer lm.Close()
	v := &viewer{}
	type report struct {
		Analysis string
		Findings []string
		Test     struct{ ID string }
		Runs     []struct {
			Test     struct{ ID string }
			Statuses []int
		}
		Next *struct{ ID, Name, By string }
	}
	run := func(test string) (int, report) {
		mu.Lock()
		requested, agents = nil, nil
		mu.Unlock()
		body := fmt.Sprintf(`{"model":"test/visitor","url":%q,"test":%q}`, site.URL+"/shop", test)
		if test == "" {
			body = fmt.Sprintf(`{"model":"test/visitor","url":%q}`, site.URL+"/shop")
		}
		resp := httptest.NewRecorder()
		v.aiVisitor(resp, httptest.NewRequest("POST", "/api/ai-visitor", strings.NewReader(body)), lm.URL+"/v1/responses")
		var result report
		if resp.Code == 200 {
			if err := json.Unmarshal(resp.Body.Bytes(), &result); err != nil {
				t.Fatal(resp.Body.String(), err)
			}
		}
		return resp.Code, result
	}

	// The first run is Chrome. The model's pick is read from its last line and removed from the text.
	code, first := run("")
	if code != 200 || first.Test.ID != "chrome" || first.Analysis != "Chrome headers got through." || first.Next == nil || first.Next.ID != "script" || first.Next.By != "model" {
		t.Fatalf("unexpected first run: %d %+v", code, first)
	}
	for _, option := range []string{"- ai-agent:", "- script:", "- burst:", "- deep-link:", "Next test: "} {
		if !strings.Contains(summary, option) {
			t.Fatalf("summary does not offer %q: %s", option, summary)
		}
	}

	// The picked test changes only the identity, and the model reads the earlier run.
	reply = "The script was served too. Next test: teleport"
	code, second := run("script")
	if code != 200 || second.Test.ID != "script" || len(second.Runs) != 2 || second.Runs[0].Test.ID != "chrome" || strings.Join(requested, " ") != "/shop /items/one" {
		t.Fatalf("unexpected second run: %d %+v %v", code, second, requested)
	}
	for _, agent := range agents {
		if !strings.HasPrefix(agent, "curl/") {
			t.Fatalf("script run sent %q", agent)
		}
	}
	if !strings.Contains(summary, `Earlier run 1, test \"chrome\"`) || !strings.Contains(summary, "Compare this run") || strings.Contains(summary, "- script:") || strings.Contains(summary, "/items") {
		t.Fatalf("unexpected second summary: %s", summary)
	}
	// A test the harness does not list is never run: it falls back to the next in its own order.
	if second.Next == nil || second.Next.ID != "ai-agent" || second.Next.By != "harness" {
		t.Fatalf("unexpected next after an unknown pick: %+v", second.Next)
	}
	if code, _ := run("script"); code != http.StatusConflict {
		t.Fatalf("a repeated test answered %d", code)
	}
	if code, _ := run("teleport"); code != http.StatusConflict {
		t.Fatalf("an unknown test answered %d", code)
	}

	// A burst sends each action's request five times.
	code, burst := run("burst")
	if code != 200 || strings.Join(requested, " ") != strings.TrimSpace(strings.Repeat("/shop ", 5)+strings.Repeat("/items/one ", 5)) || !strings.Contains(burst.Findings[0], "5 requests in a row answered HTTP 200, 200, 200, 200, 200") {
		t.Fatalf("unexpected burst: %d %v %v", code, requested, burst.Findings)
	}

	// The deep link starts on a page an earlier run reached and never requests the entered page.
	code, _ = run("deep-link")
	if code != 200 || strings.Join(requested, " ") != "/items/one /items/one" {
		t.Fatalf("unexpected deep-link run: %d %v", code, requested)
	}
	reply = "Every identity was served."
	code, last := run("ai-agent")
	if code != 200 || last.Next != nil || len(last.Runs) != 5 || !strings.Contains(agents[0], "ChatGPT-User") || !strings.Contains(summary, "no further test") {
		t.Fatalf("unexpected last run: %d %+v", code, last)
	}

	// A visit without a test starts the series again.
	if code, again := run(""); code != 200 || len(again.Runs) != 1 {
		t.Fatalf("a new visit did not start a new series: %d %+v", code, again)
	}
}
