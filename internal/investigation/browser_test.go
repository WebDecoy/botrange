package investigation

import "testing"

func TestBrowserWorkflowRejectsExpandedAuthority(t *testing.T) {
	valid := BrowserWorkflow{PagePath: "/demo", ResponseAdapter: "fcaptcha-v1", Steps: []BrowserStep{{Action: "fill", Selector: "#email", Value: "test@example.com"}, {Action: "click", Selector: "#verify"}}}
	if err := ValidateBrowserWorkflow(valid); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"https://elsewhere.test/demo", "//elsewhere.test/demo", "/a/../demo", "/demo?url=x", "/demo#hash", "/demo%2f..", "/{account}"} {
		b := valid
		b.PagePath = path
		if ValidateBrowserWorkflow(b) == nil {
			t.Fatal(path)
		}
	}
	for _, action := range []string{"evaluate", "navigate", "fetch", "fill"} {
		b := valid
		b.Steps = []BrowserStep{{Action: action, Selector: "#verify"}}
		if ValidateBrowserWorkflow(b) == nil {
			t.Fatal(action)
		}
	}
	b := valid
	b.Steps = []BrowserStep{{Action: "click", Selector: "#first"}, {Action: "click", Selector: "#second"}}
	if ValidateBrowserWorkflow(b) == nil {
		t.Fatal("multiple submissions accepted")
	}
}
