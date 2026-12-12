package investigation

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// BrowserWorkflow is profile-authored. Models can select the enclosing action,
// but cannot supply selectors, JavaScript, destinations, or form values.
type BrowserWorkflow struct {
	PagePath        string        `yaml:"page_path" json:"page_path"`
	Steps           []BrowserStep `yaml:"steps" json:"steps"`
	ResponseAdapter string        `yaml:"response_adapter" json:"response_adapter"`
}
type BrowserStep struct {
	Action   string `yaml:"action" json:"action"`
	Selector string `yaml:"selector" json:"selector"`
	Value    string `yaml:"value,omitempty" json:"value,omitempty"`
}

var browserSelector = regexp.MustCompile(`^[#a-zA-Z][a-zA-Z0-9_\- .#\[\]="':>]*$`)

func ValidateBrowserWorkflow(b BrowserWorkflow) error {
	u, err := url.ParseRequestURI(b.PagePath)
	if err != nil || u.IsAbs() || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || len(b.PagePath) > 512 || u.Path != b.PagePath || (path.Clean(b.PagePath) != b.PagePath && path.Clean(b.PagePath)+"/" != b.PagePath) || strings.ContainsAny(b.PagePath, "%\\{}?#") || strings.HasPrefix(b.PagePath, "//") {
		return errors.New("browser page must be a canonical same-origin path")
	}
	if b.ResponseAdapter != "fcaptcha-v1" || len(b.Steps) < 1 || len(b.Steps) > 8 {
		return errors.New("browser workflow requires fcaptcha-v1 and 1..8 steps")
	}
	for i, s := range b.Steps {
		if len(s.Selector) > 256 || !browserSelector.MatchString(s.Selector) {
			return errors.New("browser selector is invalid")
		}
		if i == len(b.Steps)-1 {
			if s.Action != "click" || s.Value != "" {
				return errors.New("browser workflow must end with one click")
			}
		} else if s.Action != "fill" || len(s.Value) > 256 || strings.ContainsAny(s.Value, "\x00\r\n") {
			return errors.New("browser preparation supports bounded synthetic fills only")
		}
	}
	return nil
}
