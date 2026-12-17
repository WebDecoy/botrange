package coverage

type Report struct {
	Schema         string   `json:"schema"`
	Suite          string   `json:"suite"`
	Source         string   `json:"source"`
	Total          Counts   `json:"total"`
	ServedControls Counts   `json:"served_controls"`
	Restrictions   Counts   `json:"restrictions"`
	Results        []Result `json:"results"`
}

type Counts struct {
	Pass         int `json:"pass"`
	Fail         int `json:"fail"`
	Inconclusive int `json:"inconclusive"`
	Untested     int `json:"untested"`
}

func (c *Counts) add(status string) {
	switch status {
	case "pass":
		c.Pass++
	case "fail":
		c.Fail++
	case "inconclusive":
		c.Inconclusive++
	case "untested":
		c.Untested++
	}
}

type Result struct {
	HTTPStatus       int      `json:"http_status,omitempty"`
	DetectorAction   string   `json:"detector_action,omitempty"`
	ID               string   `json:"id"`
	Purpose          string   `json:"purpose"`
	Identity         string   `json:"identity"`
	ObservedIdentity string   `json:"observed_identity,omitempty"`
	Expect           string   `json:"expect"`
	Outcome          string   `json:"outcome,omitempty"`
	Status           string   `json:"status"`
	Reasons          []string `json:"reasons"`
}

// Missing evidence cannot override an independently established violation.
func (r *Result) issue(status, reason string) {
	if r.Status != "fail" {
		r.Status = status
	}
	r.Reasons = append(r.Reasons, reason)
}

func evaluate(rule rule, o Observation) Result {
	r := Result{ID: rule.ID, Purpose: rule.Purpose, Identity: rule.Identity, Expect: rule.Expect,
		HTTPStatus: o.HTTPStatus, DetectorAction: o.DetectorAction, ObservedIdentity: o.Identity, Outcome: o.Outcome, Status: "pass", Reasons: []string{}}
	if o.ID == "" {
		r.issue("untested", "missing_observation")
		return r
	}
	if o.Identity != rule.Identity {
		r.issue("inconclusive", "identity_mismatch")
	}
	if o.Outcome == "unknown" {
		r.issue("inconclusive", "unknown_outcome")
	} else if o.Identity == rule.Identity && o.Outcome != rule.Expect {
		r.issue("fail", "unexpected_outcome")
	}
	switch rule.Purpose {
	case "link-preview", "email-scanner":
		i := o.Invitation
		if i.SessionCreated == nil || i.Consumed == nil || i.UserConfirmed == nil {
			r.issue("inconclusive", "incomplete_invitation")
		}
		if i.SessionCreated != nil && *i.SessionCreated {
			r.issue("fail", "session_created")
		}
		if i.Consumed != nil && *i.Consumed {
			r.issue("fail", "invitation_consumed")
		}
		if i.UserConfirmed != nil && !*i.UserConfirmed {
			r.issue("fail", "confirmation_failed")
		}
	case "agent-reader":
		if rule.Compare != nil {
			r.compareViews(rule.Compare, o.HTML, o.Markdown)
		}
	}
	return r
}

func (r *Result) compareViews(c *comparison, html, markdown *view) {
	check := func(name string, v *view) bool {
		if v == nil {
			r.issue("inconclusive", name+".missing_view")
			return false
		}
		if v.Context != c.Context {
			r.issue("inconclusive", name+".context_mismatch")
			return false
		}
		for _, field := range c.Required {
			if _, ok := v.Facts[field]; !ok {
				r.issue("fail", name+".missing."+field)
			}
		}
		for _, field := range c.Forbidden {
			if _, ok := v.Facts[field]; ok {
				r.issue("fail", name+".forbidden."+field)
			}
		}
		return true
	}
	h := check("html", html)
	m := check("markdown", markdown)
	if !h || !m {
		return
	}
	for _, field := range c.Required {
		a, aOK := html.Facts[field]
		b, bOK := markdown.Facts[field]
		if aOK && bOK && a != b {
			r.issue("fail", "different."+field)
		}
	}
}
