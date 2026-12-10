package authflow

import "testing"

func TestValidateRejectsLiteralAndCrossOriginSecrets(t *testing.T) {
	base := Recording{Title: "login", Steps: []Step{{Type: "navigate", URL: "https://owned.example/login"}, {Type: "change", Selectors: [][]string{{"#password"}}, Value: "{{secret:BOTRANGE_PASSWORD}}"}, {Type: "click", Selectors: [][]string{{"button[type=submit]"}}}}}
	got, err := Validate(base, "https://owned.example")
	if err != nil || len(got.SecretNames) != 1 || got.SecretNames[0] != "BOTRANGE_PASSWORD" {
		t.Fatalf("valid sanitized recording rejected: %+v %v", got, err)
	}
	base.Steps[1].Value = "literal-password"
	if _, err := Validate(base, "https://owned.example"); err == nil {
		t.Fatal("literal credential accepted")
	}
	base.Steps[1].Value = "{{secret:BOTRANGE_PASSWORD}}"
	base.Steps[0].URL = "https://other.example/login"
	if _, err := Validate(base, "https://owned.example"); err == nil {
		t.Fatal("cross-origin navigation accepted")
	}
}

func TestValidateMFAAndSensitiveURL(t *testing.T) {
	recording := Recording{Steps: []Step{{Type: "navigate", URL: "https://owned.example/login"}, {Type: "botrangeMFA"}}}
	got, err := Validate(recording, "https://owned.example")
	if err != nil || !got.NeedsMFA {
		t.Fatalf("MFA marker missing: %+v %v", got, err)
	}
	recording.Steps[0].URL = "https://owned.example/login?token=literal"
	if _, err := Validate(recording, "https://owned.example"); err == nil {
		t.Fatal("sensitive query literal accepted")
	}
}

func TestValidateSuccessSelectorAcceptsOnlyBoundedCSS(t *testing.T) {
	if err := ValidateSuccessSelector("#authenticated"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "aria/Authenticated", string(make([]byte, 513))} {
		if err := ValidateSuccessSelector(value); err == nil {
			t.Fatalf("unsafe success selector accepted: %q", value)
		}
	}
}
