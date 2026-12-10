package authflow

import (
	"strings"
	"testing"
)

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
	recording := Recording{Steps: []Step{{Type: "navigate", URL: "https://owned.example/login"}, {Type: "botrangeMFA", Selectors: [][]string{{"#otp"}}}}}
	got, err := Validate(recording, "https://owned.example")
	if err != nil || !got.NeedsMFA {
		t.Fatalf("MFA marker missing: %+v %v", got, err)
	}
	recording.Steps[0].URL = "https://owned.example/login?token=literal"
	if _, err := Validate(recording, "https://owned.example"); err == nil {
		t.Fatal("sensitive query literal accepted")
	}
	recording.Steps[0].URL = "https://owned.example/login"
	recording.Steps[1].Value = "123456"
	if _, err := Validate(recording, "https://owned.example"); err == nil {
		t.Fatal("literal MFA code accepted")
	}
}

func TestReadMFACodeIsBoundedAndRejectsControls(t *testing.T) {
	code, err := ReadMFACode(strings.NewReader("246810\n"))
	if err != nil || string(code) != "246810" {
		t.Fatalf("valid code rejected: %q %v", code, err)
	}
	for _, value := range []string{"\n", "12\t34\n", strings.Repeat("1", 129) + "\n"} {
		if _, err := ReadMFACode(strings.NewReader(value)); err == nil {
			t.Fatalf("unsafe MFA code accepted: %q", value)
		}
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
