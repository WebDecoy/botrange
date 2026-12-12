package fcaptcha

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNormalizeEnforcementWithoutTokenOrExperimentalClaims(t *testing.T) {
	for _, raw := range []string{`{"success":false,"score":0.9,"experimental":{"wouldBlock":false}}`, `{"success":true,"token":"sensitive-bearer","score":0.1,"experimental":{"wouldBlock":true}}`} {
		data, err := Normalize([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "sensitive-bearer") || strings.Contains(string(data), "experimental") {
			t.Fatal(string(data))
		}
		var d Decision
		json.Unmarshal(data, &d)
		if d.Success != d.TokenIssued || d.Schema != Schema {
			t.Fatal(d)
		}
	}
	for _, raw := range []string{`{}`, `{"success":true,"success":false}`, `{"score":0.9}`, `{"success":true}`, `{"success":false,"token":"issued"}`, `{"success":false,"score":2}`, `{"success":false} {}`, `{"success":"false"}`, strings.Repeat(" ", MaxResponseBytes+1)} {
		if _, err := Normalize([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}
