package reference

import (
	"strings"
	"testing"
)

func TestCaddyfilePinsLocalBackendAndCRS(t *testing.T) {
	config := Caddyfile(":8080", "127.0.0.1:8083")
	for _, required := range []string{"admin off", "order coraza_waf first", "load_owasp_crs", "SecRuleEngine On", "SecRequestBodyLimit 1048576", "reverse_proxy 127.0.0.1:8083", "X-Coraza-Interruption"} {
		if !strings.Contains(config, required) {
			t.Fatalf("Caddyfile missing %q", required)
		}
	}
}
