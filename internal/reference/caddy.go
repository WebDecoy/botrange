package reference

import "fmt"

// Caddyfile returns the fixed local reference proxy configuration. The
// backend is loopback-only and this stack is never used for external targets.
func Caddyfile(listen, backend string) string {
	return fmt.Sprintf(`{
	admin off
	auto_https off
	persist_config off
	order coraza_waf first
}

http://%s {
	route {
		header X-Coraza-Version %q
		header X-CRS-Version %q
		header X-Coraza-Evidence-Plane "detector"
		header X-BotRange-Transport-HTTP-Version "{http.request.proto}"
		header X-BotRange-Transport-Subject "egress-boundary"
		coraza_waf {
			load_owasp_crs
			directives `+"`"+`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
SecRuleEngine On
SecAuditEngine Off
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecRequestBodyInMemoryLimit 1048576
`+"`"+`
		}
		reverse_proxy %s
	}

	handle_errors {
		@waf expression `+"`"+`{http.error.message}.startsWith("interruption triggered")`+"`"+`
		handle @waf {
			header X-Coraza-Version %q
			header X-CRS-Version %q
			header X-Coraza-Evidence-Plane "detector"
			header X-BotRange-Transport-HTTP-Version "{http.request.proto}"
			header X-BotRange-Transport-Subject "egress-boundary"
			header X-Coraza-Action "deny"
			header X-Coraza-Interruption "{http.error.message}"
			respond "blocked by local Caddy Coraza CRS fixture" 403
		}
	}
}
`, listen, "3.8.1", CaddyCRSVersion, backend, "3.8.1", CaddyCRSVersion)
}
