package reference

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
)

const corazaBodyLimit = 1 << 20

func newCRS() (coraza.WAF, error) {
	return coraza.NewWAF(coraza.NewWAFConfig().
		WithRequestBodyAccess().
		WithRequestBodyLimit(corazaBodyLimit).
		WithRequestBodyInMemoryLimit(corazaBodyLimit).
		WithDirectives(`
Include @coraza.conf-recommended
SecRuleEngine On
SecAuditEngine Off
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
`).
		WithRootFS(mergefs.Merge(crs.FS, corazaconf.FS)))
}

func (s *Server) coraza(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isControlPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("X-Coraza-Version", corazaconf.Version)
		w.Header().Set("X-CRS-Version", crs.Version)
		w.Header().Set("X-Coraza-Evidence-Plane", "detector")
		tx := s.waf.NewTransaction()
		defer func() {
			tx.ProcessLogging()
			if err := tx.Close(); err != nil {
				s.log.Warn("close Coraza transaction", "error", err)
			}
		}()
		clientHost, clientPort := splitAddress(r.RemoteAddr)
		serverHost, serverPort := splitAddress(r.Host)
		tx.ProcessConnection(clientHost, clientPort, serverHost, serverPort)
		tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
		if r.Host != "" {
			tx.SetServerName(r.Host)
			tx.AddRequestHeader("Host", r.Host)
		}
		for key, values := range r.Header {
			for _, value := range values {
				tx.AddRequestHeader(key, value)
			}
		}
		interruption := tx.ProcessRequestHeaders()
		if interruption == nil && tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
			body, err := io.ReadAll(io.LimitReader(r.Body, corazaBodyLimit+1))
			if err != nil {
				http.Error(w, "request body unavailable", http.StatusBadRequest)
				return
			}
			if len(body) > corazaBodyLimit {
				http.Error(w, "request body exceeds local fixture limit", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			if value, _, err := tx.WriteRequestBody(body); err != nil {
				http.Error(w, "Coraza request body processing failed", http.StatusInternalServerError)
				return
			} else if value != nil {
				interruption = value
			}
		}
		if interruption == nil {
			if value, err := tx.ProcessRequestBody(); err != nil {
				http.Error(w, "Coraza request processing failed", http.StatusInternalServerError)
				return
			} else {
				interruption = value
			}
		}
		if interruption != nil {
			writeCorazaInterruption(w, interruption)
			return
		}
		if ruleID := firstMatchedRule(tx.MatchedRules()); ruleID != 0 {
			w.Header().Set("X-Coraza-Rule-ID", strconv.Itoa(ruleID))
			w.Header().Set("X-Coraza-Action", "monitor")
		}
		next.ServeHTTP(w, r)
	})
}

func writeCorazaInterruption(w http.ResponseWriter, interruption *types.Interruption) {
	w.Header().Set("X-Coraza-Rule-ID", strconv.Itoa(interruption.RuleID))
	w.Header().Set("X-Coraza-Action", interruption.Action)
	status := interruption.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	http.Error(w, "blocked by local Coraza CRS fixture", status)
}

func firstMatchedRule(matches []types.MatchedRule) int {
	for _, match := range matches {
		rule := match.Rule()
		for _, tag := range rule.Tags() {
			if strings.HasPrefix(strings.ToLower(tag), "attack-") {
				return rule.ID()
			}
		}
	}
	return 0
}

func splitAddress(value string) (string, int) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return strings.Trim(value, "[]"), 0
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}
