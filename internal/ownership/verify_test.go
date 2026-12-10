package ownership

import (
	"net/url"
	"testing"
	"time"
)

func TestProofBindsCompleteScopeAndThirtyDayExpiry(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	target, _ := url.Parse("https://example.test:8443")
	proof := Proof{Schema: "ownership-proof.v1", Nonce: "n", Scheme: "https", Host: "example.test", Port: 8443, MaxPosture: "observe", ExpiresAt: now.Add(29 * 24 * time.Hour)}
	if err := Validate(proof, target, "n", false, "observe", 8443, now); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*Proof){func(p *Proof) { p.Nonce = "wrong" }, func(p *Proof) { p.Port = 443 }, func(p *Proof) { p.AllowSubdomains = true }, func(p *Proof) { p.MaxPosture = "aggressive" }, func(p *Proof) { p.ExpiresAt = now.Add(31 * 24 * time.Hour) }}
	for i, mutate := range mutations {
		copy := proof
		mutate(&copy)
		if err := Validate(copy, target, "n", false, "observe", 8443, now); err == nil {
			t.Errorf("mutation %d accepted", i)
		}
	}
}
