package txntoken_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"

	f "github.com/frostyhand/spiffe-agent-delegation/internal/fixture"
	"github.com/frostyhand/spiffe-agent-delegation/txntoken"
)

// TestWithSPIRE runs the exchange with JWT-SVIDs minted by a real SPIRE server.
// SPIRE_E2E_DIR must hold bundle.json (spire-server bundle show -format spiffe)
// and shopping.jwt / payments.jwt (spire-server jwt mint, audience
// spiffe://example.org/tts). See scripts/spire-e2e.sh.
func TestWithSPIRE(t *testing.T) {
	dir := os.Getenv("SPIRE_E2E_DIR")
	if dir == "" {
		t.Skip("SPIRE_E2E_DIR not set")
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	sb, err := spiffebundle.Parse(f.TD, []byte(read("bundle.json")))
	if err != nil {
		t.Fatal(err)
	}
	bundle := sb.JWTBundle()

	// A throwaway IdP on the real clock.
	_, idpKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: idpKey}, (&jose.SignerOptions{}).WithHeader("kid", "e2e"))
	now := time.Now()
	userTok, _ := jwt.Signed(signer).Claims(map[string]any{"iss": "https://idp.e2e", "sub": "alice", "aud": f.TTS.String(),
		"scope": "cart.write checkout", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}).Serialize()

	s := f.Service()
	s.Bundles = bundle
	s.Now = time.Now
	s.NewTxnID = nil
	s.Issuers = []txntoken.SubjectIssuer{{Issuer: "https://idp.e2e", Audiences: []string{f.TTS.String()},
		Keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: idpKey.Public(), KeyID: "e2e"}}}}}

	first := exchange(t, s, req("cart.write checkout", userTok, txntoken.TokenTypeAccessToken, read("shopping.jwt"), ""))
	second := exchange(t, s, req("checkout", first, txntoken.TokenTypeTxnToken, read("payments.jwt"), ""))

	v := f.Verifier()
	v.Now = time.Now
	got, err := v.Verify(second)
	if err != nil {
		t.Fatal(err)
	}
	if got.Principal != "alice" || got.Actor != f.Payments || len(got.Prior) != 1 || got.Prior[0] != f.Shopping {
		t.Fatalf("got principal %q actor %s prior %v", got.Principal, got.Actor, got.Prior)
	}
	t.Logf("SPIRE JWT-SVIDs accepted; chain %v", got.Claims.Act.Chain())

	// The SPIRE SVID for the shopping agent, replayed by the payments agent's
	// slot, still names the shopping agent: req_wl always follows the SVID.
	if _, err := s.Exchange(&txntoken.Request{GrantType: txntoken.GrantTypeTokenExchange, RequestedTokenType: txntoken.TokenTypeTxnToken,
		Audience: f.TD.IDString(), Scope: "checkout", SubjectToken: `{"sub":"alice"}`, SubjectTokenType: txntoken.TokenTypeUnsignedJSON,
		ActorToken: read("shopping.jwt"), ActorTokenType: txntoken.TokenTypeJWT}); err == nil || !strings.Contains(err.Error(), "self_asserted_subject_refused") {
		t.Fatalf("SPIRE-identified agent self-asserting its principal: want refusal, got %v", err)
	}
}
