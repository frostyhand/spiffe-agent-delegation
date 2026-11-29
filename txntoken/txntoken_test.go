package txntoken_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"

	f "github.com/frostyhand/spiffe-agent-delegation/internal/fixture"
	"github.com/frostyhand/spiffe-agent-delegation/txntoken"
)

func exchange(t *testing.T, s *txntoken.Service, v url.Values) string {
	t.Helper()
	r, err := txntoken.RequestFromForm(v)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Exchange(r)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func req(scope, subject, subjectType, actor string, details string) url.Values {
	v := url.Values{}
	v.Set("grant_type", txntoken.GrantTypeTokenExchange)
	v.Set("requested_token_type", txntoken.TokenTypeTxnToken)
	v.Set("audience", f.TD.IDString())
	v.Set("scope", scope)
	v.Set("subject_token", subject)
	v.Set("subject_token_type", subjectType)
	v.Set("actor_token", actor)
	v.Set("actor_token_type", txntoken.TokenTypeJWT)
	if details != "" {
		v.Set("request_details", details)
	}
	return v
}

func svid(t *testing.T, id string) string {
	t.Helper()
	for _, x := range []struct{ name, tok string }{
		{f.Shopping.String(), f.SVID(f.Shopping, f.TTS.String(), f.FarFuture)},
		{f.Payments.String(), f.SVID(f.Payments, f.TTS.String(), f.FarFuture)},
	} {
		if x.name == id {
			return x.tok
		}
	}
	t.Fatalf("no svid for %s", id)
	return ""
}

// Option B in spiffe/spire#7077 puts the user in sub. JWT-SVID section 3.1
// requires sub to be the SPIFFE ID of the workload, and go-spiffe enforces it:
// a correctly signed JWT-SVID with sub=alice does not validate.
func TestJWTSVIDCannotCarryUserAsSubject(t *testing.T) {
	tok := f.RawSVID(map[string]any{
		"sub": "alice", "aud": []string{f.TTS.String()},
		"act": map[string]any{"sub": f.Shopping.String()},
		"iat": f.SVIDIssued.Unix(), "exp": f.FarFuture.Unix(),
	})
	_, err := jwtsvid.ParseAndValidate(tok, f.Bundles(), []string{f.TTS.String()})
	if err == nil || !strings.Contains(err.Error(), "invalid subject claim") {
		t.Fatalf("want invalid subject error, got %v", err)
	}
}

// A Txn-Token must never pass as a JWT-SVID, or a relying service that only
// checks JWT-SVIDs would take the principal's token as a workload identity.
func TestTxnTokenIsNotAJWTSVID(t *testing.T) {
	s := f.Service()
	alice := f.UserToken("alice", ptr("cart.read"), "")
	tok := exchange(t, s, req("cart.read", alice, txntoken.TokenTypeAccessToken, svid(t, f.Shopping.String()), ""))
	if _, err := jwtsvid.ParseInsecure(tok, []string{f.TD.IDString()}); err == nil {
		t.Fatal("a Txn-Token parsed as a JWT-SVID")
	}
}

// Draft section 13.15: a replacement keeps txn, sub, aud and the transaction
// context, does not outlive the token it replaces, and keeps the call chain.
func TestReplacementKeepsTransaction(t *testing.T) {
	s := f.Service()
	alice := f.UserToken("alice", ptr("cart.write checkout"), "")
	first := exchange(t, s, req("cart.write checkout", alice, txntoken.TokenTypeAccessToken, svid(t, f.Shopping.String()),
		`{"order":"A-1","total_cents":4999}`))

	later := f.Now.Add(2 * time.Minute)
	s.Now = func() time.Time { return later }
	second := exchange(t, s, req("checkout", first, txntoken.TokenTypeTxnToken, svid(t, f.Payments.String()), `{"total_cents":1}`))

	v := f.Verifier()
	v.Now = func() time.Time { return later }
	a, err := v.Verify(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Verify(second)
	if err != nil {
		t.Fatal(err)
	}
	if a.TxnID != b.TxnID || a.Principal != b.Principal || a.Claims.Audience != b.Claims.Audience {
		t.Fatalf("txn/sub/aud changed: %+v -> %+v", a.Claims, b.Claims)
	}
	if b.TCtx["total_cents"] != float64(4999) {
		t.Fatalf("request_details on a hop changed the transaction context: %v", b.TCtx)
	}
	if b.Claims.ExpiresAt > a.Claims.ExpiresAt {
		t.Fatal("replacement outlives the token it replaces")
	}
	if b.Actor != f.Payments || len(b.Prior) != 1 || b.Prior[0] != f.Shopping {
		t.Fatalf("chain = %v then %v", b.Actor, b.Prior)
	}
	if b.Claims.ReqWL != f.Payments.String() {
		t.Fatalf("req_wl = %q", b.Claims.ReqWL)
	}
}

// The issued chain is nested, current actor outermost (RFC 8693 section 4.1).
func TestChainIsNestedCurrentActorOutermost(t *testing.T) {
	s := f.Service()
	alice := f.UserToken("alice", ptr("checkout"), "")
	first := exchange(t, s, req("checkout", alice, txntoken.TokenTypeAccessToken, svid(t, f.Shopping.String()), ""))
	second := exchange(t, s, req("checkout", first, txntoken.TokenTypeTxnToken, svid(t, f.Payments.String()), ""))
	got, err := f.Verifier().Verify(second)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{f.Payments.String(), f.Shopping.String()}
	if c := got.Claims.Act.Chain(); strings.Join(c, ",") != strings.Join(want, ",") || got.Claims.Act.Act.Act != nil {
		t.Fatalf("act chain = %v", c)
	}
}

func ptr(s string) *string { return &s }
