// Package vectors defines the published test vectors. Each case states its
// expected outcome by hand; Build runs the cases against the prototype and
// records what actually happened, so the test can compare the two.
package vectors

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"

	f "github.com/frostyhand/spiffe-agent-delegation/internal/fixture"
	"github.com/frostyhand/spiffe-agent-delegation/txntoken"
)

type Outcome struct {
	OK        bool     `json:"ok"`
	Error     string   `json:"error,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Principal string   `json:"principal,omitempty"`
	Actor     string   `json:"actor,omitempty"`
	Prior     []string `json:"prior,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Txn       string   `json:"txn,omitempty"`
}

// PolicyDelta is an optional per-vector change to the fixture policy. It is
// applied to a copy of the policy for that vector only.
type PolicyDelta struct {
	RemoveDelegations map[string][]string `json:"remove_delegations,omitempty"`
}

type Vector struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Kind        string            `json:"kind"` // exchange or verify
	Policy      *PolicyDelta      `json:"policy,omitempty"`
	Request     map[string]string `json:"request,omitempty"`
	Token       string            `json:"token,omitempty"`
	Want        Outcome           `json:"want"`
	Got         Outcome           `json:"-"`
	Issued      string            `json:"issued_token,omitempty"`
}

func str(s string) *string { return &s }

func form(scope, subject, subjectType, actor string) map[string]string {
	m := map[string]string{
		"grant_type":           txntoken.GrantTypeTokenExchange,
		"requested_token_type": txntoken.TokenTypeTxnToken,
		"audience":             f.TD.IDString(),
		"scope":                scope,
		"subject_token":        subject,
		"subject_token_type":   subjectType,
	}
	if actor != "" {
		m["actor_token"] = actor
		m["actor_token_type"] = txntoken.TokenTypeJWT
	}
	return m
}

func svid(id spiffeid.ID) string { return f.SVID(id, f.TTS.String(), f.FarFuture) }

func ok(principal string, actor spiffeid.ID, scope string, prior ...spiffeid.ID) Outcome {
	o := Outcome{OK: true, Principal: principal, Actor: actor.String(), Scope: scope, Txn: f.TxnID}
	for _, p := range prior {
		o.Prior = append(o.Prior, p.String())
	}
	return o
}

func bad(code, reason string) Outcome { return Outcome{Error: code, Reason: reason} }

func serviceWithPolicyDelta(s *txntoken.Service, d *PolicyDelta) (*txntoken.Service, error) {
	base, ok := s.Policy.(txntoken.StaticPolicy)
	if !ok {
		return nil, errors.New("policy delta requires the fixture static policy")
	}
	policy := txntoken.StaticPolicy{
		Delegations: make(map[string][]string, len(base.Delegations)),
		ActorScopes: make(map[string][]string, len(base.ActorScopes)),
		SelfAssert:  append([]string(nil), base.SelfAssert...),
	}
	for principal, actors := range base.Delegations {
		policy.Delegations[principal] = append([]string(nil), actors...)
	}
	for actor, scopes := range base.ActorScopes {
		policy.ActorScopes[actor] = append([]string(nil), scopes...)
	}
	removals := 0
	for principal, actors := range d.RemoveDelegations {
		for _, removal := range actors {
			removals++
			actors := policy.Delegations[principal]
			found := false
			kept := actors[:0]
			for _, actor := range actors {
				if actor == removal {
					found = true
					continue
				}
				kept = append(kept, actor)
			}
			if !found {
				return nil, errors.New("policy delta removes a delegation that does not exist: " + principal + " -> " + removal)
			}
			policy.Delegations[principal] = kept
		}
	}
	if removals == 0 {
		return nil, errors.New("policy delta removes nothing")
	}
	out := *s
	out.Policy = policy
	return &out, nil
}

func run(s *txntoken.Service, v *Vector) {
	if v.Policy != nil {
		if v.Kind != "exchange" {
			v.Got = Outcome{Error: "server_error", Reason: "policy delta is only supported for exchange vectors"}
			return
		}
		var err error
		s, err = serviceWithPolicyDelta(s, v.Policy)
		if err != nil {
			v.Got = Outcome{Error: "server_error", Reason: err.Error()}
			return
		}
	}
	switch v.Kind {
	case "exchange":
		vals := url.Values{}
		for k, x := range v.Request {
			vals.Set(k, x)
		}
		req, err := txntoken.RequestFromForm(vals)
		var tok string
		if err == nil {
			tok, err = s.Exchange(req)
		}
		if err != nil {
			v.Got = outcomeOf(err)
			return
		}
		v.Issued = tok
		v.Got = verifyOutcome(tok)
	case "verify":
		v.Got = verifyOutcome(v.Token)
	}
}

func verifyOutcome(tok string) Outcome {
	r, err := f.Verifier().Verify(tok)
	if err != nil {
		return Outcome{Error: "invalid_token", Reason: reasonOf(err)}
	}
	o := Outcome{OK: true, Principal: r.Principal, Actor: r.Actor.String(), Scope: strings.Join(r.Scopes, " "), Txn: r.TxnID}
	for _, p := range r.Prior {
		o.Prior = append(o.Prior, p.String())
	}
	return o
}

func outcomeOf(err error) Outcome {
	var e *txntoken.Error
	if errors.As(err, &e) {
		return Outcome{Error: e.Code, Reason: e.Reason}
	}
	return Outcome{Error: "server_error", Reason: err.Error()}
}

// reasonOf maps verifier errors to short stable reasons.
func reasonOf(err error) string {
	msg := err.Error()
	for _, k := range []struct{ sub, reason string }{
		{"typ ", "wrong_typ"},
		{"signature", "bad_signature"},
		{"unknown kid", "bad_signature"},
		{"req_wl", "req_wl_mismatch"},
		{"not a SPIFFE ID", "act_not_spiffe_id"},
		{"outside trust domain", "act_foreign_trust_domain"},
		{"depth", "act_chain_too_deep"},
		{"act claim missing", "act_missing"},
		{"expired", "expired"},
		{"aud ", "wrong_audience"},
	} {
		if strings.Contains(msg, k.sub) {
			return k.reason
		}
	}
	return msg
}

// Build runs every case. Later cases use tokens issued by earlier ones.
func Build() []*Vector {
	s := f.Service()
	var out []*Vector
	add := func(v *Vector) *Vector { run(s, v); out = append(out, v); return v }

	alice := f.UserToken("alice", str("cart.read cart.write checkout"), "")

	first := add(&Vector{Name: "exchange-01-agent-for-user", Kind: "exchange",
		Description: "The shopping agent presents its JWT-SVID and Alice's access token. Policy lets it act for Alice. The Txn-Token has sub=alice, req_wl and act.sub = the agent's SPIFFE ID.",
		Request:     form("cart.write", alice, txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        ok("alice", f.Shopping, "cart.write")})

	add(&Vector{Name: "exchange-02-may-act-matches", Kind: "exchange",
		Description: "Alice's token pre-authorises the shopping agent with may_act (RFC 8693 section 4.4).",
		Request:     form("cart.read", f.UserToken("alice", str("cart.read"), f.Shopping.String()), txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        ok("alice", f.Shopping, "cart.read")})

	checkoutHop := form("checkout", "", txntoken.TokenTypeTxnToken, svid(f.Payments))
	firstCheckout := add(&Vector{Name: "exchange-03a-first-hop-with-checkout", Kind: "exchange",
		Description: "The shopping agent gets a Txn-Token with the checkout scope for Alice.",
		Request:     form("cart.write checkout", alice, txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        ok("alice", f.Shopping, "cart.write checkout")})
	checkoutHop["subject_token"] = firstCheckout.Issued
	hop := add(&Vector{Name: "exchange-03b-second-hop", Kind: "exchange",
		Description: "The payments agent replaces that Txn-Token for the next hop. sub and txn are unchanged, the scope narrows, and the shopping agent moves into a nested act (least recent actor most deeply nested).",
		Request:     checkoutHop,
		Want:        ok("alice", f.Payments, "checkout", f.Shopping)})

	add(&Vector{Name: "exchange-04-gateway-self-asserts", Kind: "exchange",
		Description: "The API gateway, which policy trusts to name the principal, uses an unsigned_json subject token.",
		Request:     form("cart.read", `{"sub":"alice"}`, txntoken.TokenTypeUnsignedJSON, svid(f.Gateway)),
		Want:        ok("alice", f.Gateway, "cart.read")})

	add(&Vector{Name: "exchange-05-agent-self-asserts", Kind: "exchange",
		Description: "The shopping agent names its own principal with an unsigned_json subject token. Refused: an agent's own claim about whom it serves is not evidence.",
		Request:     form("checkout", `{"sub":"alice"}`, txntoken.TokenTypeUnsignedJSON, svid(f.Shopping)),
		Want:        bad("invalid_grant", "self_asserted_subject_refused")})

	add(&Vector{Name: "exchange-06-may-act-names-someone-else", Kind: "exchange",
		Description: "Alice's token pre-authorises the payments agent only; the shopping agent presents it.",
		Request:     form("checkout", f.UserToken("alice", str("checkout"), f.Payments.String()), txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        bad("invalid_grant", "may_act_mismatch")})

	add(&Vector{Name: "exchange-07-no-delegation", Kind: "exchange",
		Description: "Bob has not delegated to the shopping agent.",
		Request:     form("cart.read", f.UserToken("bob", str("cart.read"), ""), txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        bad("invalid_grant", "actor_not_authorized")})

	add(&Vector{Name: "exchange-08-scope-wider-than-user", Kind: "exchange",
		Description: "Alice's token allows cart.read only; the agent asks for checkout.",
		Request:     form("checkout", f.UserToken("alice", str("cart.read"), ""), txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        bad("invalid_scope", "scope_wider_than_subject")})

	add(&Vector{Name: "exchange-09-subject-scope-unknown", Kind: "exchange",
		Description: "Alice's token has no scope claim. Draft section 13.14: an unknown scope is not unconstrained.",
		Request:     form("cart.read", f.UserToken("alice", nil, ""), txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        bad("invalid_grant", "subject_scope_unknown")})

	widen := form("cart.write", hop.Issued, txntoken.TokenTypeTxnToken, svid(f.Shopping))
	add(&Vector{Name: "exchange-10-hop-widens-scope", Kind: "exchange",
		Description: "The shopping agent tries to replace the checkout-only token with one carrying cart.write.",
		Request:     widen,
		Want:        bad("invalid_scope", "scope_wider_than_subject")})

	// Build a chain at the depth limit (4), then try one more hop.
	deep := first.Issued
	for i, id := range []spiffeid.ID{f.Payments, f.Shopping, f.Payments} {
		_ = i
		v := &Vector{Kind: "exchange", Request: form("checkout", deep, txntoken.TokenTypeTxnToken, svid(id))}
		v.Request["scope"] = "checkout"
		if i == 0 {
			// first.Issued carries cart.write only, so start from the checkout token instead.
			v.Request["subject_token"] = firstCheckout.Issued
		}
		run(s, v)
		deep = v.Issued
	}
	add(&Vector{Name: "exchange-11-chain-too-deep", Kind: "exchange",
		Description: "A fifth actor on a chain already four deep is refused (limit 4).",
		Request:     form("checkout", deep, txntoken.TokenTypeTxnToken, svid(f.Shopping)),
		Want:        bad("invalid_grant", "act_chain_too_deep")})

	add(&Vector{Name: "exchange-12-actor-svid-expired", Kind: "exchange",
		Description: "The agent's JWT-SVID has expired.",
		Request:     form("cart.read", alice, txntoken.TokenTypeAccessToken, f.SVID(f.Shopping, f.TTS.String(), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))),
		Want:        bad("invalid_client", "actor_svid_invalid")})

	add(&Vector{Name: "exchange-13-actor-svid-wrong-audience", Kind: "exchange",
		Description: "The agent's JWT-SVID is addressed to another service, so it cannot be replayed at the TTS.",
		Request:     form("cart.read", alice, txntoken.TokenTypeAccessToken, f.SVID(f.Shopping, f.Inventory.String(), f.FarFuture)),
		Want:        bad("invalid_client", "actor_svid_invalid")})

	add(&Vector{Name: "exchange-14-actor-foreign-trust-domain", Kind: "exchange",
		Description: "A valid JWT-SVID from a federated trust domain. Txn-Tokens are single trust domain, so it is refused.",
		Request:     form("cart.read", alice, txntoken.TokenTypeAccessToken, svid(f.Intruder)),
		Want:        bad("invalid_client", "actor_foreign_trust_domain")})

	add(&Vector{Name: "exchange-15-untrusted-idp", Kind: "exchange",
		Description: "The user token comes from an identity provider the TTS does not trust.",
		Request:     form("cart.read", f.UntrustedUserToken("alice", "cart.read"), txntoken.TokenTypeAccessToken, svid(f.Shopping)),
		Want:        bad("invalid_grant", "subject_issuer_untrusted")})

	add(&Vector{Name: "exchange-16-no-actor-token", Kind: "exchange",
		Description: "No JWT-SVID is presented.",
		Request:     form("cart.read", alice, txntoken.TokenTypeAccessToken, ""),
		Want:        bad("invalid_request", "actor_token_missing")})

	add(&Vector{Name: "exchange-17-actor-ceiling", Kind: "exchange",
		Description: "Alice's token carries quote.prepare and discount.approve, and she has delegated to the pricing agent. The pricing agent may use quote.prepare only, so its request for discount.approve is refused at the actor ceiling.",
		Request:     form("discount.approve", f.UserToken("alice", str("quote.prepare discount.approve"), ""), txntoken.TokenTypeAccessToken, svid(f.Pricing)),
		Want:        bad("invalid_scope", "scope_not_allowed_for_actor")})

	quoteFirst := add(&Vector{Name: "exchange-18a-first-hop-before-grant-removal", Kind: "exchange",
		Description: "The quote coordinator gets a Txn-Token for Alice with quote.prepare and quote.dispatch. Alice has delegated to both the quote coordinator and the contracting agent.",
		Request:     form("quote.prepare quote.dispatch", f.UserToken("alice", str("quote.prepare quote.dispatch"), ""), txntoken.TokenTypeAccessToken, svid(f.QuoteCoordinator)),
		Want:        ok("alice", f.QuoteCoordinator, "quote.prepare quote.dispatch")})

	add(&Vector{Name: "exchange-18b-grant-removed-before-second-hop", Kind: "exchange",
		Description: "Alice's delegation to the contracting agent is removed after the first hop. The contracting agent presents the first-hop token and asks for quote.dispatch. The new hop is refused with the same reason as a grant that was never given.",
		Policy:      &PolicyDelta{RemoveDelegations: map[string][]string{"alice": {f.Contracting.String()}}},
		Request:     form("quote.dispatch", quoteFirst.Issued, txntoken.TokenTypeTxnToken, svid(f.Contracting)),
		Want:        bad("invalid_grant", "actor_not_authorized")})

	// Verifier vectors.
	base := func() map[string]any {
		return map[string]any{"iss": f.TTS.String(), "aud": f.TD.IDString(), "sub": "alice", "txn": f.TxnID, "scope": "checkout",
			"req_wl": f.Payments.String(), "act": map[string]any{"sub": f.Payments.String(), "act": map[string]any{"sub": f.Shopping.String()}},
			"iat": f.Now.Unix(), "exp": f.Now.Add(5 * time.Minute).Unix()}
	}
	add(&Vector{Name: "verify-01-valid", Kind: "verify", Description: "A well formed two-hop Txn-Token. Policy uses principal, scope and the current actor; the shopping agent is informational history.",
		Token: f.RawTxnToken(f.TTSKey, txntoken.HeaderType, base()), Want: ok("alice", f.Payments, "checkout", f.Shopping)})

	c := base()
	c["req_wl"] = f.Shopping.String()
	add(&Vector{Name: "verify-02-req-wl-not-current-actor", Kind: "verify", Description: "req_wl must equal the outermost act.sub.",
		Token: f.RawTxnToken(f.TTSKey, txntoken.HeaderType, c), Want: bad("invalid_token", "req_wl_mismatch")})

	c = base()
	c["act"] = map[string]any{"sub": f.Payments.String(), "act": map[string]any{"sub": "alice"}}
	add(&Vector{Name: "verify-03-actor-not-spiffe-id", Kind: "verify", Description: "Every act.sub in the chain must be a SPIFFE ID.",
		Token: f.RawTxnToken(f.TTSKey, txntoken.HeaderType, c), Want: bad("invalid_token", "act_not_spiffe_id")})

	c = base()
	c["act"] = map[string]any{"sub": f.Payments.String(), "act": map[string]any{"sub": f.Intruder.String()}}
	add(&Vector{Name: "verify-04-actor-foreign-trust-domain", Kind: "verify", Description: "Every actor must be in the token's trust domain.",
		Token: f.RawTxnToken(f.TTSKey, txntoken.HeaderType, c), Want: bad("invalid_token", "act_foreign_trust_domain")})

	add(&Vector{Name: "verify-05-wrong-typ", Kind: "verify", Description: "typ JWT is refused, so a JWT-SVID or access token cannot be passed off as a Txn-Token.",
		Token: f.RawTxnToken(f.TTSKey, "JWT", base()), Want: bad("invalid_token", "wrong_typ")})

	add(&Vector{Name: "verify-06-not-signed-by-tts", Kind: "verify", Description: "Signed with a key that is not the TTS key.",
		Token: f.RawTxnToken(f.RogueKey, txntoken.HeaderType, base()), Want: bad("invalid_token", "bad_signature")})

	c = base()
	c["aud"] = "spiffe://other.example"
	add(&Vector{Name: "verify-07-wrong-trust-domain", Kind: "verify", Description: "aud must be the relying workload's trust domain.",
		Token: f.RawTxnToken(f.TTSKey, txntoken.HeaderType, c), Want: bad("invalid_token", "wrong_audience")})

	add(&Vector{Name: "verify-08-first-hop-token-still-verifies", Kind: "verify", Description: "The token issued in exchange-18a still verifies after Alice's delegation to the contracting agent was removed for exchange-18b. Removing the grant blocks the new hop without shortening a token already issued.",
		Token: quoteFirst.Issued, Want: ok("alice", f.QuoteCoordinator, "quote.prepare quote.dispatch")})

	return out
}
