package txntoken

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Verified is what a relying workload learns from a valid Txn-Token.
//
// Following RFC 8693 section 4.1, access control should use Principal, Scopes
// and Actor only. Prior lists earlier actors for audit and is informational.
type Verified struct {
	Principal string
	Actor     spiffeid.ID
	Prior     []spiffeid.ID // most recent first
	Scopes    []string
	TxnID     string
	TCtx      map[string]any
	Claims    Claims
}

// Verifier checks Txn-Tokens issued by the Txn-Token Service of one trust domain.
type Verifier struct {
	TrustDomain spiffeid.TrustDomain
	Keys        jose.JSONWebKeySet // the TTS signing keys
	MaxDepth    int                // default 4
	Leeway      time.Duration      // clock skew allowance for iat
	Now         func() time.Time
}

var verifyAlgs = []jose.SignatureAlgorithm{jose.EdDSA, jose.ES256, jose.ES384, jose.RS256, jose.PS256}

// Verify checks signature, type, audience, lifetime and the act chain.
func (v *Verifier) Verify(token string) (*Verified, error) {
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	maxDepth := v.MaxDepth
	if maxDepth == 0 {
		maxDepth = 4
	}

	tok, err := jwt.ParseSigned(token, verifyAlgs)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if len(tok.Headers) != 1 {
		return nil, errors.New("expected exactly one signature")
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != HeaderType {
		return nil, fmt.Errorf("typ %q, want %q", typ, HeaderType)
	}
	if h.KeyID == "" {
		return nil, errors.New("missing kid")
	}
	keys := v.Keys.Key(h.KeyID)
	if len(keys) == 0 {
		return nil, fmt.Errorf("unknown kid %q", h.KeyID)
	}
	var c Claims
	if err := tok.Claims(keys[0].Key, &c); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}

	t := now()
	switch {
	case c.Audience != v.TrustDomain.IDString():
		return nil, fmt.Errorf("aud %q, want %q", c.Audience, v.TrustDomain.IDString())
	case c.ExpiresAt == 0 || !t.Before(time.Unix(c.ExpiresAt, 0)):
		return nil, errors.New("expired")
	case c.IssuedAt == 0 || time.Unix(c.IssuedAt, 0).After(t.Add(v.Leeway)):
		return nil, errors.New("iat missing or in the future")
	case c.Subject == "":
		return nil, errors.New("sub missing")
	case c.TxnID == "":
		return nil, errors.New("txn missing")
	case c.Scope == "":
		return nil, errors.New("scope missing")
	}

	chain, err := parseChain(c.Act, v.TrustDomain, maxDepth)
	if err != nil {
		return nil, err
	}
	if c.ReqWL != c.Act.Sub {
		return nil, fmt.Errorf("req_wl %q does not match current actor %q", c.ReqWL, c.Act.Sub)
	}

	return &Verified{
		Principal: c.Subject,
		Actor:     chain[0],
		Prior:     chain[1:],
		Scopes:    strings.Fields(c.Scope),
		TxnID:     c.TxnID,
		TCtx:      c.TCtx,
		Claims:    c,
	}, nil
}
