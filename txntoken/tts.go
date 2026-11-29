package txntoken

import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
)

// Error is an RFC 6749 / RFC 8693 token endpoint error. Reason is a stable,
// machine-readable detail used by the test vectors.
type Error struct {
	Code   string `json:"error"`
	Reason string `json:"reason"`
	Detail string `json:"error_description,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Reason + ": " + e.Detail }

func fail(code, reason, format string, args ...any) error {
	return &Error{Code: code, Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Policy is the trust domain's delegation policy.
type Policy interface {
	// MayAct reports whether actor may obtain a Txn-Token for principal. It is
	// consulted when the subject token carries no may_act claim, and for every
	// replacement hop.
	MayAct(principal string, actor spiffeid.ID) bool
	// Scopes returns every scope actor may ever be granted.
	Scopes(actor spiffeid.ID) []string
	// MaySelfAssert reports whether actor may name the principal itself, with a
	// self_signed or unsigned_json subject token. It should be false for any
	// workload that acts on model output, such as an AI agent.
	MaySelfAssert(actor spiffeid.ID) bool
}

// SubjectIssuer is an identity provider whose tokens may name the principal.
type SubjectIssuer struct {
	Issuer    string
	Keys      jose.JSONWebKeySet
	Audiences []string // the subject token must carry one of these
}

// Service is a Txn-Token Service for one SPIFFE trust domain.
type Service struct {
	ID         spiffeid.ID // the TTS's own SPIFFE ID; actor JWT-SVIDs must name it as aud
	Bundles    jwtbundle.Source
	Issuers    []SubjectIssuer
	Policy     Policy
	SigningKey jose.SigningKey // the TTS's own Txn-Token signing key
	KeyID      string          // its kid
	TTL        time.Duration   // default 5 minutes
	MaxDepth   int             // default 4
	Now        func() time.Time
	NewTxnID   func() string
}

// Request is a Txn-Token Request (draft section 11.1) with the RFC 8693
// actor_token carrying the requesting workload's JWT-SVID.
type Request struct {
	GrantType          string
	RequestedTokenType string
	Audience           string
	Scope              string
	SubjectToken       string
	SubjectTokenType   string
	ActorToken         string
	ActorTokenType     string
	RequestContext     map[string]any
	RequestDetails     map[string]any
}

// RequestFromForm reads a Request from application/x-www-form-urlencoded values.
func RequestFromForm(v url.Values) (*Request, error) {
	r := &Request{
		GrantType:          v.Get("grant_type"),
		RequestedTokenType: v.Get("requested_token_type"),
		Audience:           v.Get("audience"),
		Scope:              v.Get("scope"),
		SubjectToken:       v.Get("subject_token"),
		SubjectTokenType:   v.Get("subject_token_type"),
		ActorToken:         v.Get("actor_token"),
		ActorTokenType:     v.Get("actor_token_type"),
	}
	for name, dst := range map[string]*map[string]any{"request_context": &r.RequestContext, "request_details": &r.RequestDetails} {
		if s := v.Get(name); s != "" {
			if err := json.Unmarshal([]byte(s), dst); err != nil {
				return nil, fail("invalid_request", "bad_"+name, "%v", err)
			}
		}
	}
	return r, nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) maxDepth() int {
	if s.MaxDepth == 0 {
		return 4
	}
	return s.MaxDepth
}

// Exchange validates a Txn-Token Request and returns a signed Txn-Token.
func (s *Service) Exchange(r *Request) (string, error) {
	td := s.ID.TrustDomain()

	switch {
	case r.GrantType != GrantTypeTokenExchange:
		return "", fail("unsupported_grant_type", "grant_type", "%q", r.GrantType)
	case r.RequestedTokenType != TokenTypeTxnToken:
		return "", fail("invalid_request", "requested_token_type", "%q", r.RequestedTokenType)
	case r.Audience != td.IDString():
		return "", fail("invalid_target", "audience", "want %q, got %q", td.IDString(), r.Audience)
	case strings.TrimSpace(r.Scope) == "":
		return "", fail("invalid_scope", "scope_missing", "")
	}

	// 1. The requesting workload proves who it is with a JWT-SVID addressed to
	//    this TTS. This identity becomes req_wl and the current actor.
	if r.ActorToken == "" || r.ActorTokenType != TokenTypeJWT {
		return "", fail("invalid_request", "actor_token_missing", "a JWT-SVID actor_token is required")
	}
	svid, err := jwtsvid.ParseAndValidate(r.ActorToken, s.Bundles, []string{s.ID.String()})
	if err != nil {
		return "", fail("invalid_client", "actor_svid_invalid", "%v", err)
	}
	actor := svid.ID
	if !actor.MemberOf(td) {
		return "", fail("invalid_client", "actor_foreign_trust_domain", "%s", actor)
	}

	requested := strings.Fields(r.Scope)
	if !subset(requested, s.Policy.Scopes(actor)) {
		return "", fail("invalid_scope", "scope_not_allowed_for_actor", "%v", requested)
	}

	now := s.now()
	ttl := s.TTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	out := Claims{
		Issuer:   s.ID.String(),
		Audience: td.IDString(),
		Scope:    strings.Join(requested, " "),
		ReqWL:    actor.String(),
		IssuedAt: now.Unix(),
	}

	// 2. The principal comes from the subject token.
	switch r.SubjectTokenType {
	case TokenTypeTxnToken:
		// A replacement Txn-Token for the next hop (draft section 13.15).
		prev, err := s.verifier().Verify(r.SubjectToken)
		if err != nil {
			return "", fail("invalid_grant", "subject_txn_token_invalid", "%v", err)
		}
		if !s.Policy.MayAct(prev.Principal, actor) {
			return "", fail("invalid_grant", "actor_not_authorized", "%s may not act for %q", actor, prev.Principal)
		}
		if !subset(requested, prev.Scopes) {
			return "", fail("invalid_scope", "scope_wider_than_subject", "%v not within %v", requested, prev.Scopes)
		}
		if prev.Claims.Act.Depth()+1 > s.maxDepth() {
			return "", fail("invalid_grant", "act_chain_too_deep", "limit %d", s.maxDepth())
		}
		out.Subject = prev.Principal
		out.TxnID = prev.TxnID
		out.TCtx = cloneMap(prev.TCtx)
		out.RCtx = cloneMap(prev.Claims.RCtx)
		out.Act = &Actor{Sub: actor.String(), Act: prev.Claims.Act}
		out.ExpiresAt = min(now.Add(ttl).Unix(), prev.Claims.ExpiresAt)

	case TokenTypeAccessToken, TokenTypeIDToken, TokenTypeJWT:
		sub, mayAct, scope, err := s.verifySubject(r.SubjectToken, now)
		if err != nil {
			return "", err
		}
		if mayAct != nil {
			if mayAct.Sub != actor.String() {
				return "", fail("invalid_grant", "may_act_mismatch", "may_act.sub %q, actor %s", mayAct.Sub, actor)
			}
		} else if !s.Policy.MayAct(sub, actor) {
			return "", fail("invalid_grant", "actor_not_authorized", "%s may not act for %q", actor, sub)
		}
		if scope == nil {
			// Draft section 13.14: an unknown subject scope is not unconstrained.
			return "", fail("invalid_grant", "subject_scope_unknown", "")
		}
		if !subset(requested, scope) {
			return "", fail("invalid_scope", "scope_wider_than_subject", "%v not within %v", requested, scope)
		}
		out.Subject = sub
		out.TxnID = s.txnID()
		out.TCtx = cloneMap(r.RequestDetails)
		out.RCtx = cloneMap(r.RequestContext)
		out.Act = &Actor{Sub: actor.String()}
		out.ExpiresAt = now.Add(ttl).Unix()

	case TokenTypeSelfSigned, TokenTypeUnsignedJSON:
		// The requester names the principal itself. For an AI agent that is
		// not evidence: anything that steers the agent steers the claim.
		if !s.Policy.MaySelfAssert(actor) {
			return "", fail("invalid_grant", "self_asserted_subject_refused", "%s may not name its own principal", actor)
		}
		if r.SubjectTokenType == TokenTypeSelfSigned {
			return "", fail("invalid_request", "self_signed_not_supported", "")
		}
		var u struct {
			Sub string `json:"sub"`
		}
		if err := json.Unmarshal([]byte(r.SubjectToken), &u); err != nil || u.Sub == "" {
			return "", fail("invalid_request", "unsigned_json_invalid", "")
		}
		out.Subject = u.Sub
		out.TxnID = s.txnID()
		out.TCtx = cloneMap(r.RequestDetails)
		out.RCtx = cloneMap(r.RequestContext)
		out.Act = &Actor{Sub: actor.String()}
		out.ExpiresAt = now.Add(ttl).Unix()

	default:
		return "", fail("invalid_request", "subject_token_type", "%q", r.SubjectTokenType)
	}

	signer, err := jose.NewSigner(s.SigningKey, (&jose.SignerOptions{}).WithType(HeaderType).WithHeader("kid", s.KeyID))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(out).Serialize()
}

// Verifier returns a Verifier for tokens this service signs.
func (s *Service) Verifier(pub jose.JSONWebKey) *Verifier {
	return &Verifier{TrustDomain: s.ID.TrustDomain(), Keys: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}}, MaxDepth: s.maxDepth(), Now: s.now}
}

func (s *Service) verifier() *Verifier {
	pub := jose.JSONWebKey{KeyID: s.KeyID, Key: publicOf(s.SigningKey.Key)}
	return s.Verifier(pub)
}

type mayActClaim struct {
	Sub string `json:"sub"`
}

func (s *Service) verifySubject(token string, now time.Time) (sub string, mayAct *mayActClaim, scope []string, err error) {
	tok, perr := jwt.ParseSigned(token, verifyAlgs)
	if perr != nil {
		return "", nil, nil, fail("invalid_grant", "subject_token_unparsable", "%v", perr)
	}
	var unverified jwt.Claims
	_ = tok.UnsafeClaimsWithoutVerification(&unverified)
	var iss *SubjectIssuer
	for i := range s.Issuers {
		if s.Issuers[i].Issuer == unverified.Issuer {
			iss = &s.Issuers[i]
		}
	}
	if iss == nil {
		return "", nil, nil, fail("invalid_grant", "subject_issuer_untrusted", "%q", unverified.Issuer)
	}
	var std jwt.Claims
	var extra struct {
		Scope  *string      `json:"scope"`
		MayAct *mayActClaim `json:"may_act"`
	}
	if err := tok.Claims(&iss.Keys, &std, &extra); err != nil {
		return "", nil, nil, fail("invalid_grant", "subject_signature_invalid", "%v", err)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: iss.Issuer, AnyAudience: iss.Audiences, Time: now}, 0); err != nil {
		return "", nil, nil, fail("invalid_grant", "subject_claims_invalid", "%v", err)
	}
	if std.Subject == "" {
		return "", nil, nil, fail("invalid_grant", "subject_sub_missing", "")
	}
	if extra.Scope != nil {
		scope = strings.Fields(*extra.Scope)
	}
	return std.Subject, extra.MayAct, scope, nil
}

func (s *Service) txnID() string {
	if s.NewTxnID != nil {
		return s.NewTxnID()
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func subset(want, have []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

var errNoPublic = errors.New("signing key has no public half")

func publicOf(k any) any {
	switch key := k.(type) {
	case crypto.Signer:
		return key.Public()
	case *jose.JSONWebKey:
		return key.Public().Key
	}
	panic(errNoPublic)
}
