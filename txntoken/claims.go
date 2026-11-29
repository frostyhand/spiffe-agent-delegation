// Package txntoken is a prototype of a SPIFFE profile for OAuth Transaction
// Tokens (draft-ietf-oauth-transaction-tokens-11) in which the call chain of
// requesting workloads is carried as a nested RFC 8693 "act" claim whose "sub"
// values are SPIFFE IDs.
//
// The principal (for example the user an AI agent works for) is the Txn-Token
// "sub". The workload that requested the token is "req_wl" and is also the
// outermost "act". Each replacement Txn-Token issued for a further hop nests
// the previous "act" one level deeper, so the least recent actor is the most
// deeply nested, as RFC 8693 section 4.1 requires.
package txntoken

import (
	"encoding/json"
	"fmt"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Token type and grant URNs.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeTxnToken      = "urn:ietf:params:oauth:token-type:txn_token"
	TokenTypeJWT           = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeIDToken       = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeSelfSigned    = "urn:ietf:params:oauth:token-type:self_signed"
	TokenTypeUnsignedJSON  = "urn:ietf:params:oauth:token-type:unsigned_json"

	// HeaderType is the JOSE "typ" required by section 9.1 of the draft.
	HeaderType = "txntoken+jwt"
)

// Actor is the RFC 8693 "act" claim. In this profile Sub is always a SPIFFE ID.
type Actor struct {
	Sub string `json:"sub"`
	Act *Actor `json:"act,omitempty"`
}

// Depth returns the number of actors in the chain starting at a.
func (a *Actor) Depth() int {
	n := 0
	for cur := a; cur != nil; cur = cur.Act {
		n++
	}
	return n
}

// Chain returns the actors from the current (outermost) to the least recent.
func (a *Actor) Chain() []string {
	var out []string
	for cur := a; cur != nil; cur = cur.Act {
		out = append(out, cur.Sub)
	}
	return out
}

// Claims is the Txn-Token claim set (draft section 9.2) plus "act".
type Claims struct {
	Issuer    string         `json:"iss,omitempty"`
	Audience  string         `json:"aud"`
	Subject   string         `json:"sub"`
	TxnID     string         `json:"txn"`
	Scope     string         `json:"scope"`
	ReqWL     string         `json:"req_wl"`
	Act       *Actor         `json:"act,omitempty"`
	TCtx      map[string]any `json:"tctx,omitempty"`
	RCtx      map[string]any `json:"rctx,omitempty"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
}

// parseChain checks that every actor in the chain is a SPIFFE ID in td and
// returns the parsed IDs, current actor first.
func parseChain(a *Actor, td spiffeid.TrustDomain, maxDepth int) ([]spiffeid.ID, error) {
	if a == nil {
		return nil, fmt.Errorf("act claim missing")
	}
	if d := a.Depth(); d > maxDepth {
		return nil, fmt.Errorf("act chain depth %d exceeds %d", d, maxDepth)
	}
	var ids []spiffeid.ID
	for cur := a; cur != nil; cur = cur.Act {
		id, err := spiffeid.FromString(cur.Sub)
		if err != nil {
			return nil, fmt.Errorf("act.sub %q is not a SPIFFE ID: %v", cur.Sub, err)
		}
		if !id.MemberOf(td) {
			return nil, fmt.Errorf("act.sub %q is outside trust domain %q", cur.Sub, td.Name())
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// cloneMap deep-copies a JSON object so a replacement token cannot share and
// later mutate the transaction context of the token it replaces.
func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}
