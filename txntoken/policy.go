package txntoken

import "github.com/spiffe/go-spiffe/v2/spiffeid"

// StaticPolicy is a fixed, in-memory Policy for tests and examples.
type StaticPolicy struct {
	// Delegations maps a principal to the SPIFFE IDs that may act for it.
	Delegations map[string][]string
	// ActorScopes maps a SPIFFE ID to the scopes it may be granted.
	ActorScopes map[string][]string
	// SelfAssert lists SPIFFE IDs (for example an API gateway) trusted to name
	// the principal themselves. AI agents should never be on this list.
	SelfAssert []string
}

func (p StaticPolicy) MayAct(principal string, actor spiffeid.ID) bool {
	for _, a := range p.Delegations[principal] {
		if a == actor.String() {
			return true
		}
	}
	return false
}

func (p StaticPolicy) Scopes(actor spiffeid.ID) []string { return p.ActorScopes[actor.String()] }

func (p StaticPolicy) MaySelfAssert(actor spiffeid.ID) bool {
	for _, a := range p.SelfAssert {
		if a == actor.String() {
			return true
		}
	}
	return false
}
