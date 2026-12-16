// Package fixture builds the deterministic test trust domain used by the tests
// and the test vectors. Every key here is derived from a public seed string and
// is for testing only.
package fixture

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/frostyhand/spiffe-agent-delegation/txntoken"
)

// Now is the fixed clock for Txn-Token and user token checks.
var Now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// FarFuture is used for JWT-SVID expiry, because go-spiffe validates JWT-SVID
// expiry against the real clock.
var FarFuture = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)

// SVIDIssued is the JWT-SVID iat. It is in the past of the real clock for the
// same reason.
var SVIDIssued = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const (
	IdPIssuer = "https://idp.example"
	TxnID     = "txn-0001"
)

var (
	TD      = spiffeid.RequireTrustDomainFromString("example.org")
	Foreign = spiffeid.RequireTrustDomainFromString("evil.example")

	TTS              = spiffeid.RequireFromString("spiffe://example.org/tts")
	Shopping         = spiffeid.RequireFromString("spiffe://example.org/agent/shopping")
	Payments         = spiffeid.RequireFromString("spiffe://example.org/agent/payments")
	Pricing          = spiffeid.RequireFromString("spiffe://example.org/agent/pricing")
	Contracting      = spiffeid.RequireFromString("spiffe://example.org/agent/contracting")
	QuoteCoordinator = spiffeid.RequireFromString("spiffe://example.org/agent/quote-coordinator")
	Gateway          = spiffeid.RequireFromString("spiffe://example.org/gateway")
	Intruder         = spiffeid.RequireFromString("spiffe://evil.example/agent/shopping")
	Inventory        = spiffeid.RequireFromString("spiffe://example.org/inventory")
)

// Key derives a test Ed25519 key from a seed string.
func Key(seed string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("spiffe-agent-delegation test key: " + seed))
	return ed25519.NewKeyFromSeed(s[:])
}

// ECKey derives a test P-256 key. JWT-SVIDs must use RSA or ECDSA (JWT-SVID
// section 2.1), so the SPIFFE authorities cannot be Ed25519.
func ECKey(seed string) *ecdsa.PrivateKey {
	d := sha256.Sum256([]byte("spiffe-agent-delegation test key: " + seed))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d[:])
	if err != nil {
		panic(err)
	}
	return k
}

var (
	SVIDKey    = ECKey("example.org jwt-svid authority")
	ForeignKey = ECKey("evil.example jwt-svid authority")
	IdPKey     = Key("idp.example")
	TTSKey     = Key("example.org txn-token service")
	RogueKey   = Key("not the tts")
)

const (
	SVIDKid    = "svid-1"
	ForeignKid = "evil-1"
	IdPKid     = "idp-1"
	TTSKid     = "tts-1"
)

// Bundles holds the JWT authorities of both trust domains, so a foreign SVID
// verifies and is then refused by trust domain policy.
func Bundles() *jwtbundle.Set {
	a := jwtbundle.FromJWTAuthorities(TD, map[string]crypto.PublicKey{SVIDKid: SVIDKey.Public()})
	b := jwtbundle.FromJWTAuthorities(Foreign, map[string]crypto.PublicKey{ForeignKid: ForeignKey.Public()})
	return jwtbundle.NewSet(a, b)
}

func sign(key crypto.Signer, kid, typ string, claims any) string {
	alg := jose.EdDSA
	if _, ok := key.(*ecdsa.PrivateKey); ok {
		alg = jose.ES256
	}
	opts := (&jose.SignerOptions{}).WithHeader("kid", kid)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		panic(err)
	}
	out, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		panic(err)
	}
	return out
}

// SVID mints a JWT-SVID for id, signed by its trust domain's authority.
func SVID(id spiffeid.ID, aud string, exp time.Time) string {
	key, kid := SVIDKey, SVIDKid
	if id.MemberOf(Foreign) {
		key, kid = ForeignKey, ForeignKid
	}
	return sign(key, kid, "JWT", map[string]any{"sub": id.String(), "aud": []string{aud}, "iat": SVIDIssued.Unix(), "exp": exp.Unix()})
}

// RawSVID signs arbitrary claims with the example.org JWT-SVID authority.
func RawSVID(claims map[string]any) string { return sign(SVIDKey, SVIDKid, "JWT", claims) }

// UserToken mints an access token from the test IdP. scope may be nil to omit
// the claim; mayAct may be empty to omit may_act.
func UserToken(sub string, scope *string, mayAct string) string {
	c := map[string]any{"iss": IdPIssuer, "sub": sub, "aud": []string{TTS.String()}, "iat": Now.Unix(), "exp": Now.Add(time.Hour).Unix()}
	if scope != nil {
		c["scope"] = *scope
	}
	if mayAct != "" {
		c["may_act"] = map[string]any{"sub": mayAct}
	}
	return sign(IdPKey, IdPKid, "at+jwt", c)
}

// UntrustedUserToken is signed by an issuer the TTS does not know.
func UntrustedUserToken(sub, scope string) string {
	return sign(Key("other idp"), "x-1", "at+jwt", map[string]any{"iss": "https://other.example", "sub": sub, "aud": []string{TTS.String()}, "scope": scope, "iat": Now.Unix(), "exp": Now.Add(time.Hour).Unix()})
}

// RawTxnToken signs arbitrary claims as a Txn-Token with key and typ.
func RawTxnToken(key ed25519.PrivateKey, typ string, claims any) string {
	return sign(key, TTSKid, typ, claims)
}

// Policy is the delegation policy of example.org.
func Policy() txntoken.StaticPolicy {
	return txntoken.StaticPolicy{
		Delegations: map[string][]string{
			"alice": {Shopping.String(), Payments.String(), Pricing.String(), Contracting.String(), QuoteCoordinator.String()},
		},
		ActorScopes: map[string][]string{
			Shopping.String():         {"cart.read", "cart.write", "checkout"},
			Payments.String():         {"checkout"},
			Pricing.String():          {"quote.prepare"},
			Contracting.String():      {"quote.dispatch"},
			QuoteCoordinator.String(): {"quote.prepare", "quote.dispatch"},
			Inventory.String():        {"cart.read"},
			Gateway.String():          {"cart.read", "cart.write", "checkout"},
			Intruder.String():         {"cart.read", "cart.write", "checkout"},
		},
		SelfAssert: []string{Gateway.String()},
	}
}

// Service returns the example.org Txn-Token Service.
func Service() *txntoken.Service {
	return &txntoken.Service{
		ID:      TTS,
		Bundles: Bundles(),
		Issuers: []txntoken.SubjectIssuer{{
			Issuer:    IdPIssuer,
			Keys:      jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: IdPKey.Public(), KeyID: IdPKid, Algorithm: string(jose.EdDSA)}}},
			Audiences: []string{TTS.String()},
		}},
		Policy:     Policy(),
		SigningKey: jose.SigningKey{Algorithm: jose.EdDSA, Key: TTSKey},
		KeyID:      TTSKid,
		Now:        func() time.Time { return Now },
		NewTxnID:   func() string { return TxnID },
	}
}

// Verifier returns a relying workload's verifier for example.org.
func Verifier() *txntoken.Verifier {
	return &txntoken.Verifier{
		TrustDomain: TD,
		Keys:        jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: TTSKey.Public(), KeyID: TTSKid, Algorithm: string(jose.EdDSA)}}},
		Now:         func() time.Time { return Now },
	}
}
