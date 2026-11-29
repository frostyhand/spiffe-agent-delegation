package vectors

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/json"

	"github.com/go-jose/go-jose/v4"

	f "github.com/frostyhand/spiffe-agent-delegation/internal/fixture"
)

type keys struct {
	Note          string          `json:"note"`
	Now           string          `json:"now"`
	TrustDomain   string          `json:"trust_domain"`
	TTS           string          `json:"tts_spiffe_id"`
	SPIFFEBundles map[string]jwks `json:"jwt_svid_authorities"`
	IdP           map[string]any  `json:"idp"`
	TTSKeys       jwks            `json:"tts_keys"`
	Policy        any             `json:"policy"`
}

type jwks struct {
	Keys []jose.JSONWebKey `json:"keys"`
}

func pub(k crypto.Signer, kid string) jwks {
	alg := jose.EdDSA
	if _, ok := k.(*ecdsa.PrivateKey); ok {
		alg = jose.ES256
	}
	return jwks{Keys: []jose.JSONWebKey{{Key: k.Public(), KeyID: kid, Algorithm: string(alg), Use: "sig"}}}
}

// Marshal renders the vectors with the public keys and policy needed to
// replay them in another implementation.
func Marshal(vs []*Vector) ([]byte, error) {
	doc := struct {
		Keys    keys      `json:"setup"`
		Vectors []*Vector `json:"vectors"`
	}{
		Keys: keys{
			Note:        "Test keys only. Private keys are derived in internal/fixture from public seed strings. JWT-SVID authorities are ES256 (JWT-SVID section 2.1 allows RSA and ECDSA only), so JWT-SVID signatures differ on each run; Txn-Tokens are EdDSA and reproducible from the same inputs. JWT-SVIDs expire in 2099 because go-spiffe checks JWT-SVID expiry against the real clock; every other time check uses 'now'.",
			Now:         f.Now.Format("2006-01-02T15:04:05Z"),
			TrustDomain: f.TD.Name(),
			TTS:         f.TTS.String(),
			SPIFFEBundles: map[string]jwks{
				f.TD.Name():      pub(f.SVIDKey, f.SVIDKid),
				f.Foreign.Name(): pub(f.ForeignKey, f.ForeignKid),
			},
			IdP:     map[string]any{"issuer": f.IdPIssuer, "keys": pub(f.IdPKey, f.IdPKid).Keys, "audiences": []string{f.TTS.String()}},
			TTSKeys: pub(f.TTSKey, f.TTSKid),
			Policy:  f.Policy(),
		},
		Vectors: vs,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	return append(b, '\n'), err
}
