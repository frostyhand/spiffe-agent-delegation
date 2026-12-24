# SPIFFE agent delegation with Transaction Tokens

A prototype for [spiffe/spiffe#408](https://github.com/spiffe/spiffe/issues/408) ("JWT-SVID Support Delegated (Actor) Identity") and [spiffe/spire#7077](https://github.com/spiffe/spire/issues/7077).

The problem: an AI agent acts for a user. Downstream services need both identities, distinctly: who the request is for, and which workload is doing it.

This prototype does not change JWT-SVIDs. It carries the pair in an OAuth Transaction Token ([draft-ietf-oauth-transaction-tokens-11](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)), which already has a `sub` for the principal and a `req_wl` for the requesting workload, and for which a SPIFFE profile is being discussed in [spiffe/spiffe#420](https://github.com/spiffe/spiffe/issues/420). It fills the one gap the draft leaves open: section 13.15 says a replacement Txn-Token "MUST maintain the Call Chain of workloads" but that "the mechanism for maintaining this Call Chain is out of scope". Here the mechanism is the RFC 8693 `act` claim, nested, with SPIFFE IDs as every `act.sub`.

```json
{
  "iss": "spiffe://example.org/tts",
  "aud": "spiffe://example.org",
  "sub": "alice",
  "txn": "txn-0001",
  "scope": "checkout",
  "req_wl": "spiffe://example.org/agent/payments",
  "act": {
    "sub": "spiffe://example.org/agent/payments",
    "act": { "sub": "spiffe://example.org/agent/shopping" }
  },
  "iat": 1796126400,
  "exp": 1796126700
}
```

## Rules the prototype enforces

Txn-Token Service (`txntoken.Service.Exchange`):

1. The requesting workload presents its JWT-SVID as the RFC 8693 `actor_token`, with the TTS's SPIFFE ID as audience. Validation is go-spiffe's `jwtsvid.ParseAndValidate`. That SPIFFE ID becomes `req_wl` and the outermost `act.sub`. It must be in the TTS's trust domain.
2. The principal comes from a verifiable subject token: a user token from a trusted issuer, or an earlier Txn-Token for a further hop.
3. If the user token carries `may_act` (RFC 8693 section 4.4), the actor must match it. Otherwise the trust domain's policy must allow this SPIFFE ID to act for this principal. Every hop is checked again.
4. A workload may name its own principal (`unsigned_json` or `self_signed` subject tokens) only if policy says so. An AI agent should never be allowed to: anything that steers the agent's input steers that claim.
5. Scope only narrows: it must fit the actor's allowed scopes, the user token's scope and, on a hop, the previous token's scope. A user token with no scope is refused (draft section 13.14).
6. A replacement keeps `txn`, `sub`, `aud`, `tctx` and `rctx`, never outlives the token it replaces, and nests the previous `act` one level deeper. The chain is capped (default 4).

Relying workload (`txntoken.Verifier.Verify`):

- `typ` must be `txntoken+jwt`, so a JWT-SVID or access token cannot pass as a Txn-Token, and the reverse also fails in go-spiffe.
- `aud` must be the trust domain's SPIFFE ID.
- Every `act.sub` must be a SPIFFE ID in that trust domain, and `req_wl` must equal the outermost one.
- Following RFC 8693 section 4.1, `Verified` exposes the principal, scopes and current actor for access control. Earlier actors are in `Prior`, for audit only.

## Why not put the user in a JWT-SVID

JWT-SVID section 3.1 (and WIT-SVID section 3.1) say `sub` MUST be the SPIFFE ID of the workload the token is issued to. go-spiffe enforces it: `TestJWTSVIDCannotCarryUserAsSubject` signs a JWT-SVID with `sub: "alice"` and an `act` claim using the trust domain's own authority, and `jwtsvid.ParseAndValidate` rejects it. Putting the user in `sub` would change what `sub` means for every existing JWT-SVID verifier.

## Test vectors

`testdata/vectors.json` has 28 cases (20 exchange, 8 verify), each with the outcome written by hand, the inputs, and every token the TTS issued. It also has the public keys and policy needed to replay them. A vector may carry `policy.remove_delegations`, applied to a copy of the setup policy for that vector only. The tests check that every case gives its hand-written outcome and that the published file replays byte for byte. Txn-Tokens are EdDSA, so they are reproducible. JWT-SVIDs are ES256 because JWT-SVID section 2.1 allows only RSA and ECDSA.

```bash
go test ./...
go run ./cmd/vectors   # regenerate testdata/vectors.json
```

## With a real SPIRE server

`scripts/spire-e2e.sh` mints JWT-SVIDs for both agents with `spire-server jwt mint`, reads the bundle with `spire-server bundle show -format spiffe`, and runs `TestWithSPIRE` against them. Checked on 29 Nov 2026 with SPIRE v1.16.0 built from source.

```bash
scripts/spire-e2e.sh /path/to/spire-server /path/to/api.sock
```

## Limits

This is a prototype for discussion, not a TTS to deploy. It has no HTTP endpoint, no key rotation, no replay protection for JWT-SVIDs beyond their audience and lifetime, and it uses `actor_token` for the requesting workload where a deployment might use client authentication with an X509-SVID or [draft-ietf-oauth-spiffe-client-auth](https://datatracker.ietf.org/doc/draft-ietf-oauth-spiffe-client-auth/). Calls that leave the trust domain are out of scope: those belong to OAuth identity chaining, ID-JAG for user context, or the Workload Authorization Grant proposed in [spiffe/spiffe#447](https://github.com/spiffe/spiffe/issues/447).

## License

Apache-2.0
