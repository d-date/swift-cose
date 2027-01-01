# Security

## Reporting a vulnerability

Report a vulnerability privately at <https://github.com/d-date/swift-cose/security/advisories/new>, not in a public issue or pull request. Include the input that triggers it, the version or commit, and what you expected to happen.

## Scope

- Verification bypass: `verify` or `verifySignature(at:)`, or a CWT check, accepts a message whose signature or MAC does not hold; `verifyCountersignature`, `verifyAbbreviatedCountersignature` or `verifyV1Countersignature` accepts a countersignature that does not hold; or `decrypt`, or a CWT check with `CWT.Verifier.decryption`, returns content whose tag does not verify.
- CWT claims and layers: `validatedClaims` returns claims whose `exp`, `nbf`, `iss` or `aud` fails the check it was asked for; `validateTime`, `validateIssuer` or `validateAudience` passes a claim that fails it; or a check with `CWT.Verifier.layers` passes a token with fewer layers than verifiers.
- Accepting what RFC 9052, RFC 9053, RFC 9338 or RFC 8392 forbid.
- Algorithm or key confusion: a message is checked with an algorithm the caller did not allow or the key does not permit, or with the wrong key.
- A crash or a hang on untrusted input.

A flaw in swift-crypto or swift-cbor itself belongs to that project.
