# swift-cose

COSE ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)) for Swift, on top of [swift-cbor](https://github.com/d-date/swift-cbor) and [swift-crypto](https://github.com/apple/swift-crypto).

```swift
import COSE
import Crypto

let key = P256.Signing.PrivateKey()
let message = try COSESign1.sign(payload: Data("hello".utf8), using: key)
let bytes = message.encoded()                       // tag 18

let received = try COSESign1(decoding: bytes)
try received.verify(using: key.publicKey)           // throws COSEError.invalidSignature
```

- Messages: `COSESign1`, `COSESign`, `COSEMac0`, `COSEMac`, `COSEEncrypt0` and `COSEEncrypt`. They read with or without their tag and write either way. Encrypt structures carry no content encryption.
- `COSEHeaders` keeps the protected bucket as the bytes it was read from, since those bytes are what is signed. A label in both buckets, a non-integer and non-text label, and a malformed `crit` are refused.
- The decoding options you pass to `init(decoding:options:)` also apply to the protected headers inside the message.
- `sign` and `authenticate` put `alg` in the protected header and refuse one that the caller put in `unprotected`, which `verify` would refuse too. Pass `requireProtectedAlgorithm: false` to both to allow it.
- `COSEStructure` writes `Sig_structure`, `MAC_structure` and `Enc_structure` straight into one buffer, with `external_aad` and a detached payload.
- ES256, ES384, ES512, EdDSA and the RFC 9864 fully-specified IDs (ESP256, ESP384, ESP512, Ed25519) sign and verify with swift-crypto keys. A key only takes the algorithms of its own curve. HMAC 256/64, 256/256, 384/384 and 512/512 use `SymmetricKey`, and tags are compared in constant time.
- RFC 9054 hashes: `COSEAlgorithm.sha1`, `.sha256Truncated64`, `.sha256`, `.sha512Truncated256`, `.shake128`, `.sha384`, `.sha512` and `.shake256` hash with `digest(of:)`; `isFilterOnly` marks SHA-1 and SHA-256/64. SHA-512/256 and SHAKE are pure Swift (swift-crypto keeps them out of its public API), about 450 and 900 MB/s on one core, with no heap allocation per block.
- RFC 9360 X.509 parameters: `COSELabel.x5bag`, `.x5chain`, `.x5t` and `.x5u`, read with `headers.x5chain()`, `x5bag()`, `x5t()` and `x5u()` and written with `COSEHeaders.certificatesValue(_:)` and `COSECertHash`. Certificates stay DER bytes: this package neither parses nor validates them. One certificate is a byte string and several are an array; a one-element array is accepted when reading. Either bucket is allowed, so pass `requireProtected: true` when nothing else covers the end-entity certificate (RFC 9360 §2). A protected `x5u` covers the URI, not the certificates fetched from it. `COSECertHash.matches(certificate:)` checks an `x5t` with the RFC 9054 hashes.
- `COSEKey` and `COSEKeySet` read and write EC2 (P-256, P-384, P-521, compressed points too), OKP (Ed25519) and symmetric keys, and keep every parameter they do not know.
- A private key read from a `COSEKey` is checked against its `x` and `y` (or OKP `x`) when they are present, and `invalidKey` is thrown on a mismatch. An AKP key is checked against its `pub` the same way.
- `verify` and `verifySignature(at:)` take `allowedAlgorithms: Set<COSEAlgorithm>?`. A protected `alg` outside the set throws `unsupportedAlgorithm` before any signature or MAC is checked, for example `allowedAlgorithms: [.hmacSHA256]` refuses HMAC 256/64. `nil`, the default, accepts any `alg` the key can use.
- `COSEKey.verifier()`, `signer()` and `authenticator()` honour the key. With `alg`, the result accepts only that algorithm (a signer writes it, and throws `invalidKey` if it does not fit the key). With `key_ops`, `verifier()` needs `verify`, `signer()` needs `sign`, and the authenticator needs `MAC create` to make a tag and `MAC verify` to check one, or `invalidKey` is thrown. `symmetricKey()` and the `p256PublicKey()`-style accessors return the raw key and ignore both.
- ML-DSA-65 and ML-DSA-87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) sign and verify with swift-crypto's `MLDSA65` and `MLDSA87` keys, with an empty context and no HashML-DSA. `COSEKey` reads and writes the AKP key type (`pub`, and `priv` as the 32-byte seed). ML-DSA-44 is recognized but throws `unsupportedAlgorithm`, since swift-crypto has no `MLDSA44`. On Apple platforms the ML-DSA API needs iOS 26 or macOS 26 and the like; below that, `COSEKey.signer()` and `verifier()` throw `unsupportedAlgorithm`.
- Algorithms, labels, curves and key types are open structs. Another package adds its own, and conforms its own key type to `COSESigner` and `COSEVerifier` to plug in, for example Brainpool or Ed448:

```swift
extension COSEAlgorithm { static let esb256: COSEAlgorithm = -261 }

extension BrainpoolP256PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .esb256 || algorithm == .es256 else { throw .unsupportedAlgorithm(algorithm) }
    return verify(signature, message)
  }
}
```

## CWT

The `CWT` product reads, builds and checks CBOR Web Tokens ([RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)) on top of `COSE`.

```swift
import CWT

var claims = CWTClaims()
claims.issuer = "coap://as.example.com"
claims.expirationTime = CWTNumericDate(Date(timeIntervalSinceNow: 3600))
try claims.set(true, for: "custom")                    // unregistered claims by int or text label

let token = try CWT.signed(.claims(claims), using: key)
let bytes = token.encoded(cwtTagged: true)              // tag 61 around tag 18

let received = try CWT(decoding: bytes)                 // tag 61 and the COSE tag are optional
let verified = try received.validatedClaims(using: .signature(key.publicKey), at: Date(), leeway: 30)
```

- `CWTClaims` types iss, sub, aud, exp, nbf, iat and cti, checks their types when read, and keeps every other claim.
- `CWT` wraps `COSESign1`, `COSESign`, `COSEMac0`, `COSEMac`, `COSEEncrypt0` and `COSEEncrypt`. An untagged message needs its `kind`.
- `verifiedContent(using:)` runs the COSE check and returns `.claims` or, for a nested CWT, `.nested` to check with its own key. `validatedClaims(using:at:leeway:)` also checks `exp` and `nbf`.
- Encrypted CWTs are structure only: decrypt elsewhere, then read the plaintext with `CWTContent(plaintext:)`.

## Platforms

Swift 6.4. iOS 16, macOS 13, tvOS 16, watchOS 9 and visionOS 1; Linux, Windows, Android and WASI.

## License

MIT. See [LICENSE](LICENSE).
