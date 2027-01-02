# swift-cose

COSE ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), updated by [RFC 9338](https://www.rfc-editor.org/rfc/rfc9338), and [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)) for Swift, on top of [swift-cbor](https://github.com/d-date/swift-cbor) and [swift-crypto](https://github.com/apple/swift-crypto).

## Installation

```swift
dependencies: [
  .package(url: "https://github.com/d-date/swift-cose.git", from: "1.1.0"),
],
targets: [
  .target(name: "App", dependencies: [.product(name: "COSE", package: "swift-cose")]),
]
```

The package has two products: `COSE` for messages and keys, and `CWT` for CBOR Web Tokens, built on `COSE`.

## COSE

```swift
import COSE
import Crypto
import Foundation

let key = P256.Signing.PrivateKey()
let message = try COSESign1.sign(payload: Data("hello".utf8), using: key)
let bytes = message.encoded()                       // tag 18

let received = try COSESign1(decoding: bytes)
try received.verify(using: key.publicKey)           // throws COSEError.verificationFailed
```

- Messages: `COSESign1`, `COSESign`, `COSEMac0`, `COSEMac`, `COSEEncrypt0` and `COSEEncrypt`. They read with or without their tag and write either way.
- `COSEHeaders` keeps the protected bucket as the bytes it was read from, since those bytes are what is signed. A label in both buckets, a non-integer and non-text label, a malformed `crit`, and a `content type`, `kid`, `IV` or `Partial IV` of a type RFC 9052 Table 3 does not give it are refused.
- The decoding options you pass to `init(decoding:options:)` also apply to the protected headers inside the message.
- `sign` and `authenticate` put `alg` in the protected header and refuse one that the caller put in `unprotected`, which `verify` would refuse too. Pass `requireProtectedAlgorithm: false` to both to allow it.
- `COSEStructure` writes `Sig_structure`, `MAC_structure` and `Enc_structure` straight into one buffer, with `external_aad` and a detached payload.
- ES256, ES384, ES512, EdDSA and the RFC 9864 fully-specified IDs (ESP256, ESP384, ESP512, Ed25519) sign and verify with swift-crypto keys. A key only takes the algorithms of its own curve. RFC 9864 has the IANA registry mark ES256, ES384, ES512 and EdDSA Deprecated because they do not name the curve. The P-256, P-384, P-521 and Ed25519 keys still write them by default, so that verifiers that know only the RFC 9053 identifiers accept the message, and `declaring(.esp256)`, `.esp384`, `.esp512` and `.ed25519` write the fully-specified ones. HMAC 256/64, 256/256, 384/384 and 512/512 use `SymmetricKey`, and tags are compared in constant time.
- On Apple platforms a `SecureEnclave.P256.Signing.PrivateKey` is a `COSESigner` as well. It signs ES256, or ESP256 through `declaring(.esp256)`, with the private key never leaving the Secure Enclave, and its `publicKey` verifies.
- RFC 9054 hashes: `COSEAlgorithm.sha1`, `.sha256Truncated64`, `.sha256`, `.sha512Truncated256`, `.shake128`, `.sha384`, `.sha512` and `.shake256` hash with `digest(of:)`; `isFilterOnly` marks SHA-1 and SHA-256/64. SHA-512/256 and SHAKE are pure Swift (swift-crypto keeps them out of its public API), with no heap allocation per block. [Performance](#performance) gives their speed.
- RFC 9360 X.509 parameters: `COSELabel.x5bag`, `.x5chain`, `.x5t` and `.x5u`, read with `headers.x5chain()`, `x5bag()`, `x5t()` and `x5u()` and written with `COSEHeaders.certificatesValue(_:)` and `COSECertHash`. Certificates stay DER bytes: this package neither parses nor validates them. One certificate is a byte string and several are an array; a one-element array is accepted when reading. Either bucket is allowed, so pass `requireProtected: true` when nothing else covers the end-entity certificate (RFC 9360 §2). A protected `x5u` covers the URI, not the certificates fetched from it. `COSECertHash.matches(certificate:)` checks an `x5t` with the RFC 9054 hashes.
- RFC 9338 countersignatures: `countersigned(using:)` adds a V2 countersignature (label 11) to a `COSESign1`, the body of a `COSESign`, a `COSESignature`, `COSEMac0`, `COSEMac`, `COSEEncrypt0`, `COSEEncrypt`, `COSERecipient` or another `COSECountersignature`, and `verifyCountersignature(at:using:)` checks one under the `allowedAlgorithms`, protected `alg` and `crit` rules of `verify`. Each of those calls reads all of label 11, so to check every countersignature, pass each that `countersignatures()` returns to `verifyCountersignature(_:using:)`, which also checks one read on its own. `countersignedAbbreviated(using:)` and `verifyAbbreviatedCountersignature(using:algorithm:)` do the abbreviated form (label 12), `verifyV1Countersignature(at:using:)` and `verifyV1Countersignature(_:using:)` check RFC 8152 ones (label 7), `COSECountersignature` reads and writes tag 19, and `COSEStructure.countersignature` writes `Countersign_structure`. An empty signature, tag or ciphertext is refused, since the structure is not finished; a direct recipient has an empty ciphertext, so a countersignature on it would fit any recipient with the same protected header. `COSECountersignable` is conformed to by this package's types only; a minor release may add requirements to it.
- `COSEKey` and `COSEKeySet` read and write EC2 (P-256, P-384, P-521, compressed points too), OKP (Ed25519) and symmetric keys, and keep every parameter they do not know.
- A private key read from a `COSEKey` is checked against its `x` and `y` (or OKP `x`) when they are present, and `invalidKey` is thrown on a mismatch. An AKP key is checked against its `pub` the same way. An EC2 private key without `x` or `y`, or an OKP private key without `x`, which RFC 9053 allows, gets its public key, and so its `verifier()`, from `d`.
- `verify` and `verifySignature(at:)` take `allowedAlgorithms: Set<COSEAlgorithm>?`. A protected `alg` outside the set throws `unsupportedAlgorithm` before any signature or MAC is checked, for example `allowedAlgorithms: [.hmacSHA256]` refuses HMAC 256/64. `nil`, the default, accepts any `alg` the key can use except HMAC 256/64: a 32-byte key also checks HMAC 256/256, so the sender's `alg` would otherwise choose an 8-byte tag. To accept HMAC 256/64, list it (`allowedAlgorithms: [.hmacSHA256Truncated64]`) or verify with the `authenticator()` of a `COSEKey` whose `alg` is HMAC 256/64. `authenticate` still makes HMAC 256/64 tags.
- Content encryption: `encrypt` and `decrypt` on `COSEEncrypt0` and `COSEEncrypt` take A128GCM, A192GCM and A256GCM (swift-crypto's `AES.GCM`) and ChaCha20/Poly1305, with a `SymmetricKey` of exactly the algorithm's key size. `encrypt` writes a fresh random 12-byte IV unless you pass `nonce: .iv(_:)` or `.partialIV(_:)`, which leave it to you never to reuse a nonce under a key. `decrypt` refuses every other `alg`, including HMAC, `direct` and RFC 9459's AES-CTR and AES-CBC, and takes `allowedAlgorithms`, external AAD and a detached ciphertext as `verify` does. On a `COSEEncrypt` every recipient must be direct (`alg` -6 with an empty protected header and ciphertext), so the key is the content key of all of them and `kid` is not matched. A tag that does not verify throws `decryptionFailed`, which carries no detail. `COSEKey.contentKey()` honours the key's `alg`, its `key_ops` (`encrypt` and `decrypt`) and its Base IV.
- `COSEKey.verifier()`, `signer()` and `authenticator()` honour the key. With `alg`, the result accepts only that algorithm (a signer writes it), and `verifier()` and `signer()` throw `invalidKey` for an EC2 or OKP `alg` that does not fit the key, for example EdDSA on P-256. With `key_ops`, `verifier()` needs `verify`, `signer()` needs `sign`, and the authenticator needs `MAC create` to make a tag and `MAC verify` to check one, or `invalidKey` is thrown. `symmetricKey()` and the `p256PublicKey()`-style accessors return the raw key and ignore both.
- ML-DSA-65 and ML-DSA-87 ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) sign and verify with swift-crypto's `MLDSA65` and `MLDSA87` keys, with an empty context and no HashML-DSA. `COSEKey` reads and writes the AKP key type (`pub`, and `priv` as the 32-byte seed). ML-DSA-44 is recognized but throws `unsupportedAlgorithm`, since swift-crypto has no `MLDSA44`. On Apple platforms the ML-DSA API needs iOS 26 or macOS 26 and the like; below that, `COSEKey.signer()` and `verifier()` throw `unsupportedAlgorithm`.
- Algorithms, labels, curves and key types are open structs. Another package adds its own, and conforms its own key type to `COSESigner` and `COSEVerifier` to plug in. Minor releases add registered values to these types, so give a public addition a prefix or keep it internal (see [Versioning](#versioning)). This example uses a private-use value, below -65536:

```swift
extension COSEAlgorithm { static let acmeSignature: COSEAlgorithm = -65537 }

extension AcmePublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .acmeSignature else { throw .unsupportedAlgorithm(algorithm) }
    return verify(signature, message)
  }
}
```

## CWT

The `CWT` product reads, builds and checks CBOR Web Tokens ([RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)) on top of `COSE`.

```swift
import CWT
import Crypto
import Foundation

let key = P256.Signing.PrivateKey()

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
- `validatedClaims(using:at:leeway:issuer:audience:)` also requires `iss` to be the expected issuer and `aud` to be or hold the expected audience, compared byte for byte with no normalisation. `CWTClaims.validateIssuer(_:)` and `validateAudience(_:)` check claims you read yourself.
- `CWT.encrypted(_:algorithm:using:)` builds a `COSEEncrypt0` with AES-GCM or ChaCha20/Poly1305, and with `recipientKeyID:` a `COSEEncrypt` with one direct recipient. The verifier `.decryption(key)` decrypts either, and `validatedClaims` checks the plaintext's claims as it checks a signed token's. `.layers([.decryption(key), .signature(publicKey)])` checks a CWT signed and then encrypted with one verifier for each layer, and `validatedClaims` refuses a token with more or fewer layers than verifiers.

## Performance

`Benchmarks/` is a separate package (ordo-one/benchmark), so the library keeps its two dependencies. `Benchmarks/run.sh` runs every benchmark in its own process, in alternating sweeps, and prints p50 wall clock, mallocs, bytes and instructions; `ARC=1` runs sweeps that count retains, releases and object allocations instead. It refuses a run with errors or no work. Each message workload is timed as a whole (`verify`), as swift-crypto alone on the same bytes (`bare`), with the crypto stubbed out (`null`) and as parse only (`parse`); the package's own cost is `verify - bare`.

```sh
swift build --configuration release --package-path Benchmarks
REPEAT=5 Benchmarks/run.sh
```

Apple M3 Max, macOS 27.3, Swift 6.4.4, release build, median of 5 sweeps. Time in ns, mallocs and bytes per call; "over" is the package's own time, `verify - bare`.

| Workload | verify | bare crypto | over | mallocs | bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| mdoc issuerAuth (ES256, 2 certs, 3 KB MSO) | 92,159 | 89,343 | 2,816 | 19 | 10,898 |
| DeviceMac (HMAC 256/256, detached) | 2,501 | 1,750 | 751 | 15 | 1,342 |
| DeviceSignature (ES256, detached) | 90,559 | 88,767 | 1,792 | 10 | 2,364 |
| Ed25519 Sign1 | 34,239 | 33,631 | 608 | 14 | 3,097 |
| ML-DSA-65 Sign1 | 54,399 | 53,503 | 896 | 12 | 29,011 |
| COSE_Key P-256 to public key | 1,542 | 667 | 875 | 12 | 1,606 |
| COSE_KeySet of 10 to public keys | 12,959 | 5,583 | 7,376 | 122 | 16,524 |
| CWT (RFC 8392 A.3 shape) | 89,791 | 88,703 | 1,088 | 18 | 3,032 |

The ECDSA workloads are bound by the curve arithmetic, so their `verify - bare` is within the run-to-run noise of the crypto; the `null` op (crypto stubbed out, not in the table) is the steady number: 1,542, 750, 750 and 1,792 ns for issuerAuth, DeviceMac, DeviceSignature and CWT. Parsing is bound by swift-cbor's decoder, which accounts for 55 to 80 percent of `parse`.

The pure-Swift hashes of RFC 9054, on 1 MiB: SHA-512/256 760 MB/s, SHAKE128 995 MB/s, SHAKE256 806 MB/s (swift-crypto SHA-256 2,852 MB/s and SHA-512 1,672 MB/s, which use the CPU's instructions).

## Platforms

Swift 6.4. iOS 16, macOS 13, tvOS 16, watchOS 9 and visionOS 1; Linux, Windows, Android and WASI.

## Not supported

- ML-DSA-44: swift-crypto has no `MLDSA44`.
- AES-CCM, AES-CBC-MAC and HKDF-AES-MAC: swift-crypto's `Crypto` module has none of them, and this package stays off `_CryptoExtras`.
- Brainpool, Ed448 and X448: RFC 9864's ESB256, ESB320, ESB384 and ESB512 (ECDSA on the Brainpool curves 256 to 259), its Ed448 (-53), EdDSA (-8) with an Ed448 key (crv 7), and X448 key agreement (crv 5). All are planned for 1.3, in pure Swift.
- AES-CTR and AES-CBC content encryption of [RFC 9459](https://www.rfc-editor.org/rfc/rfc9459) (A128CTR, A192CTR and A256CTR, -65534 to -65532; A128CBC, A192CBC and A256CBC, -65531 to -65529): not supported and not planned. They are not AEAD, and the IANA registry marks them Deprecated. A decryptor that accepts them lets an attacker switch an AES-GCM message to AES-CTR and strip its tag, or to AES-CBC and guess the plaintext 16 bytes at a time from whether the padding is accepted (RFC 9459 §8). Content encryption uses AEAD algorithms only.
- Async signers: `COSESigner`, `COSEVerifier` and `COSEAuthenticator` are synchronous.
- Countersignatures: RFC 8152 ones are verified under label 7 but not made, since RFC 9338 deprecates them, and label 9 (CounterSignature0), which RFC 9338 leaves optional, is not verified. An abbreviated countersignature (label 12) is made and checked without `sign_protected`, as RFC 9338 §3.3 says; go-cose writes an empty one, so neither verifies the other's. RFC 9338 defines no countersignature timestamp, so there is none.
- Key distribution: `COSEEncrypt0` and `COSEEncrypt` encrypt and decrypt content with the AEAD algorithms above, and `COSEEncrypt` does so only with direct recipients, whose key the caller already holds. Recovering the content key from a recipient, with key wrap, key agreement or direct key with HKDF, is planned for 1.2.

## Versioning

swift-cose follows [Semantic Versioning](https://semver.org). It covers the public API of the `COSE` and `CWT` modules. It does not cover the text of error messages and `description` output, `FuzzCOSE`, the tests or the benchmarks.

`COSEError`, `COSENonce`, `CWTError` and `CWT.Verifier` may gain cases in a minor release, so a `switch` over one of them needs `@unknown default`.

A minor release also adds IANA-registered values as statics on `COSEAlgorithm`, `COSELabel`, `COSECurve`, `COSEKeyType` and `COSEKeyOperation`, and members to the COSE and CWT types. A package that extends these types publicly should use names that cannot collide, such as names with a prefix, or keep the extension internal. An internal declaration in an app's own module wins over the library's, so a new release does not break it. Two public declarations of one name collide. If a module `Plugin` declares a public `COSEAlgorithm.a128GCM` and a later swift-cose release declares one too, a plain `.a128GCM` is ambiguous in code that imports both, and Swift 6.4's module selector picks one: `COSEAlgorithm.Plugin::a128GCM`, or `.Plugin::a128GCM` where the type is known. In Swift 6.4.4, write each selector in a statement of its own. Two selectors for one name in one expression, such as `[.Plugin::a128GCM, .COSE::a128GCM]` as `allowedAlgorithms`, both resolve to the same module, with no diagnostic.

The public API exposes swift-cbor types such as `CBORValue` and `CBORMap`, so a major release of swift-cbor means a major release of swift-cose.

The public API also exposes swift-crypto types: the key conformances such as `P256.Signing.PrivateKey: COSESigner` and `SymmetricKey: COSEAuthenticator`, the `COSEKey.init(_:)` initializers that take swift-crypto keys, `p256PublicKey()` and the other key accessors, and the `MLDSA65` and `MLDSA87` keys. Package.swift requires swift-crypto `from: "5.0.0"`. A new swift-crypto major whose types stay compatible is taken in a minor release that widens this range. One that breaks them means a major release of swift-cose.

A patch release never raises the Swift tools version, a minimum platform version or the minimum version of a dependency. A minor release can, and its release notes say so.

## License

MIT. See [LICENSE](LICENSE).
