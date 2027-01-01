# ``COSE``

Sign, MAC, encrypt and read COSE messages (RFC 9052, RFC 9053) with swift-crypto keys.

## Overview

COSE encodes with [swift-cbor](https://github.com/d-date/swift-cbor) and does its cryptography with [swift-crypto](https://github.com/apple/swift-crypto).

```swift
import COSE
import Crypto
import Foundation

let key = P256.Signing.PrivateKey()
let message = try COSESign1.sign(payload: Data("hello".utf8), using: key)
let bytes = message.encoded()                       // tag 18

let received = try COSESign1(decoding: bytes)
try received.verify(using: key.publicKey)           // throws when the signature does not match
```

Each message reads with or without its tag and writes either way. ``COSEHeaders`` keeps the protected bucket as the bytes it was read from, since those bytes are what a signature or MAC covers. `sign` and `authenticate` put `alg` in the protected header. `verify` takes `allowedAlgorithms` and refuses an `alg` outside it before it checks any signature or tag.

ES256, ES384, ES512, EdDSA, the RFC 9864 fully-specified IDs, ML-DSA-65 and ML-DSA-87 sign and verify with swift-crypto keys, and a key only takes the algorithms of its own curve. RFC 9864 has the IANA registry mark ES256, ES384, ES512 and EdDSA Deprecated because they do not name the curve. The P-256, P-384, P-521 and Ed25519 keys still write them by default, so that verifiers that know only the RFC 9053 identifiers accept the message, and `declaring(.esp256)` and the like write the fully-specified ones. HMAC uses `SymmetricKey` and compares tags in constant time. On Apple platforms ML-DSA needs iOS 26, macOS 26 and the like.

``COSEKey`` and ``COSEKeySet`` read and write EC2, OKP, AKP and symmetric keys, and keep every parameter they do not know. ``COSEKey`` also makes a signer, verifier, authenticator or content key that honours the key's `alg` and `key_ops`.

``COSEEncrypt0`` and ``COSEEncrypt`` encrypt and decrypt with A128GCM, A192GCM, A256GCM and ChaCha20/Poly1305, through a ``COSEContentKey`` such as `SymmetricKey`. `encrypt` writes a fresh random IV unless a ``COSENonce`` says otherwise. `decrypt` refuses every other `alg` and, on ``COSEEncrypt``, every recipient that is not direct, since this package does not yet recover a key from a recipient.

Every message, signer, recipient and countersignature is a ``COSECountersignable``. `countersigned(using:)` adds an RFC 9338 countersignature under label 11, and `verifyCountersignature(at:using:)` checks one with the rules `verify` uses. To check them all, pass each that `countersignatures()` returns to `verifyCountersignature(_:using:)`. ``COSECountersignature`` reads and writes one on its own, with tag 19.

### Extending

Algorithms, labels, curves and key types are open structs, so another package adds its own. It conforms its own key type to ``COSESigner`` and ``COSEVerifier``, to ``COSEAuthenticator``, or to ``COSEContentKey``, to plug in. Minor releases add registered values to these types, so give a public addition a prefix or keep it internal. This example uses a private-use value, below -65536.

```swift
extension COSEAlgorithm { static let acmeSignature: COSEAlgorithm = -65537 }

extension AcmePublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .acmeSignature else { throw .unsupportedAlgorithm(algorithm) }
    return verify(signature, message)
  }
}
```

## Topics

### Messages

- ``COSESign1``
- ``COSESign``
- ``COSESignature``
- ``COSEMac0``
- ``COSEMac``
- ``COSEEncrypt0``
- ``COSEEncrypt``
- ``COSERecipient``

### Countersignatures

- ``COSECountersignature``
- ``COSECountersignable``

### Headers and Structures

- ``COSEHeaders``
- ``COSEStructure``
- ``COSECertHash``

### Identifiers

- ``COSEAlgorithm``
- ``COSELabel``
- ``COSEKeyType``
- ``COSECurve``
- ``COSEKeyOperation``
- ``COSEIdentifier``

### Keys

- ``COSEKey``
- ``COSEKeySet``

### Signing and MACs

- ``COSESigner``
- ``COSEVerifier``
- ``COSEDeclaredSigner``
- ``COSEAuthenticator``

### Encryption

- ``COSEContentKey``
- ``COSENonce``

### Key Distribution

- ``COSEKeyDistribution``
- ``COSERecipientKey``
- ``COSEKDFContext``

### Errors

- ``COSEError``
