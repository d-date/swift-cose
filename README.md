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
- `COSEStructure` writes `Sig_structure`, `MAC_structure` and `Enc_structure` straight into one buffer, with `external_aad` and a detached payload.
- ES256, ES384, ES512, EdDSA and the RFC 9864 fully-specified IDs (ESP256, ESP384, ESP512, Ed25519) sign and verify with swift-crypto keys. A key only takes the algorithms of its own curve. HMAC 256/64, 256/256, 384/384 and 512/512 use `SymmetricKey`, and tags are compared in constant time.
- `COSEKey` and `COSEKeySet` read and write EC2 (P-256, P-384, P-521, compressed points too), OKP (Ed25519) and symmetric keys, and keep every parameter they do not know.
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

## Platforms

Swift 6.4. iOS 16, macOS 13, tvOS 16, watchOS 9 and visionOS 1; Linux, Windows, Android and WASI.

## License

MIT. See [LICENSE](LICENSE).
