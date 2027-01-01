import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// A key that recovers, from one COSE_recipient, the content key of a COSE_Encrypt or the MAC
/// key of a COSE_Mac, or that a sender uses to make one (RFC 9052 §8.5, RFC 9053 §5, §6).
///
/// The library runs the recipient algorithm: it reads and checks the headers, builds
/// COSE_KDF_Context, runs HKDF and AES Key Wrap, checks the peer's public key and refuses an
/// all-zero shared secret. The key hands over its secret for the algorithm named, and nothing else.
///
/// `SymmetricKey` conforms for direct, direct+HKDF and AES Key Wrap; the KeyAgreement private
/// keys of P-256, P-384, P-521 and X25519, and `SecureEnclave.P256.KeyAgreement.PrivateKey`, for
/// ECDH; ``COSEKey/recipientKey()`` returns one bound by the key's `alg` and `key_ops`. A
/// `SymmetricKey` serves every symmetric recipient algorithm its length fits, so pin one with
/// `allowedAlgorithms`, or use ``COSEKey/recipientKey()`` with `alg` (RFC 9053 §6.1.1.1, RFC 9864
/// §7). A type from another package conforms by implementing both requirements, and throws
/// ``COSEError/unsupportedAlgorithm(_:)`` from the one it does not serve.
public protocol COSERecipientKey: Sendable {
  /// The symmetric secret for `algorithm`: for direct (-6) the content or MAC key itself, and
  /// `algorithm` is then the content or MAC `alg`; for direct+HKDF (-10, -11) the HKDF input; for
  /// A128KW, A192KW and A256KW (-3 to -5) the key-encryption key. `operation` is what the library
  /// does next: `encrypt`, `decrypt`, `MAC create` or `MAC verify` for direct, `derive key` for
  /// direct+HKDF, and `wrap key` or `unwrap key` for key wrap.
  ///
  /// Throw ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm the key refuses and
  /// ``COSEError/invalidKey(_:)`` for one it cannot use for `operation`.
  func symmetricSecret(for algorithm: COSEAlgorithm, operation: COSEKeyOperation) throws(COSEError) -> SymmetricKey

  /// The ECDH shared secret (RFC 9053 §6.3.1) of this private key and `publicKey`, for
  /// `algorithm`, one of -25 to -34: the x-coordinate in as many bytes as the field on P-256,
  /// P-384 and P-521, the function's output on X25519 and X448. `publicKey` is the sender's
  /// ephemeral or static key or, when this is the sender's static key, the recipient's. The
  /// library has checked that it has no `d` and no `key_ops`, and that its `alg`, if any, is
  /// `algorithm`. On P-256, P-384, P-521 and X25519 the library has also checked the point: on
  /// the curve, with coordinates as long as the field, a sign-bit `y` expanded, so `publicKey`
  /// always has both coordinates. On any other curve it checks nothing more, and the key must
  /// check the point. The key checks that `kty` and `crv` are its own. After the call the
  /// library refuses a secret that is all zeros, and on those four curves one of another length
  /// than the field.
  ///
  /// Throw ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm the key refuses and
  /// ``COSEError/invalidKey(_:)`` for a `publicKey` on another curve or not on the curve.
  func sharedSecret(with publicKey: COSEKey, algorithm: COSEAlgorithm) throws(COSEError) -> SymmetricKey
}

/// `self` for every symmetric recipient algorithm; the library checks that its length fits.
extension SymmetricKey: COSERecipientKey {
  /// `self`, whatever `algorithm` and `operation` are; the library checks that its length fits.
  ///
  /// A 32-byte key fits direct with A256GCM or ChaCha20/Poly1305, direct+HKDF and A256KW alike.
  /// RFC 9053 §6.1.1.1 asks for one algorithm per key, so pin it with `allowedAlgorithms`, or use
  /// the ``COSEKey/recipientKey()`` of a ``COSEKey`` whose `alg` names it.
  public func symmetricSecret(for algorithm: COSEAlgorithm, operation: COSEKeyOperation) throws(COSEError) -> SymmetricKey {
    self
  }

  /// Throws ``COSEError/unsupportedAlgorithm(_:)``: a symmetric key does no key agreement.
  public func sharedSecret(with publicKey: COSEKey, algorithm: COSEAlgorithm) throws(COSEError) -> SymmetricKey {
    throw .unsupportedAlgorithm(algorithm)
  }
}

extension COSEKey {
  /// This key as a recipient key, bound by its `alg` and `key_ops` (RFC 9053 §6): the `k` of a
  /// Symmetric key, or the `d` of an EC2 key on P-256, P-384 or P-521 or an OKP key on X25519.
  ///
  /// A Symmetric key's `alg` may be a content or MAC algorithm, for direct, direct+HKDF (-10,
  /// -11) or A128KW, A192KW or A256KW (-3 to -5). Its `key_ops` needs `encrypt`, `decrypt`,
  /// `MAC create` or `MAC verify` for direct, `derive key` or `derive bits` for direct+HKDF, and
  /// `wrap key` or `encrypt` to wrap, `unwrap key` or `decrypt` to unwrap.
  ///
  /// Throws ``COSEError/invalidKey(_:)`` for another key type or curve, an EC2 or OKP key without
  /// `d`, an `alg` that cannot fit the key, a key-wrap `alg` whose `k` has the wrong length, or as
  /// ``symmetricKey()`` and the private-key conversions do. When it is used, the key throws
  /// ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm other than `alg`, and
  /// ``COSEError/invalidKey(_:)`` when `key_ops` leaves out the operation.
  public func recipientKey() throws(COSEError) -> any COSERecipientKey {
    if keyType == .ec2 || keyType == .okp { return try RecipientKeyAgreement.recipientKey(for: self) }
    let key = try symmetricKey()
    if let algorithm {
      switch algorithm.recipientFamily {
      case .keyDerivation?, .keyWrap?: break
      default:
        guard algorithm.contentKeyLength != nil || algorithm.macKeyLength != nil else {
          throw .invalidKey("alg \(algorithm) does not fit this key")
        }
      }
      if let length = algorithm.keyWrapLength, key.bitCount != 8 * length {
        throw .invalidKey("\(algorithm) needs a key of \(length) bytes")
      }
    }
    return KeyRestrictedRecipientKey(key: key, allowed: algorithm, operations: keyOperations)
  }
}
