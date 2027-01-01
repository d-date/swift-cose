import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// ECDH-ES and ECDH-SS (RFC 9053 §6.3, §6.4): the peer's public key, the shared secret, and the
/// recipient keys of EC2 and OKP keys.
///
/// Not implemented yet: every entry point throws, and no key agreement is computed.
enum RecipientKeyAgreement {
  /// `peer`, the ephemeral key of ECDH-ES or the trusted static key of ECDH-SS, checked for
  /// `algorithm` (RFC 9053 §6.3.1): no `d`, no `key_ops`, and an `alg` that is absent or
  /// `algorithm`; on P-256, P-384, P-521 and X25519 also a point on the curve with coordinates as
  /// long as the field. It comes back with a sign-bit `y` expanded.
  ///
  /// Throws ``COSEError/invalidKey(_:)`` for `d`, `key_ops` or a point the curve refuses, and
  /// ``COSEError/unsupportedAlgorithm(_:)`` for another `alg`.
  static func validatedPeer(_ peer: COSEKey, algorithm: COSEAlgorithm) throws(COSEError) -> COSEKey {
    throw .unsupportedAlgorithm(algorithm)
  }

  /// The shared secret Z of `key` and the checked `peer` for `algorithm` (RFC 9053 §6.3.1). Throws
  /// what `key` throws, and ``COSEError/invalidKey(_:)`` for a Z that is all zeros or, on P-256,
  /// P-384, P-521 and X25519, of another length than the field.
  static func sharedSecret(of key: some COSERecipientKey, with peer: COSEKey, algorithm: COSEAlgorithm) throws(COSEError) -> SymmetricKey {
    throw .unsupportedAlgorithm(algorithm)
  }

  /// A fresh ephemeral key for ECDH-ES on the curve of the checked `peer`, as the `ephemeral key`
  /// header carries it (kty, crv, x and, for EC2, y uncompressed, RFC 9053 §6.3.1), and the shared
  /// secret Z of it and `peer`, checked as ``sharedSecret(of:with:algorithm:)`` checks it. `scalar`
  /// is the secret scalar of the ephemeral private key instead of a random one; only tests give it.
  static func ephemeral(agreeingWith peer: COSEKey, algorithm: COSEAlgorithm, scalar: Data?) throws(COSEError) -> (publicKey: COSEKey, secret: SymmetricKey) {
    throw .unsupportedAlgorithm(algorithm)
  }

  /// The recipient key of an EC2 key on P-256, P-384 or P-521 or an OKP key on X25519, bound by
  /// its `alg` and `key_ops`, as ``COSEKey/recipientKey()`` documents.
  static func recipientKey(for key: COSEKey) throws(COSEError) -> any COSERecipientKey {
    throw .invalidKey("No recipient key for kty \(key.keyType) with crv \(key.curve.map(\.description) ?? "none")")
  }
}
