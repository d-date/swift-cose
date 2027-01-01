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
  /// The recipient key of an EC2 key on P-256, P-384 or P-521 or an OKP key on X25519, bound by
  /// its `alg` and `key_ops`, as ``COSEKey/recipientKey()`` documents.
  static func recipientKey(for key: COSEKey) throws(COSEError) -> any COSERecipientKey {
    throw .invalidKey("No recipient key for kty \(key.keyType) with crv \(key.curve.map(\.description) ?? "none")")
  }
}
