import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// AES Key Wrap (RFC 3394) for A128KW, A192KW and A256KW (RFC 9053 §6.2.1), on its own and after ECDH (RFC 9053 §6.4.1).
///
/// Not implemented yet: every entry point throws ``COSEError/unsupportedAlgorithm(_:)``.
enum RecipientKeyWrap {
  /// Wraps `key` under `kek` with `algorithm`.
  ///
  /// - Returns: The wrapped key.
  /// - Throws: ``COSEError/invalidKey(_:)`` for a `kek` of another length than `algorithm` takes.
  static func wrap(_ key: SymmetricKey, algorithm: COSEAlgorithm, kek: SymmetricKey) throws(COSEError) -> Data {
    throw .unsupportedAlgorithm(algorithm)
  }

  /// Unwraps `wrapped` under `kek` with `algorithm`.
  ///
  /// - Returns: The key that `wrapped` holds.
  /// - Throws: ``COSEError/invalidKey(_:)`` for a `kek` of another length than `algorithm` takes, and `failure` when `wrapped` does not unwrap.
  static func unwrap(_ wrapped: Data, algorithm: COSEAlgorithm, kek: SymmetricKey, failure: COSEError) throws(COSEError) -> SymmetricKey {
    throw .unsupportedAlgorithm(algorithm)
  }
}
