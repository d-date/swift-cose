import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// HKDF over COSE_KDF_Context (RFC 9053 §5), for direct+HKDF and for ECDH.
///
/// Not implemented yet: every entry point throws ``COSEError/unsupportedAlgorithm(_:)``.
enum RecipientKDF {
  /// Derives `keyDataLength` bits of HKDF (RFC 5869) over `secret`: with SHA-256 for `algorithm` -10, -25, -27 and -29 to -34, SHA-512 for -11, -26 and -28; with `salt`, none when `nil`; and with the COSE_KDF_Context (RFC 9053 §5.2) of `algorithmID`, the `alg` of the layer the key is for, `keyDataLength`, `protectedBytes` and `parties` as `info`.
  ///
  /// - Returns: The derived key.
  static func deriveKey(
    from secret: SymmetricKey,
    algorithm: COSEAlgorithm,
    algorithmID: COSEAlgorithm,
    keyDataLength: Int,
    protectedBytes: Data,
    salt: Data?,
    parties: COSEKDFContext
  ) throws(COSEError) -> SymmetricKey {
    throw .unsupportedAlgorithm(algorithm)
  }
}
