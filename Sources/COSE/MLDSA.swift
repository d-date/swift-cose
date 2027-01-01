import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// ML-DSA for COSE (RFC 9964).
///
/// The context string is always empty (§5) and HashML-DSA is not used (§7.2).
extension COSEAlgorithm {
  /// ML-DSA-44 (-48).
  ///
  /// Recognised only: swift-crypto has no ML-DSA-44, so nothing here signs or verifies it.
  public static let mldsa44: COSEAlgorithm = -48
  /// ML-DSA-65 (-49).
  ///
  /// `MLDSA65` keys sign and verify it.
  public static let mldsa65: COSEAlgorithm = -49
  /// ML-DSA-87 (-50).
  ///
  /// `MLDSA87` keys sign and verify it.
  public static let mldsa87: COSEAlgorithm = -50
}

private func mldsaSigned(_ body: () throws -> Data) throws(COSEError) -> Data {
  do {
    return try body()
  } catch {
    throw .invalidKey("Signing failed: \(error)")
  }
}

// ML-DSA-44 is recognized but not implemented: swift-crypto has no MLDSA44.

/// Signs ML-DSA-65 with an empty context string.
@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA65.PrivateKey: COSESigner {
  /// Always ``COSEAlgorithm/mldsa65``.
  public var algorithm: COSEAlgorithm { .mldsa65 }
  /// The ML-DSA-65 signature over `message` with an empty context string (RFC 9964 §5).
  ///
  /// - Parameter message: The message to sign.
  /// - Returns: The signature.
  /// - Throws: ``COSEError/invalidKey(_:)`` if swift-crypto fails to sign.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try mldsaSigned { try signature(for: message) }
  }
}

/// Signs ML-DSA-87 with an empty context string.
@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA87.PrivateKey: COSESigner {
  /// Always ``COSEAlgorithm/mldsa87``.
  public var algorithm: COSEAlgorithm { .mldsa87 }
  /// The ML-DSA-87 signature over `message` with an empty context string (RFC 9964 §5).
  ///
  /// - Parameter message: The message to sign.
  /// - Returns: The signature.
  /// - Throws: ``COSEError/invalidKey(_:)`` if swift-crypto fails to sign.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try mldsaSigned { try signature(for: message) }
  }
}

/// Verifies ML-DSA-65 with an empty context string.
@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA65.PublicKey: COSEVerifier {
  /// Whether `signature` is a valid ML-DSA-65 signature over `message` with an empty context string.
  ///
  /// - Parameters:
  ///   - signature: The signature to check.
  ///   - message: The signed message.
  ///   - algorithm: The message's `alg`.
  /// - Returns: Whether the signature is valid.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` unless `algorithm` is ML-DSA-65.
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .mldsa65 else { throw .unsupportedAlgorithm(algorithm) }
    return isValidSignature(signature, for: message)
  }
}

/// Verifies ML-DSA-87 with an empty context string.
@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA87.PublicKey: COSEVerifier {
  /// Whether `signature` is a valid ML-DSA-87 signature over `message` with an empty context string.
  ///
  /// - Parameters:
  ///   - signature: The signature to check.
  ///   - message: The signed message.
  ///   - algorithm: The message's `alg`.
  /// - Returns: Whether the signature is valid.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` unless `algorithm` is ML-DSA-87.
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .mldsa87 else { throw .unsupportedAlgorithm(algorithm) }
    return isValidSignature(signature, for: message)
  }
}
