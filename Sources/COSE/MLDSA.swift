import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// ML-DSA for COSE (RFC 9964). The context string is always empty (§5) and
/// HashML-DSA is not used (§7.2).
extension COSEAlgorithm {
  public static let mldsa44: COSEAlgorithm = -48
  public static let mldsa65: COSEAlgorithm = -49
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

@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA65.PrivateKey: COSESigner {
  public var algorithm: COSEAlgorithm { .mldsa65 }
  public func signature(over message: Data) throws(COSEError) -> Data {
    try mldsaSigned { try signature(for: message) }
  }
}

@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA87.PrivateKey: COSESigner {
  public var algorithm: COSEAlgorithm { .mldsa87 }
  public func signature(over message: Data) throws(COSEError) -> Data {
    try mldsaSigned { try signature(for: message) }
  }
}

@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA65.PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .mldsa65 else { throw .unsupportedAlgorithm(algorithm) }
    return isValidSignature(signature, for: message)
  }
}

@available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
extension MLDSA87.PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .mldsa87 else { throw .unsupportedAlgorithm(algorithm) }
    return isValidSignature(signature, for: message)
  }
}
