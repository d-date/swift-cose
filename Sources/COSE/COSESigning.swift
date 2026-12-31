import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Produces COSE signatures. Conform a type from any package, for example a
/// Brainpool or Ed448 key, to sign with it.
public protocol COSESigner: Sendable {
  /// The identifier written into the `alg` header.
  var algorithm: COSEAlgorithm { get }
  /// The signature over `message` in the form COSE carries it (RFC 9053 §2).
  func signature(over message: Data) throws(COSEError) -> Data
}

/// Checks COSE signatures. A verifier throws ``COSEError/unsupportedAlgorithm(_:)``
/// for an algorithm its key cannot use, and answers `false` for a signature that
/// is malformed or does not match.
public protocol COSEVerifier: Sendable {
  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool
}

/// A signer that writes another identifier than its base, for example
/// ``COSEAlgorithm/esp256`` where the key's own signer says ES256. The
/// identifier is the caller's claim; a verifier refuses one that does not fit
/// its key.
public struct COSEDeclaredSigner<Base: COSESigner>: COSESigner {
  public let base: Base
  public let algorithm: COSEAlgorithm

  public func signature(over message: Data) throws(COSEError) -> Data {
    try base.signature(over: message)
  }
}

extension COSESigner {
  public func declaring(_ algorithm: COSEAlgorithm) -> COSEDeclaredSigner<Self> {
    COSEDeclaredSigner(base: self, algorithm: algorithm)
  }
}

private func signed(_ body: () throws -> Data) throws(COSEError) -> Data {
  do {
    return try body()
  } catch {
    throw .invalidKey("Signing failed: \(error)")
  }
}

extension P256.Signing.PrivateKey: COSESigner {
  public var algorithm: COSEAlgorithm { .es256 }
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message).rawRepresentation }
  }
}

#if canImport(CryptoKit)
  /// A P-256 key in the Secure Enclave. It writes ES256, or ESP256 through `declaring(.esp256)`,
  /// and its `publicKey` is a `P256.Signing.PublicKey`, which verifies.
  extension SecureEnclave.P256.Signing.PrivateKey: COSESigner {
    public var algorithm: COSEAlgorithm { .es256 }
    public func signature(over message: Data) throws(COSEError) -> Data {
      try signed { try signature(for: message).rawRepresentation }
    }
  }
#endif

extension P384.Signing.PrivateKey: COSESigner {
  public var algorithm: COSEAlgorithm { .es384 }
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message).rawRepresentation }
  }
}

extension P521.Signing.PrivateKey: COSESigner {
  public var algorithm: COSEAlgorithm { .es512 }
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message).rawRepresentation }
  }
}

extension Curve25519.Signing.PrivateKey: COSESigner {
  public var algorithm: COSEAlgorithm { .eddsa }
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message) }
  }
}

extension P256.Signing.PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .es256 || algorithm == .esp256 else { throw .unsupportedAlgorithm(algorithm) }
    guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
    return isValidSignature(signature, for: message)
  }
}

extension P384.Signing.PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .es384 || algorithm == .esp384 else { throw .unsupportedAlgorithm(algorithm) }
    guard let signature = try? P384.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
    return isValidSignature(signature, for: message)
  }
}

extension P521.Signing.PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .es512 || algorithm == .esp512 else { throw .unsupportedAlgorithm(algorithm) }
    guard let signature = try? P521.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
    return isValidSignature(signature, for: message)
  }
}

extension Curve25519.Signing.PublicKey: COSEVerifier {
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .eddsa || algorithm == .ed25519 else { throw .unsupportedAlgorithm(algorithm) }
    return isValidSignature(signature, for: message)
  }
}
