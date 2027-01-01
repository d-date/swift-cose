import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Produces COSE signatures.
///
/// Conform a type from any package, for example a key in a hardware token, to sign with it.
public protocol COSESigner: Sendable {
  /// The identifier written into the `alg` header.
  var algorithm: COSEAlgorithm { get }
  /// Signs `message`.
  ///
  /// - Parameter message: The bytes to sign.
  /// - Returns: The signature over `message` in the form COSE carries it (RFC 9053 §2).
  /// - Throws: A ``COSEError`` when the signer fails to sign; the swift-crypto signers throw ``COSEError/invalidKey(_:)``.
  func signature(over message: Data) throws(COSEError) -> Data
}

/// Checks COSE signatures.
///
/// A verifier throws ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm its key cannot use, and answers `false` for a signature that is malformed or does not match.
public protocol COSEVerifier: Sendable {
  /// Checks whether `signature` is a valid signature over `message` under `algorithm`.
  ///
  /// - Parameters:
  ///   - signature: The signature to check.
  ///   - message: The bytes the signature covers.
  ///   - algorithm: The message's `alg`.
  /// - Returns: `true` for a valid signature, and `false` for a signature that is malformed or does not match.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm the key cannot use.
  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool
}

/// A signer that writes another identifier than its base, for example ``COSEAlgorithm/esp256`` where the key's own signer says ES256.
///
/// The identifier is the caller's claim; a verifier refuses one that does not fit its key.
///
/// RFC 9864 has the IANA registry mark ES256, ES384, ES512 and EdDSA Deprecated because they do not name the curve. The P-256, P-384, P-521 and Ed25519 keys still write them by default, so that verifiers that know only the RFC 9053 identifiers accept the message. ``COSESigner/declaring(_:)`` with ``COSEAlgorithm/esp256``, ``COSEAlgorithm/esp384``, ``COSEAlgorithm/esp512`` and ``COSEAlgorithm/ed25519`` writes the fully-specified identifiers.
public struct COSEDeclaredSigner<Base: COSESigner>: COSESigner {
  /// The signer that makes the signature.
  public let base: Base
  /// The identifier written into `alg` in place of the base's.
  public let algorithm: COSEAlgorithm

  /// Signs `message` with the base.
  ///
  /// - Parameter message: The bytes to sign.
  /// - Returns: The base's signature over `message`.
  /// - Throws: What the base throws.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try base.signature(over: message)
  }
}

extension COSESigner {
  /// This signer writing `algorithm` into `alg`, for example `key.declaring(.esp256)` for a P-256 key.
  ///
  /// Nothing checks that `algorithm` fits the key; a verifier refuses one that does not.
  ///
  /// - Parameter algorithm: The identifier to write into `alg`.
  /// - Returns: A ``COSEDeclaredSigner`` with this signer as its base.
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

/// Signs ES256 with a P-256 key, or ESP256 through ``COSESigner/declaring(_:)`` with ``COSEAlgorithm/esp256``.
extension P256.Signing.PrivateKey: COSESigner {
  /// Always ``COSEAlgorithm/es256``.
  public var algorithm: COSEAlgorithm { .es256 }
  /// Signs the SHA-256 digest of `message`.
  ///
  /// - Parameter message: The bytes to sign.
  /// - Returns: `r` and `s` in 64 bytes (RFC 9053 §2.1).
  /// - Throws: ``COSEError/invalidKey(_:)`` if swift-crypto fails to sign.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message).rawRepresentation }
  }
}

#if canImport(CryptoKit)
  /// A P-256 key in the Secure Enclave.
  ///
  /// It writes ES256, or ESP256 through ``COSESigner/declaring(_:)`` with ``COSEAlgorithm/esp256``, and its `publicKey` is a `P256.Signing.PublicKey`, which verifies.
  extension SecureEnclave.P256.Signing.PrivateKey: COSESigner {
    /// Always ``COSEAlgorithm/es256``.
    public var algorithm: COSEAlgorithm { .es256 }
    /// Signs the SHA-256 digest of `message` in the Secure Enclave.
    ///
    /// - Parameter message: The bytes to sign.
    /// - Returns: `r` and `s` in 64 bytes (RFC 9053 §2.1).
    /// - Throws: ``COSEError/invalidKey(_:)`` if the Secure Enclave fails to sign.
    public func signature(over message: Data) throws(COSEError) -> Data {
      try signed { try signature(for: message).rawRepresentation }
    }
  }
#endif

/// Signs ES384 with a P-384 key, or ESP384 through ``COSESigner/declaring(_:)`` with ``COSEAlgorithm/esp384``.
extension P384.Signing.PrivateKey: COSESigner {
  /// Always ``COSEAlgorithm/es384``.
  public var algorithm: COSEAlgorithm { .es384 }
  /// Signs the SHA-384 digest of `message`.
  ///
  /// - Parameter message: The bytes to sign.
  /// - Returns: `r` and `s` in 96 bytes (RFC 9053 §2.1).
  /// - Throws: ``COSEError/invalidKey(_:)`` if swift-crypto fails to sign.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message).rawRepresentation }
  }
}

/// Signs ES512 with a P-521 key, or ESP512 through ``COSESigner/declaring(_:)`` with ``COSEAlgorithm/esp512``.
extension P521.Signing.PrivateKey: COSESigner {
  /// Always ``COSEAlgorithm/es512``.
  public var algorithm: COSEAlgorithm { .es512 }
  /// Signs the SHA-512 digest of `message`.
  ///
  /// - Parameter message: The bytes to sign.
  /// - Returns: `r` and `s` in 132 bytes (RFC 9053 §2.1).
  /// - Throws: ``COSEError/invalidKey(_:)`` if swift-crypto fails to sign.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message).rawRepresentation }
  }
}

/// Signs EdDSA with an Ed25519 key, or Ed25519 (-19) through ``COSESigner/declaring(_:)`` with ``COSEAlgorithm/ed25519``.
extension Curve25519.Signing.PrivateKey: COSESigner {
  /// Always ``COSEAlgorithm/eddsa``.
  public var algorithm: COSEAlgorithm { .eddsa }
  /// Signs `message` with Ed25519.
  ///
  /// - Parameter message: The bytes to sign.
  /// - Returns: The 64-byte Ed25519 signature over `message` (RFC 9053 §2.2).
  /// - Throws: ``COSEError/invalidKey(_:)`` if swift-crypto fails to sign.
  public func signature(over message: Data) throws(COSEError) -> Data {
    try signed { try signature(for: message) }
  }
}

/// Verifies ES256 and ESP256 with a P-256 key.
extension P256.Signing.PublicKey: COSEVerifier {
  /// Checks whether `signature` is valid over `message`.
  ///
  /// - Parameters:
  ///   - signature: `r` and `s` in 64 bytes (RFC 9053 §2.1).
  ///   - message: The bytes the signature covers.
  ///   - algorithm: The message's `alg`.
  /// - Returns: Whether `signature` is valid over `message`; `false` for a signature of any other length.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` unless `algorithm` is ES256 or ESP256.
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .es256 || algorithm == .esp256 else { throw .unsupportedAlgorithm(algorithm) }
    guard let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
    return isValidSignature(signature, for: message)
  }
}

/// Verifies ES384 and ESP384 with a P-384 key.
extension P384.Signing.PublicKey: COSEVerifier {
  /// Checks whether `signature` is valid over `message`.
  ///
  /// - Parameters:
  ///   - signature: `r` and `s` in 96 bytes (RFC 9053 §2.1).
  ///   - message: The bytes the signature covers.
  ///   - algorithm: The message's `alg`.
  /// - Returns: Whether `signature` is valid over `message`; `false` for a signature of any other length.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` unless `algorithm` is ES384 or ESP384.
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .es384 || algorithm == .esp384 else { throw .unsupportedAlgorithm(algorithm) }
    guard let signature = try? P384.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
    return isValidSignature(signature, for: message)
  }
}

/// Verifies ES512 and ESP512 with a P-521 key.
extension P521.Signing.PublicKey: COSEVerifier {
  /// Checks whether `signature` is valid over `message`.
  ///
  /// - Parameters:
  ///   - signature: `r` and `s` in 132 bytes (RFC 9053 §2.1).
  ///   - message: The bytes the signature covers.
  ///   - algorithm: The message's `alg`.
  /// - Returns: Whether `signature` is valid over `message`; `false` for a signature of any other length.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` unless `algorithm` is ES512 or ESP512.
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .es512 || algorithm == .esp512 else { throw .unsupportedAlgorithm(algorithm) }
    guard let signature = try? P521.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
    return isValidSignature(signature, for: message)
  }
}

/// Verifies EdDSA and Ed25519 (-19) with an Ed25519 key.
extension Curve25519.Signing.PublicKey: COSEVerifier {
  /// Checks whether `signature` is a valid Ed25519 signature over `message`.
  ///
  /// - Parameters:
  ///   - signature: The Ed25519 signature to check.
  ///   - message: The bytes the signature covers.
  ///   - algorithm: The message's `alg`.
  /// - Returns: Whether `signature` is a valid Ed25519 signature over `message`.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` unless `algorithm` is EdDSA or Ed25519.
  public func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == .eddsa || algorithm == .ed25519 else { throw .unsupportedAlgorithm(algorithm) }
    return isValidSignature(signature, for: message)
  }
}
