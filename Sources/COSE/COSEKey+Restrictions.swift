import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

struct AlgorithmRestrictedVerifier: COSEVerifier {
  let base: any COSEVerifier
  let allowed: COSEAlgorithm

  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == allowed else { throw .unsupportedAlgorithm(algorithm) }
    return try base.isValidSignature(signature, over: message, algorithm: algorithm)
  }
}

struct KeyDeclaredSigner: COSESigner {
  let base: any COSESigner
  let algorithm: COSEAlgorithm

  func signature(over message: Data) throws(COSEError) -> Data {
    try base.signature(over: message)
  }
}

struct KeyRestrictedAuthenticator: COSEAuthenticator {
  let key: SymmetricKey
  let allowed: COSEAlgorithm?
  let canCreate: Bool
  let canVerify: Bool

  func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data {
    guard canCreate else { throw .invalidKey("key_ops does not allow MAC create") }
    try check(algorithm)
    return try key.authenticationCode(for: message, algorithm: algorithm)
  }

  func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard canVerify else { throw .invalidKey("key_ops does not allow MAC verify") }
    try check(algorithm)
    return try key.isValidAuthenticationCode(tag, for: message, algorithm: algorithm)
  }

  private func check(_ algorithm: COSEAlgorithm) throws(COSEError) {
    if let allowed, algorithm != allowed { throw .unsupportedAlgorithm(algorithm) }
  }
}

struct KeyRestrictedContentKey: COSEContentKey {
  let key: SymmetricKey
  let allowed: COSEAlgorithm?
  let canEncrypt: Bool
  let canDecrypt: Bool
  let baseIV: Data?

  func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    guard canEncrypt else { throw .invalidKey("key_ops does not allow encrypt") }
    try check(algorithm)
    return try key.encryptContent(plaintext, algorithm: algorithm, nonce: nonce, additionalAuthenticatedData: additionalAuthenticatedData)
  }

  func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    guard canDecrypt else { throw .invalidKey("key_ops does not allow decrypt") }
    try check(algorithm)
    return try key.decryptContent(ciphertext, algorithm: algorithm, nonce: nonce, additionalAuthenticatedData: additionalAuthenticatedData)
  }

  private func check(_ algorithm: COSEAlgorithm) throws(COSEError) {
    if let allowed, algorithm != allowed { throw .unsupportedAlgorithm(algorithm) }
  }
}

struct KeyRestrictedRecipientKey: COSERecipientKey {
  let key: SymmetricKey
  let allowed: COSEAlgorithm?
  let operations: [COSEKeyOperation]?

  func symmetricSecret(for algorithm: COSEAlgorithm, operation: COSEKeyOperation) throws(COSEError) -> SymmetricKey {
    if let operations, !operations.contains(where: { Self.entry($0, allows: operation) }) {
      throw .invalidKey("key_ops does not allow \(operation)")
    }
    if let allowed, algorithm != allowed { throw .unsupportedAlgorithm(algorithm) }
    return key
  }

  func sharedSecret(with publicKey: COSEKey, algorithm: COSEAlgorithm) throws(COSEError) -> SymmetricKey {
    throw .unsupportedAlgorithm(algorithm)
  }

  /// Checks whether the `key_ops` entry `entry` allows `operation`: `derive bits` also allows `derive key`, and `encrypt` and `decrypt` also allow `wrap key` and `unwrap key`.
  ///
  /// - Returns: `true` when it does.
  private static func entry(_ entry: COSEKeyOperation, allows operation: COSEKeyOperation) -> Bool {
    switch operation {
    case .deriveKey: entry == .deriveKey || entry == .deriveBits
    case .wrapKey: entry == .wrapKey || entry == .encrypt
    case .unwrapKey: entry == .unwrapKey || entry == .decrypt
    default: entry == operation
    }
  }
}

extension COSEKey {
  func requireOperation(_ operation: COSEKeyOperation) throws(COSEError) {
    if let operations = keyOperations, !operations.contains(operation) {
      throw .invalidKey("key_ops does not allow \(operation)")
    }
  }

  /// The algorithms that fit this EC2 or OKP key: its own, or the fully-specified one.
  var curveAlgorithms: Set<COSEAlgorithm> {
    switch (keyType, curve) {
    case (.ec2, .p256): [.es256, .esp256]
    case (.ec2, .p384): [.es384, .esp384]
    case (.ec2, .p521): [.es512, .esp512]
    case (.okp, .ed25519): [.eddsa, .ed25519]
    default: []
    }
  }

  /// A MAC authenticator for the `k` of this key, bound by its `alg` and `key_ops`.
  ///
  /// When it is used, the authenticator throws ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm other than `alg`, and ``COSEError/invalidKey(_:)`` when `key_ops` leaves out `MAC create` or `MAC verify` for the call, or the key is shorter than the algorithm needs.
  ///
  /// - Returns: The authenticator.
  /// - Throws: ``COSEError/invalidKey(_:)`` as ``symmetricKey()`` does.
  public func authenticator() throws(COSEError) -> any COSEAuthenticator {
    let key = try symmetricKey()
    let operations = keyOperations
    return KeyRestrictedAuthenticator(
      key: key,
      allowed: algorithm,
      canCreate: operations?.contains(.macCreate) ?? true,
      canVerify: operations?.contains(.macVerify) ?? true
    )
  }

  /// A content key for the `k` of this key, bound by its `alg` and `key_ops`, with its Base IV as ``COSEContentKey/baseIV`` (RFC 9053 §4.1, §4.3).
  ///
  /// When it is used, the content key throws ``COSEError/invalidKey(_:)`` when `key_ops` leaves out `encrypt` or `decrypt` for the call, ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm other than `alg`, and what `SymmetricKey` throws, for example ``COSEError/invalidKey(_:)`` for a `k` of another length than the algorithm's key.
  ///
  /// - Returns: The content key.
  /// - Throws: ``COSEError/invalidKey(_:)`` as ``symmetricKey()`` does.
  public func contentKey() throws(COSEError) -> any COSEContentKey {
    let key = try symmetricKey()
    let operations = keyOperations
    return KeyRestrictedContentKey(
      key: key,
      allowed: algorithm,
      canEncrypt: operations?.contains(.encrypt) ?? true,
      canDecrypt: operations?.contains(.decrypt) ?? true,
      baseIV: baseIV
    )
  }
}
