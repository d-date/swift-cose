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

extension COSEKey {
  func requireOperation(_ operation: COSEKeyOperation) throws(COSEError) {
    if let operations = keyOperations, !operations.contains(operation) {
      throw .invalidKey("key_ops does not allow \(operation)")
    }
  }

  /// The algorithms a signer for this EC2 or OKP key may write: its own, or the fully-specified one.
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
  /// Throws ``COSEError/invalidKey(_:)`` as ``symmetricKey()`` does. When it is used, the
  /// authenticator throws ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm other than `alg`,
  /// and ``COSEError/invalidKey(_:)`` when `key_ops` leaves out `MAC create` or `MAC verify` for
  /// the call, or the key is shorter than the algorithm needs.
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
}
