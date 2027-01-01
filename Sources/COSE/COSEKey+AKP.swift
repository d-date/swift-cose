import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

extension COSEKeyType {
  /// Algorithm Key Pair (RFC 9964 §3).
  public static let akp: COSEKeyType = 7
}

extension COSEKey {
  /// AKP `pub`.
  public static let akpPublicLabel: COSELabel = -1
  /// AKP `priv`; for ML-DSA the 32-byte seed (RFC 9964 §4).
  public static let akpPrivateLabel: COSELabel = -2

  /// An AKP key (RFC 9964 §3): `pub`, and for a private key `priv`.
  ///
  /// `alg` is required, since the algorithm decides how to read the key. The values are written as given and checked only on conversion.
  ///
  /// - Parameters:
  ///   - algorithm: The `alg`.
  ///   - pub: The public key `pub`.
  ///   - priv: The private key `priv`, or `nil` for a public key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - keyOperations: The `key_ops`, or `nil` for none.
  ///   - baseIV: The Base IV, or `nil` for none.
  /// - Returns: The AKP key.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for an empty `keyOperations`, or an identifier made with ``COSEIdentifier/init(uncheckedCBORValue:)`` that is neither an integer nor a text string.
  public static func akp(
    algorithm: COSEAlgorithm,
    pub: Data,
    priv: Data? = nil,
    keyID: Data? = nil,
    keyOperations: [COSEKeyOperation]? = nil,
    baseIV: Data? = nil
  ) throws(COSEError) -> COSEKey {
    var map = CBORMap()
    try map.add(keyTypeLabel.cborValue, COSEKeyType.akp.cborValue)
    if let keyID { try map.add(keyIDLabel.cborValue, .bytes(keyID)) }
    try map.add(algorithmLabel.cborValue, algorithm.cborValue)
    if let keyOperations { try map.add(keyOperationsLabel.cborValue, .array(keyOperations.map(\.cborValue))) }
    if let baseIV { try map.add(baseIVLabel.cborValue, .bytes(baseIV)) }
    try map.add(akpPublicLabel.cborValue, .bytes(pub))
    if let priv { try map.add(akpPrivateLabel.cborValue, .bytes(priv)) }
    return try COSEKey(parameters: map)
  }

  /// An AKP public key for ML-DSA-65, its `alg` ML-DSA-65.
  ///
  /// - Parameters:
  ///   - key: The public key, written as `pub`.
  ///   - keyID: The `kid`, or `nil` for none.
  /// - Throws: As ``akp(algorithm:pub:priv:keyID:keyOperations:baseIV:)`` does.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public init(_ key: MLDSA65.PublicKey, keyID: Data? = nil) throws(COSEError) {
    self = try Self.akp(algorithm: .mldsa65, pub: key.rawRepresentation, keyID: keyID)
  }

  /// An AKP public key for ML-DSA-87, its `alg` ML-DSA-87.
  ///
  /// - Parameters:
  ///   - key: The public key, written as `pub`.
  ///   - keyID: The `kid`, or `nil` for none.
  /// - Throws: As ``akp(algorithm:pub:priv:keyID:keyOperations:baseIV:)`` does.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public init(_ key: MLDSA87.PublicKey, keyID: Data? = nil) throws(COSEError) {
    self = try Self.akp(algorithm: .mldsa87, pub: key.rawRepresentation, keyID: keyID)
  }

  /// An AKP private key for ML-DSA-65, its `alg` ML-DSA-65, with `pub` and the 32-byte seed as `priv`.
  ///
  /// - Parameters:
  ///   - key: The private key.
  ///   - keyID: The `kid`, or `nil` for none.
  /// - Throws: As ``akp(algorithm:pub:priv:keyID:keyOperations:baseIV:)`` does.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public init(_ key: MLDSA65.PrivateKey, keyID: Data? = nil) throws(COSEError) {
    self = try Self.akp(algorithm: .mldsa65, pub: key.publicKey.rawRepresentation, priv: key.seedRepresentation, keyID: keyID)
  }

  /// An AKP private key for ML-DSA-87, its `alg` ML-DSA-87, with `pub` and the 32-byte seed as `priv`.
  ///
  /// - Parameters:
  ///   - key: The private key.
  ///   - keyID: The `kid`, or `nil` for none.
  /// - Throws: As ``akp(algorithm:pub:priv:keyID:keyOperations:baseIV:)`` does.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public init(_ key: MLDSA87.PrivateKey, keyID: Data? = nil) throws(COSEError) {
    self = try Self.akp(algorithm: .mldsa87, pub: key.publicKey.rawRepresentation, priv: key.seedRepresentation, keyID: keyID)
  }

  /// The ML-DSA-65 public key from `pub`.
  ///
  /// `key_ops` is not checked; ``verifier()`` checks it.
  ///
  /// - Returns: The ML-DSA-65 public key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is AKP with `alg` ML-DSA-65 and a 1952-byte `pub` that swift-crypto accepts.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public func mldsa65PublicKey() throws(COSEError) -> MLDSA65.PublicKey {
    let pub = try akpPublic(.mldsa65, size: 1952)
    return try Self.mldsaKey { try MLDSA65.PublicKey(rawRepresentation: pub) }
  }

  /// The ML-DSA-87 public key from `pub`.
  ///
  /// `key_ops` is not checked; ``verifier()`` checks it.
  ///
  /// - Returns: The ML-DSA-87 public key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is AKP with `alg` ML-DSA-87 and a 2592-byte `pub` that swift-crypto accepts.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public func mldsa87PublicKey() throws(COSEError) -> MLDSA87.PublicKey {
    let pub = try akpPublic(.mldsa87, size: 2592)
    return try Self.mldsaKey { try MLDSA87.PublicKey(rawRepresentation: pub) }
  }

  /// Rebuilds the key from the seed in `priv` and checks it against `pub`.
  ///
  /// `key_ops` is not checked; ``signer()`` checks it.
  ///
  /// - Returns: The ML-DSA-65 private key.
  /// - Throws: ``COSEError/invalidKey(_:)`` as ``mldsa65PublicKey()`` does, for a `priv` that is not a 32-byte seed, or when the seed does not make `pub`.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public func mldsa65PrivateKey() throws(COSEError) -> MLDSA65.PrivateKey {
    let publicKey = try mldsa65PublicKey()
    let seed = try akpSeed()
    return try Self.mldsaKey { try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: publicKey) }
  }

  /// Rebuilds the key from the seed in `priv` and checks it against `pub`.
  ///
  /// `key_ops` is not checked; ``signer()`` checks it.
  ///
  /// - Returns: The ML-DSA-87 private key.
  /// - Throws: ``COSEError/invalidKey(_:)`` as ``mldsa87PublicKey()`` does, for a `priv` that is not a 32-byte seed, or when the seed does not make `pub`.
  @available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  public func mldsa87PrivateKey() throws(COSEError) -> MLDSA87.PrivateKey {
    let publicKey = try mldsa87PublicKey()
    let seed = try akpSeed()
    return try Self.mldsaKey { try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: publicKey) }
  }

  func akpVerifier() throws(COSEError) -> any COSEVerifier {
    let algorithm = try akpAlgorithm()
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { throw .unsupportedAlgorithm(algorithm) }
    switch algorithm {
    case .mldsa65: return try mldsa65PublicKey()
    case .mldsa87: return try mldsa87PublicKey()
    default: throw .unsupportedAlgorithm(algorithm)
    }
  }

  func akpSigner() throws(COSEError) -> any COSESigner {
    let algorithm = try akpAlgorithm()
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { throw .unsupportedAlgorithm(algorithm) }
    switch algorithm {
    case .mldsa65: return try mldsa65PrivateKey()
    case .mldsa87: return try mldsa87PrivateKey()
    default: throw .unsupportedAlgorithm(algorithm)
    }
  }

  private func akpAlgorithm() throws(COSEError) -> COSEAlgorithm {
    guard keyType == .akp, let algorithm else { throw .invalidKey("An AKP key needs kty 7 and an alg") }
    return algorithm
  }

  private func akpPublic(_ expected: COSEAlgorithm, size: Int) throws(COSEError) -> Data {
    guard keyType == .akp, algorithm == expected, let pub = self[Self.akpPublicLabel]?.bytesValue, pub.count == size else {
      throw .invalidKey("Not an AKP key for \(expected) with a \(size)-byte pub")
    }
    return pub
  }

  private func akpSeed() throws(COSEError) -> Data {
    guard let seed = self[Self.akpPrivateLabel]?.bytesValue, seed.count == 32 else {
      throw .invalidKey("An ML-DSA priv is a 32-byte seed")
    }
    return seed
  }

  private static func mldsaKey<K>(_ make: () throws -> K) throws(COSEError) -> K {
    do {
      return try make()
    } catch {
      throw .invalidKey("\(error)")
    }
  }
}
