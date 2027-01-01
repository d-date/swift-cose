import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// A COSE_Key `kty` (RFC 9052 §7.1).
public struct COSEKeyType: COSEIdentifier {
  /// The key type as a CBOR integer or text string.
  public let cborValue: CBORValue
  /// `value` as it is, unchecked.
  ///
  /// Use ``COSEIdentifier/init(cbor:)`` for untrusted input.
  ///
  /// - Parameter value: The CBOR value, which must be an integer or a text string.
  public init(uncheckedCBORValue value: CBORValue) { cborValue = value }

  /// OKP (1), an octet key pair such as Ed25519 (RFC 9053 §7.2).
  public static let okp: COSEKeyType = 1
  /// EC2 (2), an elliptic curve key with x and y coordinates (RFC 9053 §7.1.1).
  public static let ec2: COSEKeyType = 2
  /// Symmetric (4), a key `k` of octets (RFC 9053 §7.3).
  public static let symmetric: COSEKeyType = 4
}

/// A COSE elliptic curve (RFC 9053 §7.1).
public struct COSECurve: COSEIdentifier {
  /// The curve as a CBOR integer or text string.
  public let cborValue: CBORValue
  /// `value` as it is, unchecked.
  ///
  /// Use ``COSEIdentifier/init(cbor:)`` for untrusted input.
  ///
  /// - Parameter value: The CBOR value, which must be an integer or a text string.
  public init(uncheckedCBORValue value: CBORValue) { cborValue = value }

  /// P-256 (1), an EC2 curve.
  public static let p256: COSECurve = 1
  /// P-384 (2), an EC2 curve.
  public static let p384: COSECurve = 2
  /// P-521 (3), an EC2 curve.
  public static let p521: COSECurve = 3
  /// X25519 (4), an OKP curve for key agreement.
  ///
  /// No signer or verifier uses it.
  public static let x25519: COSECurve = 4
  /// X448 (5), an OKP curve for key agreement.
  ///
  /// No signer or verifier uses it.
  public static let x448: COSECurve = 5
  /// Ed25519 (6), an OKP curve for EdDSA.
  public static let ed25519: COSECurve = 6
  /// Ed448 (7), an OKP curve for EdDSA.
  ///
  /// This package has no Ed448 signer or verifier.
  public static let ed448: COSECurve = 7
}

/// A COSE_Key `key_ops` entry (RFC 9052 §7.1).
public struct COSEKeyOperation: COSEIdentifier {
  /// The operation as a CBOR integer or text string.
  public let cborValue: CBORValue
  /// `value` as it is, unchecked.
  ///
  /// Use ``COSEIdentifier/init(cbor:)`` for untrusted input.
  ///
  /// - Parameter value: The CBOR value, which must be an integer or a text string.
  public init(uncheckedCBORValue value: CBORValue) { cborValue = value }

  /// `sign` (1).
  ///
  /// ``COSEKey/signer()`` needs it when the key has `key_ops`.
  public static let sign: COSEKeyOperation = 1
  /// `verify` (2).
  ///
  /// ``COSEKey/verifier()`` needs it when the key has `key_ops`.
  public static let verify: COSEKeyOperation = 2
  /// `encrypt` (3).
  public static let encrypt: COSEKeyOperation = 3
  /// `decrypt` (4).
  public static let decrypt: COSEKeyOperation = 4
  /// `wrap key` (5).
  public static let wrapKey: COSEKeyOperation = 5
  /// `unwrap key` (6).
  public static let unwrapKey: COSEKeyOperation = 6
  /// `derive key` (7).
  public static let deriveKey: COSEKeyOperation = 7
  /// `derive bits` (8).
  public static let deriveBits: COSEKeyOperation = 8
  /// `MAC create` (9).
  ///
  /// The ``COSEKey/authenticator()`` of a key with `key_ops` needs it to compute a tag.
  public static let macCreate: COSEKeyOperation = 9
  /// `MAC verify` (10).
  ///
  /// The ``COSEKey/authenticator()`` of a key with `key_ops` needs it to check a tag.
  public static let macVerify: COSEKeyOperation = 10
}

/// A COSE_Key (RFC 9052 §7): a map of parameters, all of which are kept, the ones this package does not know included.
public struct COSEKey: Hashable, Sendable {
  /// `kty` (1).
  public static let keyTypeLabel: COSELabel = 1
  /// `kid` (2).
  public static let keyIDLabel: COSELabel = 2
  /// `alg` (3).
  public static let algorithmLabel: COSELabel = 3
  /// `key_ops` (4).
  public static let keyOperationsLabel: COSELabel = 4
  /// `Base IV` (5).
  public static let baseIVLabel: COSELabel = 5
  /// EC2 and OKP `crv`.
  public static let curveLabel: COSELabel = -1
  /// EC2 and OKP `x`.
  public static let xLabel: COSELabel = -2
  /// EC2 `y`.
  public static let yLabel: COSELabel = -3
  /// EC2 and OKP private key `d`.
  public static let dLabel: COSELabel = -4
  /// Symmetric `k`.
  public static let symmetricKeyLabel: COSELabel = -1

  /// Every parameter, in the order read or built.
  public let parameters: CBORMap

  /// Checks the common parameters of RFC 9052 §7.1 and keeps the map as it is.
  ///
  /// Type-specific parameters such as `crv`, `x` and `k` are checked when the key is converted or used.
  ///
  /// - Parameter parameters: The key's parameters, as a CBOR map.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a label that is not an integer or a text string, a missing `kty`, a `kty`, `alg` or `key_ops` entry that is not an integer or a text string, an empty `key_ops`, or a `kid` or Base IV that is not a byte string.
  public init(parameters: CBORMap) throws(COSEError) {
    var typeIndex: Int?
    var idIndex: Int?
    var algorithmIndex: Int?
    var operationsIndex: Int?
    var baseIVIndex: Int?
    let entries = parameters.entries
    for index in entries.indices {
      switch entries[index].key {
      case .unsigned(let label):
        guard label <= UInt64(Int64.max) else { throw .invalidFormat("Key parameter labels must be integers or text strings") }
        switch label {
        case 1: typeIndex = index
        case 2: idIndex = index
        case 3: algorithmIndex = index
        case 4: operationsIndex = index
        case 5: baseIVIndex = index
        default: break
        }
      case .negative(let magnitude) where magnitude <= UInt64(Int64.max):
        break
      case .negative: throw .invalidFormat("Key parameter labels must be integers or text strings")
      case .text: break
      default: throw .invalidFormat("Key parameter labels must be integers or text strings")
      }
    }
    guard let typeIndex, COSEKeyType(cbor: entries[typeIndex].value) != nil else {
      throw .invalidFormat("A COSE_Key needs a kty that is an integer or a text string")
    }
    if let idIndex, entries[idIndex].value.bytesValue == nil { throw .invalidFormat("kid must be a byte string") }
    if let algorithmIndex, COSEAlgorithm(cbor: entries[algorithmIndex].value) == nil {
      throw .invalidFormat("alg must be an integer or a text string")
    }
    if let operationsIndex {
      guard let list = entries[operationsIndex].value.arrayValue, !list.isEmpty, list.allSatisfy({ COSEKeyOperation(cbor: $0) != nil }) else {
        throw .invalidFormat("key_ops must be a non-empty array of integers or text strings")
      }
    }
    if let baseIVIndex, entries[baseIVIndex].value.bytesValue == nil { throw .invalidFormat("Base IV must be a byte string") }
    self.parameters = parameters
  }

  /// Reads a COSE_Key map.
  ///
  /// - Parameter value: The COSE_Key map.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a non-map or as ``init(parameters:)`` does.
  public init(_ value: CBORValue) throws(COSEError) {
    guard let map = value.mapValue else { throw .invalidFormat("A COSE_Key is a map") }
    try self.init(parameters: map)
  }

  /// Decodes `data` and reads it as ``init(_:)`` does.
  ///
  /// - Parameters:
  ///   - data: The CBOR encoding of a COSE_Key.
  ///   - options: How strictly to decode `data`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options))
  }

  /// The key as a CBOR map.
  public var cborValue: CBORValue { .map(parameters) }
  /// The key encoded as CBOR, its parameters in the order read or built.
  public var encoded: Data { cborValue.encoded }

  /// The raw value of any parameter.
  ///
  /// - Parameter label: The parameter's label.
  /// - Returns: The value; `nil` when the key lacks it.
  public subscript(label: COSELabel) -> CBORValue? {
    parameters[label.cborValue]
  }

  /// `kty`, which every key has.
  public var keyType: COSEKeyType { COSEKeyType(cbor: parameters[Self.keyTypeLabel.cborValue] ?? .null) ?? 0 }
  /// `kid`; `nil` when absent.
  public var keyID: Data? { self[Self.keyIDLabel]?.bytesValue }
  /// `alg`; `nil` when absent.
  ///
  /// ``signer()``, ``verifier()`` and ``authenticator()`` hold the key to it.
  public var algorithm: COSEAlgorithm? { self[Self.algorithmLabel].flatMap { COSEAlgorithm(cbor: $0) } }
  /// `key_ops`; `nil` when absent, which allows every operation.
  public var keyOperations: [COSEKeyOperation]? { self[Self.keyOperationsLabel]?.arrayValue?.compactMap { COSEKeyOperation(cbor: $0) } }
  /// `Base IV`; `nil` when absent.
  public var baseIV: Data? { self[Self.baseIVLabel]?.bytesValue }
  /// `crv` of an EC2 or OKP key; `nil` when absent or not an integer or text string, as for the `k` of a symmetric key and the `pub` of an AKP key, which share label -1.
  public var curve: COSECurve? { self[Self.curveLabel].flatMap { COSECurve(cbor: $0) } }

  /// The y coordinate of an EC2 key: the coordinate itself, or the sign bit of a compressed point.
  public enum YCoordinate: Hashable, Sendable {
    /// The y coordinate, as many bytes as the curve's field size.
    case coordinate(Data)
    /// The sign bit of y for a compressed point (RFC 9053 §7.1.1).
    case isOdd(Bool)
  }

  /// An EC2 key (RFC 9053 §7.1.1): a public key, or a private one with `d`.
  ///
  /// `curve` and the coordinates are written as given and checked only on conversion or use, which throws ``COSEError/invalidKey(_:)``.
  ///
  /// - Parameters:
  ///   - curve: The `crv`.
  ///   - x: The x coordinate.
  ///   - y: The y coordinate, or its sign bit for a compressed point.
  ///   - d: The private key `d`, or `nil` for a public key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  ///   - keyOperations: The `key_ops`, or `nil` for none.
  ///   - baseIV: The Base IV, or `nil` for none.
  /// - Returns: The EC2 key.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for an empty `keyOperations`, or an `algorithm` or `keyOperations` entry made with ``COSEIdentifier/init(uncheckedCBORValue:)`` that is neither an integer nor a text string.
  public static func ec2(
    curve: COSECurve,
    x: Data,
    y: YCoordinate,
    d: Data? = nil,
    keyID: Data? = nil,
    algorithm: COSEAlgorithm? = nil,
    keyOperations: [COSEKeyOperation]? = nil,
    baseIV: Data? = nil
  ) throws(COSEError) -> COSEKey {
    var map = CBORMap()
    try map.add(keyTypeLabel.cborValue, COSEKeyType.ec2.cborValue)
    try addCommon(&map, keyID, algorithm, keyOperations, baseIV)
    try map.add(curveLabel.cborValue, curve.cborValue)
    try map.add(xLabel.cborValue, .bytes(x))
    switch y {
    case .coordinate(let data): try map.add(yLabel.cborValue, .bytes(data))
    case .isOdd(let odd): try map.add(yLabel.cborValue, .bool(odd))
    }
    if let d { try map.add(dLabel.cborValue, .bytes(d)) }
    return try COSEKey(parameters: map)
  }

  /// An OKP key (RFC 9053 §7.2): a public key, or a private one with `d`.
  ///
  /// `curve` and the values are written as given and checked only on conversion or use, which throws ``COSEError/invalidKey(_:)``.
  ///
  /// - Parameters:
  ///   - curve: The `crv`.
  ///   - x: The public key `x`.
  ///   - d: The private key `d`, or `nil` for a public key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  ///   - keyOperations: The `key_ops`, or `nil` for none.
  ///   - baseIV: The Base IV, or `nil` for none.
  /// - Returns: The OKP key.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for an empty `keyOperations`, or an `algorithm` or `keyOperations` entry made with ``COSEIdentifier/init(uncheckedCBORValue:)`` that is neither an integer nor a text string.
  public static func okp(
    curve: COSECurve,
    x: Data,
    d: Data? = nil,
    keyID: Data? = nil,
    algorithm: COSEAlgorithm? = nil,
    keyOperations: [COSEKeyOperation]? = nil,
    baseIV: Data? = nil
  ) throws(COSEError) -> COSEKey {
    var map = CBORMap()
    try map.add(keyTypeLabel.cborValue, COSEKeyType.okp.cborValue)
    try addCommon(&map, keyID, algorithm, keyOperations, baseIV)
    try map.add(curveLabel.cborValue, curve.cborValue)
    try map.add(xLabel.cborValue, .bytes(x))
    if let d { try map.add(dLabel.cborValue, .bytes(d)) }
    return try COSEKey(parameters: map)
  }

  /// A symmetric key (RFC 9053 §7.3).
  ///
  /// - Parameters:
  ///   - key: The key, written as `k`.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  ///   - keyOperations: The `key_ops`, or `nil` for none.
  ///   - baseIV: The Base IV, or `nil` for none.
  /// - Returns: The symmetric key.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for an empty `keyOperations`, or an identifier made with ``COSEIdentifier/init(uncheckedCBORValue:)`` that is neither an integer nor a text string.
  public static func symmetric(
    _ key: SymmetricKey,
    keyID: Data? = nil,
    algorithm: COSEAlgorithm? = nil,
    keyOperations: [COSEKeyOperation]? = nil,
    baseIV: Data? = nil
  ) throws(COSEError) -> COSEKey {
    var map = CBORMap()
    try map.add(keyTypeLabel.cborValue, COSEKeyType.symmetric.cborValue)
    try addCommon(&map, keyID, algorithm, keyOperations, baseIV)
    try map.add(symmetricKeyLabel.cborValue, .bytes(key.withUnsafeBytes { Data($0) }))
    return try COSEKey(parameters: map)
  }

  private static func addCommon(
    _ map: inout CBORMap,
    _ keyID: Data?,
    _ algorithm: COSEAlgorithm?,
    _ keyOperations: [COSEKeyOperation]?,
    _ baseIV: Data?
  ) throws(COSEError) {
    if let keyID { try map.add(keyIDLabel.cborValue, .bytes(keyID)) }
    if let algorithm { try map.add(algorithmLabel.cborValue, algorithm.cborValue) }
    if let keyOperations { try map.add(keyOperationsLabel.cborValue, .array(keyOperations.map(\.cborValue))) }
    if let baseIV { try map.add(baseIVLabel.cborValue, .bytes(baseIV)) }
  }

  /// An EC2 public key on P-256.
  ///
  /// - Parameters:
  ///   - key: The public key, written as `x` and `y`.
  ///   - compressed: Whether to write only the sign bit of y.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: P256.Signing.PublicKey, compressed: Bool = false, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPublic(.p256, key.rawRepresentation, size: 32, compressed: compressed, keyID, algorithm)
  }

  /// An EC2 public key on P-384.
  ///
  /// - Parameters:
  ///   - key: The public key, written as `x` and `y`.
  ///   - compressed: Whether to write only the sign bit of y.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: P384.Signing.PublicKey, compressed: Bool = false, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPublic(.p384, key.rawRepresentation, size: 48, compressed: compressed, keyID, algorithm)
  }

  /// An EC2 public key on P-521.
  ///
  /// - Parameters:
  ///   - key: The public key, written as `x` and `y`.
  ///   - compressed: Whether to write only the sign bit of y.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: P521.Signing.PublicKey, compressed: Bool = false, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPublic(.p521, key.rawRepresentation, size: 66, compressed: compressed, keyID, algorithm)
  }

  /// An EC2 private key on P-256, with `x`, `y` and `d`.
  ///
  /// - Parameters:
  ///   - key: The private key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: P256.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPrivate(.p256, key.publicKey.rawRepresentation, key.rawRepresentation, size: 32, keyID, algorithm)
  }

  /// An EC2 private key on P-384, with `x`, `y` and `d`.
  ///
  /// - Parameters:
  ///   - key: The private key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: P384.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPrivate(.p384, key.publicKey.rawRepresentation, key.rawRepresentation, size: 48, keyID, algorithm)
  }

  /// An EC2 private key on P-521, with `x`, `y` and `d`.
  ///
  /// - Parameters:
  ///   - key: The private key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: P521.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPrivate(.p521, key.publicKey.rawRepresentation, key.rawRepresentation, size: 66, keyID, algorithm)
  }

  /// An OKP public key on Ed25519.
  ///
  /// - Parameters:
  ///   - key: The public key, written as `x`.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: Curve25519.Signing.PublicKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.okp(curve: .ed25519, x: key.rawRepresentation, keyID: keyID, algorithm: algorithm)
  }

  /// An OKP private key on Ed25519, with `x` and `d`.
  ///
  /// - Parameters:
  ///   - key: The private key.
  ///   - keyID: The `kid`, or `nil` for none.
  ///   - algorithm: The `alg`, or `nil` for none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` only for an `algorithm` that is neither an integer nor a text string.
  public init(_ key: Curve25519.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.okp(curve: .ed25519, x: key.publicKey.rawRepresentation, d: key.rawRepresentation, keyID: keyID, algorithm: algorithm)
  }

  private static func ecPublic(_ curve: COSECurve, _ raw: Data, size: Int, compressed: Bool, _ keyID: Data?, _ algorithm: COSEAlgorithm?) throws(COSEError) -> COSEKey {
    let x = raw.prefix(size)
    let y = raw.suffix(size)
    return try ec2(curve: curve, x: Data(x), y: compressed ? .isOdd((y.last ?? 0) & 1 == 1) : .coordinate(Data(y)), keyID: keyID, algorithm: algorithm)
  }

  private static func ecPrivate(_ curve: COSECurve, _ raw: Data, _ d: Data, size: Int, _ keyID: Data?, _ algorithm: COSEAlgorithm?) throws(COSEError) -> COSEKey {
    try ec2(curve: curve, x: Data(raw.prefix(size)), y: .coordinate(Data(raw.suffix(size))), d: d, keyID: keyID, algorithm: algorithm)
  }

  // MARK: Conversion to swift-crypto keys

  /// The P-256 public key from `x` and `y`, either coordinate or sign bit, or from `d` when a private key lacks either.
  ///
  /// `alg` and `key_ops` are not checked; ``verifier()`` checks them.
  ///
  /// - Returns: The P-256 public key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is EC2 on P-256 with a 32-byte `x` and a 32-byte or boolean `y` that make a point on the curve; for a key with `d` that lacks either, as ``p256PrivateKey()`` does.
  public func p256PublicKey() throws(COSEError) -> P256.Signing.PublicKey {
    if derivesPublicKey {
      // Rebuilt from the point: on the BoringSSL backend a private key's publicKey keeps a copy of d.
      let point = try p256PrivateKey().publicKey.x963Representation
      return try Self.key { try P256.Signing.PublicKey(x963Representation: point) }
    }
    return try ec2PublicKey(.p256, size: 32) { point, compressed in
      compressed ? try P256.Signing.PublicKey(compressedRepresentation: point) : try P256.Signing.PublicKey(x963Representation: point)
    }
  }

  /// The P-384 public key from `x` and `y`, either coordinate or sign bit, or from `d` when a private key lacks either.
  ///
  /// `alg` and `key_ops` are not checked; ``verifier()`` checks them.
  ///
  /// - Returns: The P-384 public key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is EC2 on P-384 with a 48-byte `x` and a 48-byte or boolean `y` that make a point on the curve; for a key with `d` that lacks either, as ``p384PrivateKey()`` does.
  public func p384PublicKey() throws(COSEError) -> P384.Signing.PublicKey {
    if derivesPublicKey {
      // Rebuilt from the point: on the BoringSSL backend a private key's publicKey keeps a copy of d.
      let point = try p384PrivateKey().publicKey.x963Representation
      return try Self.key { try P384.Signing.PublicKey(x963Representation: point) }
    }
    return try ec2PublicKey(.p384, size: 48) { point, compressed in
      compressed ? try P384.Signing.PublicKey(compressedRepresentation: point) : try P384.Signing.PublicKey(x963Representation: point)
    }
  }

  /// The P-521 public key from `x` and `y`, either coordinate or sign bit, or from `d` when a private key lacks either.
  ///
  /// `alg` and `key_ops` are not checked; ``verifier()`` checks them.
  ///
  /// - Returns: The P-521 public key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is EC2 on P-521 with a 66-byte `x` and a 66-byte or boolean `y` that make a point on the curve; for a key with `d` that lacks either, as ``p521PrivateKey()`` does.
  public func p521PublicKey() throws(COSEError) -> P521.Signing.PublicKey {
    if derivesPublicKey {
      // Rebuilt from the point: on the BoringSSL backend a private key's publicKey keeps a copy of d.
      let point = try p521PrivateKey().publicKey.x963Representation
      return try Self.key { try P521.Signing.PublicKey(x963Representation: point) }
    }
    return try ec2PublicKey(.p521, size: 66) { point, compressed in
      compressed ? try P521.Signing.PublicKey(compressedRepresentation: point) : try P521.Signing.PublicKey(x963Representation: point)
    }
  }

  /// The P-256 private key from `d`.
  ///
  /// `alg` and `key_ops` are not checked; ``signer()`` checks them.
  ///
  /// - Returns: The P-256 private key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is EC2 on P-256 with a 32-byte `d` that is a valid scalar, or when an `x` or `y` that is present does not match the public key of `d`.
  public func p256PrivateKey() throws(COSEError) -> P256.Signing.PrivateKey {
    let d = try privateScalar(.p256, size: 32)
    let key = try Self.key { try P256.Signing.PrivateKey(rawRepresentation: d) }
    try requireCoordinates(match: key.publicKey.rawRepresentation, size: 32)
    return key
  }

  /// The P-384 private key from `d`.
  ///
  /// `alg` and `key_ops` are not checked; ``signer()`` checks them.
  ///
  /// - Returns: The P-384 private key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is EC2 on P-384 with a 48-byte `d` that is a valid scalar, or when an `x` or `y` that is present does not match the public key of `d`.
  public func p384PrivateKey() throws(COSEError) -> P384.Signing.PrivateKey {
    let d = try privateScalar(.p384, size: 48)
    let key = try Self.key { try P384.Signing.PrivateKey(rawRepresentation: d) }
    try requireCoordinates(match: key.publicKey.rawRepresentation, size: 48)
    return key
  }

  /// The P-521 private key from `d`.
  ///
  /// `alg` and `key_ops` are not checked; ``signer()`` checks them.
  ///
  /// - Returns: The P-521 private key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is EC2 on P-521 with a 66-byte `d` that is a valid scalar, or when an `x` or `y` that is present does not match the public key of `d`.
  public func p521PrivateKey() throws(COSEError) -> P521.Signing.PrivateKey {
    let d = try privateScalar(.p521, size: 66)
    let key = try Self.key { try P521.Signing.PrivateKey(rawRepresentation: d) }
    try requireCoordinates(match: key.publicKey.rawRepresentation, size: 66)
    return key
  }

  /// The Ed25519 public key from `x`, or from `d` when a private key lacks `x`.
  ///
  /// `alg` and `key_ops` are not checked; ``verifier()`` checks them.
  ///
  /// - Returns: The Ed25519 public key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is OKP on Ed25519 with a 32-byte `x`; for a key with `d` that lacks `x`, as ``ed25519PrivateKey()`` does.
  public func ed25519PublicKey() throws(COSEError) -> Curve25519.Signing.PublicKey {
    if derivesPublicKey { return try ed25519PrivateKey().publicKey }
    let x = try okpValue(Self.xLabel)
    return try Self.key { try Curve25519.Signing.PublicKey(rawRepresentation: x) }
  }

  /// The Ed25519 private key from `d`.
  ///
  /// `alg` and `key_ops` are not checked; ``signer()`` checks them.
  ///
  /// - Returns: The Ed25519 private key.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless the key is OKP on Ed25519 with a 32-byte `d`, or when an `x` that is present is not the 32-byte public key of `d`.
  public func ed25519PrivateKey() throws(COSEError) -> Curve25519.Signing.PrivateKey {
    let d = try okpValue(Self.dLabel)
    let key = try Self.key { try Curve25519.Signing.PrivateKey(rawRepresentation: d) }
    if self[Self.xLabel] != nil, try okpValue(Self.xLabel) != key.publicKey.rawRepresentation {
      throw .invalidKey("d does not match x")
    }
    return key
  }

  /// The `k` of a symmetric key.
  ///
  /// `alg`, `key_ops` and the length are not checked; the ``authenticator()`` and the ``contentKey()`` check all three when they are used.
  ///
  /// - Returns: The key `k`.
  /// - Throws: ``COSEError/invalidKey(_:)`` unless `kty` is Symmetric and `k` is a non-empty byte string.
  public func symmetricKey() throws(COSEError) -> SymmetricKey {
    guard keyType == .symmetric, let k = self[Self.symmetricKeyLabel]?.bytesValue, !k.isEmpty else {
      throw .invalidKey("Not a symmetric COSE_Key with a k")
    }
    return SymmetricKey(data: k)
  }

  /// The public key as a verifier.
  ///
  /// A key with `alg` verifies only that algorithm, which must fit the key as it must for ``signer()``, and one with `key_ops` needs `verify` in it.
  ///
  /// EC2 keys on P-256, P-384 and P-521, OKP keys on Ed25519 and AKP keys for ML-DSA-65 and ML-DSA-87 have one. The public key is read from `x` and `y` (or `pub`). An EC2 or OKP private key that lacks `x` (or, for EC2, `y`) has its public key derived from `d`, as ``p256PublicKey()`` and the other conversions do.
  ///
  /// - Returns: The verifier.
  /// - Throws: ``COSEError/invalidKey(_:)`` when `key_ops` leaves out `verify`, for any other key type or curve, for an EC2 or OKP `alg` that does not fit, for an AKP key without `alg`, or as the matching conversion such as ``p256PublicKey()`` does; ``COSEError/unsupportedAlgorithm(_:)`` for an AKP `alg` other than ML-DSA-65 and ML-DSA-87, or for ML-DSA before iOS 26, macOS 26 and the like.
  public func verifier() throws(COSEError) -> any COSEVerifier {
    try requireOperation(.verify)
    let base: any COSEVerifier
    switch (keyType, curve) {
    case (.ec2, .p256): base = try p256PublicKey()
    case (.ec2, .p384): base = try p384PublicKey()
    case (.ec2, .p521): base = try p521PublicKey()
    case (.okp, .ed25519): base = try ed25519PublicKey()
    case (.akp, _): base = try akpVerifier()
    default: throw .invalidKey("No verifier for kty \(keyType) with crv \(curve.map(\.description) ?? "none")")
    }
    guard let algorithm else { return base }
    // akpVerifier() has already refused an AKP alg it cannot verify.
    if keyType != .akp, !curveAlgorithms.contains(algorithm) { throw .invalidKey("alg \(algorithm) does not fit this key") }
    return AlgorithmRestrictedVerifier(base: base, allowed: algorithm)
  }

  /// The private key as a signer.
  ///
  /// A key with `alg` signs with that algorithm, which must fit the key, and one with `key_ops` needs `sign` in it.
  ///
  /// The key types are those of ``verifier()``. An EC2 or OKP key's `alg` fits when it is the curve's algorithm or its fully-specified one, for example ES256 or ESP256 on P-256.
  ///
  /// - Returns: The signer.
  /// - Throws: ``COSEError/invalidKey(_:)`` when `key_ops` leaves out `sign`, for any other key type or curve, for an `alg` that does not fit, for an AKP key without `alg`, or as the matching conversion such as ``p256PrivateKey()`` does; ``COSEError/unsupportedAlgorithm(_:)`` for an AKP `alg` other than ML-DSA-65 and ML-DSA-87, or for ML-DSA before iOS 26, macOS 26 and the like.
  public func signer() throws(COSEError) -> any COSESigner {
    try requireOperation(.sign)
    let base: any COSESigner
    switch (keyType, curve) {
    case (.ec2, .p256): base = try p256PrivateKey()
    case (.ec2, .p384): base = try p384PrivateKey()
    case (.ec2, .p521): base = try p521PrivateKey()
    case (.okp, .ed25519): base = try ed25519PrivateKey()
    case (.akp, _): base = try akpSigner()
    default: throw .invalidKey("No signer for kty \(keyType) with crv \(curve.map(\.description) ?? "none")")
    }
    guard let algorithm, algorithm != base.algorithm else { return base }
    guard curveAlgorithms.contains(algorithm) else { throw .invalidKey("alg \(algorithm) does not fit this key") }
    return KeyDeclaredSigner(base: base, algorithm: algorithm)
  }

  private static func key<K>(_ make: () throws -> K) throws(COSEError) -> K {
    do {
      return try make()
    } catch {
      throw .invalidKey("\(error)")
    }
  }

  /// Hands `make` the SEC1 point of an EC2 key (uncompressed, or compressed with a `y` sign bit), assembled on the stack.
  private func ec2PublicKey<Key>(
    _ curve: COSECurve,
    size: Int,
    _ make: (UnsafeRawBufferPointer, _ compressed: Bool) throws -> Key
  ) throws(COSEError) -> Key {
    var type: CBORValue?
    var curveValue: CBORValue?
    var xValue: CBORValue?
    var yValue: CBORValue?
    let entries = parameters.entries
    for index in entries.indices {
      switch entries[index].key {
      case .unsigned(1): type = entries[index].value
      case .negative(0): curveValue = entries[index].value
      case .negative(1): xValue = entries[index].value
      case .negative(2): yValue = entries[index].value
      default: break
      }
    }
    guard type == COSEKeyType.ec2.cborValue, curveValue == curve.cborValue, case .bytes(let x)? = xValue, x.count == size else {
      throw .invalidKey("Not an EC2 key on \(curve) with a \(size)-byte x")
    }
    let y: Data?
    let prefix: UInt8
    switch yValue {
    case .bytes(let value)? where value.count == size:
      y = value
      prefix = 0x04
    case .bool(let odd)?:
      y = nil
      prefix = odd ? 0x03 : 0x02
    default:
      throw .invalidKey("y must be a \(size)-byte string or a boolean")
    }
    do {
      return try withUnsafeTemporaryAllocation(byteCount: 1 + 2 * size, alignment: 1) { point in
        point[0] = prefix
        x.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: point[1...size]))
        if let y { y.copyBytes(to: UnsafeMutableRawBufferPointer(rebasing: point[(size + 1)...])) }
        return try make(UnsafeRawBufferPointer(rebasing: point[0..<(y == nil ? 1 + size : 1 + 2 * size)]), y == nil)
      }
    } catch {
      throw .invalidKey("\(error)")
    }
  }

  /// Whether the key has `d` but lacks `x`, or for EC2 `y`, so that its public key comes from `d`: `x` and `y` are only RECOMMENDED in a private key (RFC 9053 §7.1.1 and §7.2).
  private var derivesPublicKey: Bool {
    self[Self.dLabel] != nil && (self[Self.xLabel] == nil || (keyType == .ec2 && self[Self.yLabel] == nil))
  }

  /// Compares the `x` and `y` that are present with the public key derived from `d`.
  ///
  /// Private keys need only `d` (RFC 9053 §7.1.1), so an absent coordinate is not an error.
  private func requireCoordinates(match raw: Data, size: Int) throws(COSEError) {
    let derivedY = raw.suffix(size)
    if let x = self[Self.xLabel] {
      guard x.bytesValue == Data(raw.prefix(size)) else { throw .invalidKey("d does not match x") }
    }
    switch self[Self.yLabel] {
    case nil:
      break
    case .bytes(let y)?:
      guard y == Data(derivedY) else { throw .invalidKey("d does not match y") }
    case .bool(let odd)?:
      guard odd == ((derivedY.last ?? 0) & 1 == 1) else { throw .invalidKey("d does not match y") }
    default:
      throw .invalidKey("y must be a \(size)-byte string or a boolean")
    }
  }

  private func privateScalar(_ curve: COSECurve, size: Int) throws(COSEError) -> Data {
    guard keyType == .ec2, self.curve == curve, let d = self[Self.dLabel]?.bytesValue, d.count == size else {
      throw .invalidKey("Not an EC2 private key on \(curve) with a \(size)-byte d")
    }
    return d
  }

  private func okpValue(_ label: COSELabel) throws(COSEError) -> Data {
    guard keyType == .okp, curve == .ed25519, let value = self[label]?.bytesValue, value.count == 32 else {
      throw .invalidKey("Not an Ed25519 OKP key with a 32-byte \(label)")
    }
    return value
  }
}

/// A COSE_KeySet (RFC 9052 §7): an array of COSE_Key.
public struct COSEKeySet: Hashable, Sendable {
  /// The keys, in the order read or built.
  public let keys: [COSEKey]

  /// A set of `keys`.
  ///
  /// - Parameter keys: The keys, which may be empty.
  public init(keys: [COSEKey]) {
    self.keys = keys
  }

  /// Reads a COSE_KeySet array.
  ///
  /// - Parameter value: The COSE_KeySet array.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a non-array or for any key that ``COSEKey/init(_:)`` refuses.
  public init(_ value: CBORValue) throws(COSEError) {
    guard let items = value.arrayValue else { throw .invalidFormat("A COSE_KeySet is an array") }
    var keys: [COSEKey] = []
    keys.reserveCapacity(items.count)
    for item in items { keys.append(try COSEKey(item)) }
    self.keys = keys
  }

  /// Decodes `data` and reads it as ``init(_:)`` does.
  ///
  /// - Parameters:
  ///   - data: The CBOR encoding of a COSE_KeySet.
  ///   - options: How strictly to decode `data`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options))
  }

  /// The set as a CBOR array of maps.
  public var cborValue: CBORValue { .array(keys.map(\.cborValue)) }
  /// The set encoded as CBOR.
  public var encoded: Data { cborValue.encoded }

  /// The keys whose `kid` is `keyID`.
  ///
  /// A `kid` need not be unique, so try each.
  ///
  /// - Parameter keyID: The `kid` to look for.
  /// - Returns: The matching keys, in set order.
  public func keys(withID keyID: Data) -> [COSEKey] {
    keys.filter { $0.keyID == keyID }
  }
}
