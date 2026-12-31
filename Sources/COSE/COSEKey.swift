import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// A COSE_Key `kty` (RFC 9052 §7.1).
public struct COSEKeyType: COSEIdentifier {
  public let cborValue: CBORValue
  public init(uncheckedCBORValue value: CBORValue) { cborValue = value }

  public static let okp: COSEKeyType = 1
  public static let ec2: COSEKeyType = 2
  public static let symmetric: COSEKeyType = 4
}

/// A COSE elliptic curve (RFC 9053 §7.1).
public struct COSECurve: COSEIdentifier {
  public let cborValue: CBORValue
  public init(uncheckedCBORValue value: CBORValue) { cborValue = value }

  public static let p256: COSECurve = 1
  public static let p384: COSECurve = 2
  public static let p521: COSECurve = 3
  public static let x25519: COSECurve = 4
  public static let x448: COSECurve = 5
  public static let ed25519: COSECurve = 6
  public static let ed448: COSECurve = 7
}

/// A COSE_Key `key_ops` entry (RFC 9052 §7.1).
public struct COSEKeyOperation: COSEIdentifier {
  public let cborValue: CBORValue
  public init(uncheckedCBORValue value: CBORValue) { cborValue = value }

  public static let sign: COSEKeyOperation = 1
  public static let verify: COSEKeyOperation = 2
  public static let encrypt: COSEKeyOperation = 3
  public static let decrypt: COSEKeyOperation = 4
  public static let wrapKey: COSEKeyOperation = 5
  public static let unwrapKey: COSEKeyOperation = 6
  public static let deriveKey: COSEKeyOperation = 7
  public static let deriveBits: COSEKeyOperation = 8
  public static let macCreate: COSEKeyOperation = 9
  public static let macVerify: COSEKeyOperation = 10
}

/// A COSE_Key (RFC 9052 §7): a map of parameters, all of which are kept, the
/// ones this package does not know included.
public struct COSEKey: Hashable, Sendable {
  public static let keyTypeLabel: COSELabel = 1
  public static let keyIDLabel: COSELabel = 2
  public static let algorithmLabel: COSELabel = 3
  public static let keyOperationsLabel: COSELabel = 4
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

  public let parameters: CBORMap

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

  public init(_ value: CBORValue) throws(COSEError) {
    guard let map = value.mapValue else { throw .invalidFormat("A COSE_Key is a map") }
    try self.init(parameters: map)
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options))
  }

  public var cborValue: CBORValue { .map(parameters) }
  public var encoded: Data { cborValue.encoded }

  public subscript(label: COSELabel) -> CBORValue? {
    parameters[label.cborValue]
  }

  public var keyType: COSEKeyType { COSEKeyType(cbor: parameters[Self.keyTypeLabel.cborValue] ?? .null) ?? 0 }
  public var keyID: Data? { self[Self.keyIDLabel]?.bytesValue }
  public var algorithm: COSEAlgorithm? { self[Self.algorithmLabel].flatMap { COSEAlgorithm(cbor: $0) } }
  public var keyOperations: [COSEKeyOperation]? { self[Self.keyOperationsLabel]?.arrayValue?.compactMap { COSEKeyOperation(cbor: $0) } }
  public var baseIV: Data? { self[Self.baseIVLabel]?.bytesValue }
  public var curve: COSECurve? { self[Self.curveLabel].flatMap { COSECurve(cbor: $0) } }

  /// The y coordinate of an EC2 key: the coordinate itself, or the sign bit of a compressed point.
  public enum YCoordinate: Hashable, Sendable {
    case coordinate(Data)
    case isOdd(Bool)
  }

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

  public init(_ key: P256.Signing.PublicKey, compressed: Bool = false, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPublic(.p256, key.rawRepresentation, size: 32, compressed: compressed, keyID, algorithm)
  }

  public init(_ key: P384.Signing.PublicKey, compressed: Bool = false, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPublic(.p384, key.rawRepresentation, size: 48, compressed: compressed, keyID, algorithm)
  }

  public init(_ key: P521.Signing.PublicKey, compressed: Bool = false, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPublic(.p521, key.rawRepresentation, size: 66, compressed: compressed, keyID, algorithm)
  }

  public init(_ key: P256.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPrivate(.p256, key.publicKey.rawRepresentation, key.rawRepresentation, size: 32, keyID, algorithm)
  }

  public init(_ key: P384.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPrivate(.p384, key.publicKey.rawRepresentation, key.rawRepresentation, size: 48, keyID, algorithm)
  }

  public init(_ key: P521.Signing.PrivateKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.ecPrivate(.p521, key.publicKey.rawRepresentation, key.rawRepresentation, size: 66, keyID, algorithm)
  }

  public init(_ key: Curve25519.Signing.PublicKey, keyID: Data? = nil, algorithm: COSEAlgorithm? = nil) throws(COSEError) {
    self = try Self.okp(curve: .ed25519, x: key.rawRepresentation, keyID: keyID, algorithm: algorithm)
  }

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

  public func p256PublicKey() throws(COSEError) -> P256.Signing.PublicKey {
    try ec2PublicKey(.p256, size: 32) { point, compressed in
      compressed ? try P256.Signing.PublicKey(compressedRepresentation: point) : try P256.Signing.PublicKey(x963Representation: point)
    }
  }

  public func p384PublicKey() throws(COSEError) -> P384.Signing.PublicKey {
    try ec2PublicKey(.p384, size: 48) { point, compressed in
      compressed ? try P384.Signing.PublicKey(compressedRepresentation: point) : try P384.Signing.PublicKey(x963Representation: point)
    }
  }

  public func p521PublicKey() throws(COSEError) -> P521.Signing.PublicKey {
    try ec2PublicKey(.p521, size: 66) { point, compressed in
      compressed ? try P521.Signing.PublicKey(compressedRepresentation: point) : try P521.Signing.PublicKey(x963Representation: point)
    }
  }

  public func p256PrivateKey() throws(COSEError) -> P256.Signing.PrivateKey {
    let d = try privateScalar(.p256, size: 32)
    let key = try Self.key { try P256.Signing.PrivateKey(rawRepresentation: d) }
    try requireCoordinates(match: key.publicKey.rawRepresentation, size: 32)
    return key
  }

  public func p384PrivateKey() throws(COSEError) -> P384.Signing.PrivateKey {
    let d = try privateScalar(.p384, size: 48)
    let key = try Self.key { try P384.Signing.PrivateKey(rawRepresentation: d) }
    try requireCoordinates(match: key.publicKey.rawRepresentation, size: 48)
    return key
  }

  public func p521PrivateKey() throws(COSEError) -> P521.Signing.PrivateKey {
    let d = try privateScalar(.p521, size: 66)
    let key = try Self.key { try P521.Signing.PrivateKey(rawRepresentation: d) }
    try requireCoordinates(match: key.publicKey.rawRepresentation, size: 66)
    return key
  }

  public func ed25519PublicKey() throws(COSEError) -> Curve25519.Signing.PublicKey {
    let x = try okpValue(Self.xLabel)
    return try Self.key { try Curve25519.Signing.PublicKey(rawRepresentation: x) }
  }

  public func ed25519PrivateKey() throws(COSEError) -> Curve25519.Signing.PrivateKey {
    let d = try okpValue(Self.dLabel)
    let key = try Self.key { try Curve25519.Signing.PrivateKey(rawRepresentation: d) }
    if self[Self.xLabel] != nil, try okpValue(Self.xLabel) != key.publicKey.rawRepresentation {
      throw .invalidKey("d does not match x")
    }
    return key
  }

  public func symmetricKey() throws(COSEError) -> SymmetricKey {
    guard keyType == .symmetric, let k = self[Self.symmetricKeyLabel]?.bytesValue, !k.isEmpty else {
      throw .invalidKey("Not a symmetric COSE_Key with a k")
    }
    return SymmetricKey(data: k)
  }

  /// The public key as a verifier. A key with `alg` verifies only that algorithm, and one
  /// with `key_ops` needs `verify` in it.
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
    return AlgorithmRestrictedVerifier(base: base, allowed: algorithm)
  }

  /// The private key as a signer. A key with `alg` signs with that algorithm, which must fit the
  /// key, and one with `key_ops` needs `sign` in it.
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

  /// Hands `make` the SEC1 point of an EC2 key (uncompressed, or compressed with a `y` sign bit),
  /// assembled on the stack.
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

  /// Compares the `x` and `y` that are present with the public key derived from `d`.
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
  public let keys: [COSEKey]

  public init(keys: [COSEKey]) {
    self.keys = keys
  }

  public init(_ value: CBORValue) throws(COSEError) {
    guard let items = value.arrayValue else { throw .invalidFormat("A COSE_KeySet is an array") }
    var keys: [COSEKey] = []
    keys.reserveCapacity(items.count)
    for item in items { keys.append(try COSEKey(item)) }
    self.keys = keys
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options))
  }

  public var cborValue: CBORValue { .array(keys.map(\.cborValue)) }
  public var encoded: Data { cborValue.encoded }

  public func keys(withID keyID: Data) -> [COSEKey] {
    keys.filter { $0.keyID == keyID }
  }
}
