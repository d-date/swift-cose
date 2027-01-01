import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The protected and unprotected header buckets of one COSE structure (RFC 9052 §3).
///
/// The protected bucket keeps the byte string it was read from, because that byte string is what a signature or MAC covers; re-encoding the decoded map can differ from what the sender signed. An empty bucket is the zero-length byte string, and `h'A0'` (an empty map) is accepted when reading.
///
/// A label may sit in one bucket only, labels are integers or text strings, and `crit`, `content type`, `kid`, `IV` and `Partial IV` (RFC 9052 §3.1) are checked when the value is made.
public struct COSEHeaders: Hashable, Sendable {
  /// The protected bucket as the byte string it was read from or encoded to.
  public let protectedBytes: Data
  /// The protected bucket decoded; empty for a zero-length byte string.
  public let protected: CBORMap
  /// The unprotected bucket.
  public let unprotected: CBORMap

  /// Reads headers as they came off the wire.
  ///
  /// - Parameters:
  ///   - protectedBytes: The protected bucket as the byte string it was read from.
  ///   - unprotected: The unprotected bucket.
  ///   - options: The options that bound the decoding of the protected map, as they bound the message around it.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when `protectedBytes` is not empty and does not decode to a map, or as ``init(protected:unprotected:)`` does.
  public init(protectedBytes: Data, unprotected: CBORMap, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    var protected = CBORMap()
    if !protectedBytes.isEmpty {
      if options.maxDepth >= 2, let map = Self.smallIntegerMap(protectedBytes) {
        protected = map
      } else {
        guard let map = try decodeCBOR(protectedBytes, options: options).mapValue else {
          throw .invalidFormat("The protected header must wrap a map")
        }
        protected = map
      }
    }
    try Self.validate(protected: protected, unprotected: unprotected)
    self.protectedBytes = protectedBytes
    self.protected = protected
    self.unprotected = unprotected
  }

  /// Builds headers.
  ///
  /// - Parameters:
  ///   - protected: The protected bucket; an empty map is written as a zero-length byte string.
  ///   - unprotected: The unprotected bucket.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a label that is not an integer or a text string, a label in both buckets, both `IV` and `Partial IV`, an unprotected `crit`, a `crit` that is not a non-empty array of labels present in the protected bucket, a `content type` that is neither a text string nor an unsigned integer, or a `kid`, `IV` or `Partial IV` that is not a byte string.
  public init(protected: CBORMap = CBORMap(), unprotected: CBORMap = CBORMap()) throws(COSEError) {
    try Self.validate(protected: protected, unprotected: unprotected)
    self.protectedBytes = protected.isEmpty ? Data() : CBORValue.map(protected).encoded
    self.protected = protected
    self.unprotected = unprotected
  }

  /// The protected bytes that Sig_structure, MAC_structure and Enc_structure carry: the received bytes, except that an empty map counts as the zero-length byte string RFC 9052 §3 writes for it, so a sender that wrote `h'A0'` and one that wrote `h''` are covered by the same bytes.
  public var signedProtectedBytes: Data {
    protected.isEmpty ? Data() : protectedBytes
  }

  /// The value under `label`, from the protected bucket or else the unprotected one.
  ///
  /// - Parameter label: The header label.
  /// - Returns: The value under `label`.
  public subscript(label: COSELabel) -> CBORValue? {
    protected[label.cborValue] ?? unprotected[label.cborValue]
  }

  /// The `alg` parameter.
  ///
  /// A signature or MAC is only as trustworthy as its algorithm, so by default it must be protected.
  ///
  /// - Parameter requireProtected: Pass `false` to also read `alg` from the unprotected bucket.
  /// - Returns: The algorithm.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when `alg` is missing from the buckets read, or is not an integer or a text string.
  public func algorithm(requireProtected: Bool = true) throws(COSEError) -> COSEAlgorithm {
    let label = COSELabel.algorithm.cborValue
    guard let value = protected[label] ?? (requireProtected ? nil : unprotected[label]) else {
      throw .invalidFormat(requireProtected ? "Missing alg in the protected header" : "Missing alg")
    }
    guard let algorithm = COSEAlgorithm(cbor: value) else {
      throw .invalidFormat("alg must be an integer or a text string")
    }
    return algorithm
  }

  /// `kid` from either bucket; `nil` when absent.
  public var keyID: Data? { self[.keyID]?.bytesValue }
  /// `IV` from either bucket; `nil` when absent.
  public var iv: Data? { self[.iv]?.bytesValue }
  /// `Partial IV` from either bucket; `nil` when absent.
  public var partialIV: Data? { self[.partialIV]?.bytesValue }

  /// The labels `crit` lists; empty without `crit`.
  public var criticalLabels: [COSELabel] {
    (protected[COSELabel.critical.cborValue]?.arrayValue ?? []).compactMap { COSELabel(cbor: $0) }
  }

  /// Refuses headers that list a critical label outside `understood` (RFC 9052 §3.1).
  ///
  /// `alg` and `crit`, which this package processes itself, are always understood.
  ///
  /// - Parameter understood: The labels the caller understands.
  /// - Throws: ``COSEError/criticalHeaderNotUnderstood(_:)`` for a critical label outside `understood`.
  public func requireUnderstood(_ understood: Set<COSELabel>) throws(COSEError) {
    for label in criticalLabels where label != .algorithm && label != .critical && !understood.contains(label) {
      throw .criticalHeaderNotUnderstood(label)
    }
  }

  /// `[protected, unprotected]` as they sit at the head of every COSE array.
  var cborValues: [CBORValue] { [.bytes(protectedBytes), .map(unprotected)] }

  init(_ array: [CBORValue], options: CBORDecodingOptions) throws(COSEError) {
    guard let protectedBytes = array[0].bytesValue else {
      throw .invalidFormat("The protected header must be a byte string")
    }
    guard let unprotected = array[1].mapValue else {
      throw .invalidFormat("The unprotected header must be a map")
    }
    try self.init(protectedBytes: protectedBytes, unprotected: unprotected, options: options)
  }

  /// The map of `bytes` when it is a definite-length map of at most 23 pairs whose keys and values are all integers from -24 to 23, the shape of `{1: -7}`; `nil` for anything else, which the CBOR decoder then reads and judges.
  private static func smallIntegerMap(_ bytes: Data) -> CBORMap? {
    bytes.withUnsafeBytes { raw -> CBORMap? in
      guard let first = raw.first, first >> 5 == 5, first & 0x1F < 24 else { return nil }
      let pairs = Int(first & 0x1F)
      guard raw.count == 1 + 2 * pairs else { return nil }
      func integer(_ byte: UInt8) -> CBORValue? {
        switch byte {
        case 0x00...0x17: .unsigned(UInt64(byte))
        case 0x20...0x37: .negative(UInt64(byte - 0x20))
        default: nil
        }
      }
      var map = CBORMap()
      for pair in 0..<pairs {
        guard let key = integer(raw[1 + 2 * pair]), let value = integer(raw[2 + 2 * pair]) else { return nil }
        guard (try? map.append(key, value)) != nil else { return nil }
      }
      return map
    }
  }

  private static func validate(protected: CBORMap, unprotected: CBORMap) throws(COSEError) {
    for entry in protected {
      guard COSELabel(cbor: entry.key) != nil else { throw .invalidFormat("Header labels must be integers or text strings") }
      if unprotected[entry.key] != nil { throw .invalidFormat("A header label is in both buckets") }
      try checkType(of: entry.value, at: entry.key)
    }
    for entry in unprotected {
      guard COSELabel(cbor: entry.key) != nil else { throw .invalidFormat("Header labels must be integers or text strings") }
      try checkType(of: entry.value, at: entry.key)
    }
    let iv = COSELabel.iv.cborValue
    let partialIV = COSELabel.partialIV.cborValue
    if (protected[iv] ?? unprotected[iv]) != nil, (protected[partialIV] ?? unprotected[partialIV]) != nil {
      throw .invalidFormat("IV and Partial IV must not both be present")
    }
    let critical = COSELabel.critical.cborValue
    if unprotected[critical] != nil { throw .invalidFormat("crit must be protected") }
    if let value = protected[critical] {
      guard let labels = value.arrayValue, !labels.isEmpty else {
        throw .invalidFormat("crit must be a non-empty array")
      }
      for label in labels {
        guard COSELabel(cbor: label) != nil, protected[label] != nil else {
          throw .invalidFormat("crit lists a label that is not in the protected header")
        }
      }
    }
  }

  /// Refuses a `content type`, `kid`, `IV` or `Partial IV` of another type than RFC 9052 Table 3 gives it.
  ///
  /// Labels this package does not interpret are left as they are.
  private static func checkType(of value: CBORValue, at label: CBORValue) throws(COSEError) {
    switch label.int64Value {
    case 3:
      switch value {
      case .text, .unsigned: break
      default: throw .invalidFormat("content type must be a text string or an unsigned integer")
      }
    case 4 where value.bytesValue == nil: throw .invalidFormat("kid must be a byte string")
    case 5 where value.bytesValue == nil: throw .invalidFormat("IV must be a byte string")
    case 6 where value.bytesValue == nil: throw .invalidFormat("Partial IV must be a byte string")
    default: break
    }
  }
}
