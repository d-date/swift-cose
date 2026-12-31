import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

enum COSEParsing {
  /// The elements of the array `value`, which may carry `tag` or no tag.
  static func elements(of value: CBORValue, tag: UInt64, name: String, counts: ClosedRange<Int>) throws(COSEError) -> [CBORValue] {
    var inner = value
    if case .tagged(let found, let content) = value {
      guard found == tag else { throw .invalidFormat("Expected \(name) tag \(tag), found \(found)") }
      inner = content
    }
    guard let array = inner.arrayValue, counts.contains(array.count) else {
      throw .invalidFormat("\(name) is an array of \(counts.lowerBound == counts.upperBound ? "\(counts.lowerBound)" : "\(counts.lowerBound) to \(counts.upperBound)") elements")
    }
    return array
  }

  /// A byte string, or `null` for an absent (detached) one.
  static func optionalBytes(_ value: CBORValue, _ what: String) throws(COSEError) -> Data? {
    switch value {
    case .bytes(let bytes): return bytes
    case .null: return nil
    default: throw .invalidFormat("\(what) must be a byte string or null")
    }
  }

  static func bytes(_ value: CBORValue, _ what: String) throws(COSEError) -> Data {
    guard let bytes = value.bytesValue else { throw .invalidFormat("\(what) must be a byte string") }
    return bytes
  }

  static func wrap(_ array: [CBORValue], tag: UInt64, tagged: Bool) -> CBORValue {
    tagged ? .tagged(tag, .array(array)) : .array(array)
  }

  static func optional(_ data: Data?) -> CBORValue {
    data.map { .bytes($0) } ?? .null
  }

  /// The payload that the structure covers: the one in the message, or the
  /// detached one, and never both or neither.
  static func coveredPayload(_ payload: Data?, detached: Data?) throws(COSEError) -> Data {
    switch (payload, detached) {
    case (let payload?, nil): return payload
    case (nil, let detached?): return detached
    case (nil, nil): throw .invalidFormat("The payload is detached and none was given")
    case (_?, _?): throw .invalidFormat("A detached payload was given for a message that carries one")
    }
  }

  /// The `alg` of `headers`, which must be in `allowed` when that is not `nil`.
  static func algorithm(of headers: COSEHeaders, requireProtected: Bool, allowed: Set<COSEAlgorithm>?) throws(COSEError) -> COSEAlgorithm {
    let algorithm = try headers.algorithm(requireProtected: requireProtected)
    if let allowed, !allowed.contains(algorithm) { throw .unsupportedAlgorithm(algorithm) }
    return algorithm
  }

  /// ``algorithm(of:requireProtected:allowed:)`` for a MAC. With `allowed` `nil`, HMAC 256/64 is
  /// refused unless `key` comes from a `COSEKey` whose `alg` is HMAC 256/64: a 32-byte key also
  /// checks HMAC 256/256, so the sender's `alg` would otherwise choose an 8-byte tag.
  static func macAlgorithm(
    of headers: COSEHeaders,
    requireProtected: Bool,
    allowed: Set<COSEAlgorithm>?,
    key: some COSEAuthenticator
  ) throws(COSEError) -> COSEAlgorithm {
    let algorithm = try algorithm(of: headers, requireProtected: requireProtected, allowed: allowed)
    // ponytail: only a COSEKey's authenticator can opt in; add a COSEAuthenticator requirement (with a default) if other key-bound authenticators need to.
    if allowed == nil, algorithm == .hmacSHA256Truncated64, (key as? KeyRestrictedAuthenticator)?.allowed != algorithm {
      throw .unsupportedAlgorithm(algorithm)
    }
    return algorithm
  }

  /// `headers` with `alg` set to `algorithm`, in the protected bucket unless it is already there.
  /// An `alg` the caller put in `unprotected` is refused unless `requireProtectedAlgorithm` is `false`.
  static func headers(
    _ protected: CBORMap,
    _ unprotected: CBORMap,
    algorithm: COSEAlgorithm,
    requireProtectedAlgorithm: Bool
  ) throws(COSEError) -> COSEHeaders {
    let label = COSELabel.algorithm.cborValue
    if requireProtectedAlgorithm, protected[label] == nil, unprotected[label] != nil {
      throw .invalidFormat("alg must be in the protected header")
    }
    if let existing = protected[label] ?? unprotected[label] {
      guard existing == algorithm.cborValue else { throw .invalidFormat("alg does not match the signer's or key's algorithm") }
      return try COSEHeaders(protected: protected, unprotected: unprotected)
    }
    var withAlgorithm = CBORMap()
    try withAlgorithm.add(label, algorithm.cborValue)
    for entry in protected { try withAlgorithm.add(entry.key, entry.value) }
    return try COSEHeaders(protected: withAlgorithm, unprotected: unprotected)
  }
}
