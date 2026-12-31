import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_recipient (RFC 9052 §5.1), `[protected, unprotected, ciphertext, ? [+ COSE_recipient]]`.
/// The structure only: no key management algorithm is implemented.
public struct COSERecipient: Hashable, Sendable {
  public let headers: COSEHeaders
  /// `nil` is CBOR `null`.
  public let ciphertext: Data?
  /// `nil` when the array has no fourth element.
  public let recipients: [COSERecipient]?

  /// An empty `recipients` is the same as `nil`: COSE has no empty recipient list.
  public init(headers: COSEHeaders, ciphertext: Data?, recipients: [COSERecipient]? = nil) {
    self.headers = headers
    self.ciphertext = ciphertext
    self.recipients = recipients?.isEmpty == true ? nil : recipients
  }

  init(_ value: CBORValue, options: CBORDecodingOptions) throws(COSEError) {
    guard case .array(let array) = value, array.count == 3 || array.count == 4 else {
      throw .invalidFormat("COSE_recipient is an array of 3 or 4 elements")
    }
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
    recipients = array.count == 4 ? try Self.list(array[3], options: options) : nil
  }

  static func list(_ value: CBORValue, options: CBORDecodingOptions) throws(COSEError) -> [COSERecipient] {
    guard let items = value.arrayValue, !items.isEmpty else {
      throw .invalidFormat("The recipients are a non-empty array")
    }
    var recipients: [COSERecipient] = []
    recipients.reserveCapacity(items.count)
    for item in items { recipients.append(try COSERecipient(item, options: options)) }
    return recipients
  }

  var cborValue: CBORValue {
    var array = headers.cborValues + [COSEParsing.optional(ciphertext)]
    if let recipients { array.append(.array(recipients.map(\.cborValue))) }
    return .array(array)
  }
}

/// COSE_Mac0 (RFC 9052 §6.2), `[protected, unprotected, payload, tag]`.
public struct COSEMac0: Hashable, Sendable {
  public static let tag: UInt64 = 17

  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  public let authenticationTag: Data

  public init(headers: COSEHeaders, payload: Data?, authenticationTag: Data) {
    self.headers = headers
    self.payload = payload
    self.authenticationTag = authenticationTag
  }

  /// Reads the array, with or without tag 17.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Mac0", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    authenticationTag = try COSEParsing.bytes(array[3], "The tag")
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(payload), .bytes(authenticationTag)], tag: Self.tag, tagged: tagged)
  }

  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `MAC_structure` bytes.
  public func toBeMACed(externalAAD: Data = Data(), detachedPayload: Data? = nil) throws(COSEError) -> Data {
    COSEStructure.mac0(
      protectedBytes: headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    )
  }

  /// Checks the tag in constant time, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// With `allowedAlgorithms` `nil`, any `alg` the key accepts is taken except HMAC 256/64: a
  /// 32-byte key also checks HMAC 256/256, so the sender's `alg` would choose an 8-byte tag. Name
  /// it in `allowedAlgorithms`, or use the authenticator of a ``COSEKey`` whose `alg` is HMAC
  /// 256/64, to accept it.
  public func verify(
    using key: some COSEAuthenticator,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    try headers.requireUnderstood(understoodCriticalLabels)
    let algorithm = try COSEParsing.macAlgorithm(of: headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms, key: key)
    let message = try toBeMACed(externalAAD: externalAAD, detachedPayload: detachedPayload)
    guard try key.isValidAuthenticationCode(authenticationTag, for: message, algorithm: algorithm) else { throw .verificationFailed }
  }

  /// `alg` is added to the protected header unless it is already there; one in `unprotected` is
  /// refused unless `requireProtectedAlgorithm` is `false`.
  public static func authenticate(
    payload: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    detach: Bool = false,
    requireProtectedAlgorithm: Bool = true,
    using key: some COSEAuthenticator
  ) throws(COSEError) -> COSEMac0 {
    let headers = try COSEParsing.headers(protected, unprotected, algorithm: algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm)
    let message = COSEStructure.mac0(protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD, payload: payload)
    return COSEMac0(
      headers: headers,
      payload: detach ? nil : payload,
      authenticationTag: try key.authenticationCode(for: message, algorithm: algorithm)
    )
  }
}

/// COSE_Mac (RFC 9052 §6.1), `[protected, unprotected, payload, tag, [+ COSE_recipient]]`.
///
/// ``verify(using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``
/// checks the tag against a key the caller already holds, as with direct keys;
/// recovering that key from the recipients is the caller's job.
public struct COSEMac: Hashable, Sendable {
  public static let tag: UInt64 = 97

  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  public let authenticationTag: Data
  public let recipients: [COSERecipient]

  /// Throws if `recipients` is empty.
  public init(headers: COSEHeaders, payload: Data?, authenticationTag: Data, recipients: [COSERecipient]) throws(COSEError) {
    guard !recipients.isEmpty else { throw .invalidFormat("A COSE_Mac needs at least one recipient") }
    self.headers = headers
    self.payload = payload
    self.authenticationTag = authenticationTag
    self.recipients = recipients
  }

  /// Reads the array, with or without tag 97.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Mac", counts: 5...5)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    authenticationTag = try COSEParsing.bytes(array[3], "The tag")
    recipients = try COSERecipient.list(array[4], options: options)
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(payload), .bytes(authenticationTag), .array(recipients.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `MAC_structure` bytes.
  public func toBeMACed(externalAAD: Data = Data(), detachedPayload: Data? = nil) throws(COSEError) -> Data {
    COSEStructure.mac(
      protectedBytes: headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    )
  }

  /// Checks the tag in constant time, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// With `allowedAlgorithms` `nil`, any `alg` the key accepts is taken except HMAC 256/64: a
  /// 32-byte key also checks HMAC 256/256, so the sender's `alg` would choose an 8-byte tag. Name
  /// it in `allowedAlgorithms`, or use the authenticator of a ``COSEKey`` whose `alg` is HMAC
  /// 256/64, to accept it.
  public func verify(
    using key: some COSEAuthenticator,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    try headers.requireUnderstood(understoodCriticalLabels)
    let algorithm = try COSEParsing.macAlgorithm(of: headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms, key: key)
    let message = try toBeMACed(externalAAD: externalAAD, detachedPayload: detachedPayload)
    guard try key.isValidAuthenticationCode(authenticationTag, for: message, algorithm: algorithm) else { throw .verificationFailed }
  }

  public static func authenticate(
    payload: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    recipients: [COSERecipient],
    externalAAD: Data = Data(),
    detach: Bool = false,
    requireProtectedAlgorithm: Bool = true,
    using key: some COSEAuthenticator
  ) throws(COSEError) -> COSEMac {
    guard !recipients.isEmpty else { throw .invalidFormat("COSE_Mac needs at least one recipient") }
    let headers = try COSEParsing.headers(protected, unprotected, algorithm: algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm)
    let message = COSEStructure.mac(protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD, payload: payload)
    return try COSEMac(
      headers: headers,
      payload: detach ? nil : payload,
      authenticationTag: try key.authenticationCode(for: message, algorithm: algorithm),
      recipients: recipients
    )
  }
}
