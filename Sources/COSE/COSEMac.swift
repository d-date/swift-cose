import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_recipient (RFC 9052 §5.1), `[protected, unprotected, ciphertext, ? [+ COSE_recipient]]`.
///
/// ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` check one recipient's headers and shape for its algorithm before they ask the key for anything, and then recover the content or MAC key from it with direct, direct+HKDF, AES key wrap or ECDH (RFC 9053 §6).
public struct COSERecipient: Hashable, Sendable {
  /// The recipient's headers, where its key management `alg` and `kid` sit.
  public let headers: COSEHeaders
  /// `nil` is CBOR `null`.
  public let ciphertext: Data?
  /// `nil` when the array has no fourth element.
  public let recipients: [COSERecipient]?

  /// A recipient from its parts.
  ///
  /// - Parameters:
  ///   - headers: The recipient's headers, where its key management `alg` and `kid` sit.
  ///   - ciphertext: The recipient's ciphertext; `nil` is CBOR `null`.
  ///   - recipients: The recipient's own recipients. An empty `recipients` is the same as `nil`: COSE has no empty recipient list.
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
  /// The CBOR tag of COSE_Mac0 (RFC 9052 §2).
  public static let tag: UInt64 = 17

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  /// The MAC tag.
  public let authenticationTag: Data

  /// A message from its parts, as they are; ``authenticate(payload:algorithm:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)`` makes an authenticated one.
  ///
  /// - Parameters:
  ///   - headers: The protected and unprotected headers.
  ///   - payload: The payload, or `nil` for a detached payload.
  ///   - authenticationTag: The MAC tag.
  public init(headers: COSEHeaders, payload: Data?, authenticationTag: Data) {
    self.headers = headers
    self.payload = payload
    self.authenticationTag = authenticationTag
  }

  /// Reads the array, with or without tag 17.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - options: The options that bound the decoding of the protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Mac0", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    authenticationTag = try COSEParsing.bytes(array[3], "The tag")
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The CBOR encoding of the message.
  ///   - options: The options that bound the decoding of `data` and of the protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 17.
  /// - Returns: The message as a CBOR value.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(payload), .bytes(authenticationTag)], tag: Self.tag, tagged: tagged)
  }

  /// The message encoded as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 17.
  /// - Returns: The encoded message.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `MAC_structure` bytes.
  ///
  /// - Parameters:
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  /// - Returns: The encoded `MAC_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, or when both are present.
  public func toBeMACed(externalAAD: Data = Data(), detachedPayload: Data? = nil) throws(COSEError) -> Data {
    COSEStructure.mac0(
      protectedBytes: headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    )
  }

  /// Checks the tag in constant time, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// With `allowedAlgorithms` `nil`, any `alg` the key accepts is taken except HMAC 256/64: a 32-byte key also checks HMAC 256/256, so the sender's `alg` would choose an 8-byte tag. Name it in `allowedAlgorithms`, or use the authenticator of a ``COSEKey`` whose `alg` is HMAC 256/64, to accept it.
  ///
  /// - Parameters:
  ///   - key: The MAC key, which gets the message's `alg`.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Throws: In this order: ``COSEError/criticalHeaderNotUnderstood(_:)``; ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg`; ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` outside `allowedAlgorithms`, or for HMAC 256/64 as above; ``COSEError/invalidFormat(_:)`` for a payload that ``toBeMACed(externalAAD:detachedPayload:)`` refuses; and what the key throws: ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` it cannot use, or ``COSEError/invalidKey(_:)``, for example for a key shorter than the algorithm needs.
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

  /// Computes the tag of `payload` under `algorithm`.
  ///
  /// `alg` is added to the protected header unless it is already there.
  ///
  /// - Parameters:
  ///   - payload: The payload to authenticate.
  ///   - algorithm: The MAC algorithm.
  ///   - protected: The message's protected header, before `alg` is added.
  ///   - unprotected: The message's unprotected header.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detach: Whether to leave the payload out of the message.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  ///   - key: The MAC key, which gets `algorithm`.
  /// - Returns: The authenticated message.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for an `alg` header that is not `algorithm`, or headers that ``COSEHeaders/init(protected:unprotected:)`` refuses, and whatever the key throws: for a `SymmetricKey`, ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm that is not HMAC and ``COSEError/invalidKey(_:)`` for a key shorter than the algorithm needs.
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

/// COSE_Mac (RFC 9052 §6.1), `[protected, unprotected, payload, tag, [+ COSE_recipient]]`: a tag under a MAC key that each recipient carries (RFC 9052 §8.5).
///
/// ``authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` writes a recipient for each ``COSEKeyDistribution``, and ``verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` recovers the MAC key from one recipient with a ``COSERecipientKey`` (see ``COSERecipient``). ``authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:using:)`` and ``verify(using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` take a key the caller already shares with the recipients, as with direct keys: the first writes the recipients it is given as they are, and the second does not read them.
public struct COSEMac: Hashable, Sendable {
  /// The CBOR tag of COSE_Mac (RFC 9052 §2).
  public static let tag: UInt64 = 97

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  /// The MAC tag.
  public let authenticationTag: Data
  /// The recipients, at least one.
  public let recipients: [COSERecipient]

  /// A message from its parts, as they are.
  ///
  /// - Parameters:
  ///   - headers: The protected and unprotected headers.
  ///   - payload: The payload, or `nil` for a detached payload.
  ///   - authenticationTag: The MAC tag.
  ///   - recipients: The recipients, at least one.
  /// - Throws: ``COSEError/invalidFormat(_:)`` if `recipients` is empty.
  public init(headers: COSEHeaders, payload: Data?, authenticationTag: Data, recipients: [COSERecipient]) throws(COSEError) {
    guard !recipients.isEmpty else { throw .invalidFormat("A COSE_Mac needs at least one recipient") }
    self.headers = headers
    self.payload = payload
    self.authenticationTag = authenticationTag
    self.recipients = recipients
  }

  /// Reads the array, with or without tag 97.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - options: The options that bound the decoding of each protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, no recipients, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Mac", counts: 5...5)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    authenticationTag = try COSEParsing.bytes(array[3], "The tag")
    recipients = try COSERecipient.list(array[4], options: options)
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The CBOR encoding of the message.
  ///   - options: The options that bound the decoding of `data` and of each protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 97.
  /// - Returns: The message as a CBOR value.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(payload), .bytes(authenticationTag), .array(recipients.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  /// The message encoded as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 97.
  /// - Returns: The encoded message.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `MAC_structure` bytes.
  ///
  /// - Parameters:
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  /// - Returns: The encoded `MAC_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, or when both are present.
  public func toBeMACed(externalAAD: Data = Data(), detachedPayload: Data? = nil) throws(COSEError) -> Data {
    COSEStructure.mac(
      protectedBytes: headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    )
  }

  /// Checks the tag in constant time, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// With `allowedAlgorithms` `nil`, any `alg` the key accepts is taken except HMAC 256/64: a 32-byte key also checks HMAC 256/256, so the sender's `alg` would choose an 8-byte tag. Name it in `allowedAlgorithms`, or use the authenticator of a ``COSEKey`` whose `alg` is HMAC 256/64, to accept it.
  ///
  /// - Parameters:
  ///   - key: The MAC key, which gets the message's `alg`.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Throws: In this order: ``COSEError/criticalHeaderNotUnderstood(_:)``; ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg`; ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` outside `allowedAlgorithms`, or for HMAC 256/64 as above; ``COSEError/invalidFormat(_:)`` for a payload that ``toBeMACed(externalAAD:detachedPayload:)`` refuses; and what the key throws: ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` it cannot use, or ``COSEError/invalidKey(_:)``, for example for a key shorter than the algorithm needs.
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

  /// Checks the tag under the MAC key that `key` recovers from `recipients[index]` (RFC 9052 §6.3, §8.5; RFC 9053 §5, §6), throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// The MAC `alg` is one of the four HMACs. With `allowedAlgorithms` `nil`, HMAC 256/64 is refused, whatever the key, and so is an ECDH-ES recipient (-25, -26, -29 to -31), since anyone who has the recipient's public key can make the MAC key it derives: name them to accept them. Everything else works as in ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, with a MAC `alg` in place of the content `alg` and the detached payload in place of the IV and the detached ciphertext.
  ///
  /// - Parameters:
  ///   - index: The recipient to read.
  ///   - key: The recipient's key: for direct the MAC key, for direct+HKDF the shared secret, for key wrap the key-encryption key, for ECDH the recipient's private key.
  ///   - senderKey: The sender's static public key, which you trust, for ECDH-SS.
  ///   - kdfContext: The COSE_KDF_Context fields the application defines.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether the MAC `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, both the MAC `alg` and the recipient `alg` must be in it.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles, in the MAC headers and in the recipient's.
  /// - Throws: ``COSEError/verificationFailed``, the one error that depends on a secret, for a key that does not unwrap and for a tag that does not match.
  public func verify(
    recipientAt index: Int,
    using key: some COSERecipientKey,
    senderKey: COSEKey? = nil,
    kdfContext: COSEKDFContext = COSEKDFContext(),
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    try headers.requireUnderstood(understoodCriticalLabels)
    let algorithm = try COSEParsing.algorithm(of: headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms)
    // A key's own alg does not admit HMAC 256/64 here, as it does for verify(using:): the key
    // is recovered from the message.
    guard let keyLength = algorithm.macKeyLength, allowedAlgorithms != nil || algorithm != .hmacSHA256Truncated64 else {
      throw .unsupportedAlgorithm(algorithm)
    }
    let reading = try RecipientReading(
      recipients,
      at: index,
      layerAlgorithm: algorithm,
      keyLength: keyLength,
      inMAC: true,
      senderKey: senderKey,
      kdfContext: kdfContext,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    )
    let message = try toBeMACed(externalAAD: externalAAD, detachedPayload: detachedPayload)
    let macKey = try reading.recoveredKey(using: key, operation: .macVerify, failure: .verificationFailed)
    guard try macKey.isValidAuthenticationCode(authenticationTag, for: message, algorithm: algorithm) else { throw .verificationFailed }
  }

  /// Computes the tag of `payload` under `algorithm` with a key the caller already shares with the recipients, as with direct keys.
  ///
  /// `detach` and `alg` work as in ``COSEMac0/authenticate(payload:algorithm:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)``.
  ///
  /// - Parameters:
  ///   - payload: The payload to authenticate.
  ///   - algorithm: The MAC algorithm.
  ///   - protected: The message's protected header, before `alg` is added.
  ///   - unprotected: The message's unprotected header.
  ///   - recipients: The recipients, which are written as given.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detach: Whether to leave the payload out of the message.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  ///   - key: The key shared with the recipients, which gets `algorithm`.
  /// - Returns: The authenticated message.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for no recipients, an `alg` header that is not `algorithm`, or headers that ``COSEHeaders/init(protected:unprotected:)`` refuses, and whatever the key throws: for a `SymmetricKey`, ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm that is not HMAC and ``COSEError/invalidKey(_:)`` for a key shorter than the algorithm needs.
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

  /// Computes the tag of `payload` under `algorithm` with a MAC key that `recipients` carry, written in their order (RFC 9052 §6.3, §8.5): the key a lone direct, direct+HKDF or direct ECDH recipient gives, or else a fresh random one as long as the hash output, wrapped for each recipient.
  ///
  /// `detach` and `alg` work as in ``COSEMac0/authenticate(payload:algorithm:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)``.
  ///
  /// Every recipient holds the MAC key, so with more than one, any of them can make a tag that the others accept. An ECDH-ES recipient says nothing of the sender, since anyone with the recipient's public key derives the same MAC key: it is written, but ``verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` refuses it unless `allowedAlgorithms` names it. Use ECDH-SS, or sign the content, when the recipient must know the sender.
  ///
  /// - Parameters:
  ///   - payload: The content the tag covers.
  ///   - algorithm: The MAC algorithm, one of the four HMACs.
  ///   - protected: The message's protected header; `alg` is added to it unless a header already has it.
  ///   - unprotected: The message's unprotected header.
  ///   - recipients: One ``COSEKeyDistribution`` for each recipient, written in this order.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detach: Whether the message leaves the payload out.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  /// - Returns: The authenticated message.
  /// - Throws: In this order: ``COSEError/unsupportedAlgorithm(_:)`` for an `algorithm` that is not one of the four HMACs; ``COSEError/invalidFormat(_:)`` for an `alg` header that is not `algorithm`, or headers that ``COSEHeaders/init(protected:unprotected:)`` refuses; what ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` throws for the recipients; and ``COSEError/invalidKey(_:)`` for a direct key shorter than `algorithm` needs.
  public static func authenticate(
    payload: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    recipients: [COSEKeyDistribution],
    externalAAD: Data = Data(),
    detach: Bool = false,
    requireProtectedAlgorithm: Bool = true
  ) throws(COSEError) -> COSEMac {
    try authenticate(
      payload: payload,
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      recipients: recipients,
      externalAAD: externalAAD,
      detach: detach,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      randomness: RecipientRandomness()
    )
  }

  /// ``authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` with the random values that `randomness` fixes.
  static func authenticate(
    payload: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    recipients: [COSEKeyDistribution],
    externalAAD: Data = Data(),
    detach: Bool = false,
    requireProtectedAlgorithm: Bool = true,
    randomness: RecipientRandomness
  ) throws(COSEError) -> COSEMac {
    guard let keyLength = algorithm.macKeyLength else { throw .unsupportedAlgorithm(algorithm) }
    let headers = try COSEParsing.headers(protected, unprotected, algorithm: algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm)
    let sent = try RecipientWriting.seal(recipients, layerAlgorithm: algorithm, keyLength: keyLength, operation: .macCreate, randomness: randomness)
    let message = COSEStructure.mac(protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD, payload: payload)
    return try COSEMac(
      headers: headers,
      payload: detach ? nil : payload,
      authenticationTag: try sent.key.authenticationCode(for: message, algorithm: algorithm),
      recipients: sent.recipients
    )
  }
}
