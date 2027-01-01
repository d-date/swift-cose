import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Countersignature (RFC 9338 §3.1), `[protected, unprotected, signature]`, the shape of a ``COSESignature``.
///
/// It sits untagged under ``COSELabel/countersignatureV2`` (11), or the RFC 8152 ``COSELabel/countersignatureV1`` (7), in the unprotected header of the structure it countersigns, or stands alone with tag 19.
///
/// A countersignature can carry countersignatures of its own (RFC 9338 §3.1): it is a ``COSECountersignable`` like the messages.
public struct COSECountersignature: Hashable, Sendable {
  /// The CBOR tag of a COSE_Countersignature that stands alone (RFC 9338 §5.1).
  public static let tag: UInt64 = 19

  /// The countersigner's own headers, where its `alg` and `kid` sit.
  public let headers: COSEHeaders
  /// The signature, in the form the algorithm defines (RFC 9053 §2).
  public let signature: Data

  /// A countersignature from its parts, as they are; ``COSECountersignable/countersigned(protected:unprotected:externalAAD:detachedPayload:requireProtectedAlgorithm:using:)`` makes a signed one.
  ///
  /// - Parameters:
  ///   - headers: The countersigner's own headers, where its `alg` and `kid` sit.
  ///   - signature: The signature, in the form the algorithm defines.
  public init(headers: COSEHeaders, signature: Data) {
    self.headers = headers
    self.signature = signature
  }

  /// Reads the array, with or without tag 19.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - options: The options that bound the decoding of the protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Countersignature", counts: 3...3)
    headers = try COSEHeaders(array, options: options)
    signature = try COSEParsing.bytes(array[2], "The signature")
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The encoded countersignature.
  ///   - options: The options that bound the decoding of `data` and of its protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// Returns the countersignature as CBOR.
  ///
  /// A header holds it untagged.
  ///
  /// - Parameter tagged: Whether to wrap the countersignature in tag 19.
  /// - Returns: The countersignature as CBOR, wrapped in tag 19 unless `tagged` is `false`.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [.bytes(signature)], tag: Self.tag, tagged: tagged)
  }

  /// Encodes the countersignature as CBOR.
  ///
  /// - Parameter tagged: Whether to start the encoding with tag 19.
  /// - Returns: The countersignature encoded as CBOR, with tag 19 unless `tagged` is `false`.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }
}

/// A COSE structure that countersignatures go on (RFC 9338 §2, §3.3): ``COSESign1``, ``COSESign``, ``COSESignature``, ``COSEMac0``, ``COSEMac``, ``COSEEncrypt0``, ``COSEEncrypt``, ``COSERecipient`` and ``COSECountersignature``.
///
/// These types are the conformers; conforming a type outside this package is not supported, and a minor release may add requirements.
///
/// A countersignature signs the structure's protected header and the byte strings after it, so it goes on a finished structure: one that is signed, MACed or encrypted. It does not cover the unprotected header, so adding one leaves the structure's signature or tag, and the countersignatures already there, valid.
///
/// What it covers depends on the structure. On a ``COSESign1``, ``COSEMac0`` or ``COSEMac`` it covers the payload and the signature or tag. On a ``COSESign`` it covers the body's protected header and the payload, not the signatures; to witness one signer, countersign its ``COSESignature``, which covers that signer's protected header and signature. On a ``COSEEncrypt0``, ``COSEEncrypt`` or ``COSERecipient`` it covers the ciphertext, not the plaintext (RFC 9338 §3), and on a recipient not its unprotected header, where an ECDH-ES ephemeral key, a salt or PartyU and PartyV sit. An empty signature, tag or ciphertext is refused, since the structure is not finished (RFC 9338 §3.3). A direct or direct key agreement recipient has an empty ciphertext, so a countersignature on it would cover only its protected header and fit any recipient with the same one.
///
/// A short tag gives a countersignature over it as little integrity as the tag has: RFC 9338 §6 needs a tag of at least 256 bits for 128-bit security, so HMAC 256/256 qualifies and an AES-GCM tag of 128 bits does not.
public protocol COSECountersignable: Sendable {
  /// The structure's headers.
  ///
  /// Countersignatures sit in the unprotected bucket.
  var headers: COSEHeaders { get }

  /// Returns the `payload` and `other_fields` of a `Countersign_structure` over this structure (RFC 9338 §3.3).
  ///
  /// Pass them to ``COSEStructure/countersignature(bodyProtectedBytes:signProtectedBytes:externalAAD:payload:otherFields:)`` to sign elsewhere.
  ///
  /// - Parameter detachedPayload: The payload or ciphertext when the structure does not carry it.
  /// - Returns: The structure's byte strings after the protected header, with `detachedPayload` in place of a payload or ciphertext the structure does not carry.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload or ciphertext is detached and `detachedPayload` is `nil`, when both are present, when `detachedPayload` is given for a ``COSESignature`` or ``COSECountersignature``, or when the signature, tag or ciphertext is empty.
  func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data])

  /// This structure with `unprotected` in place of its unprotected header.
  ///
  /// The protected header keeps its bytes, and the other elements stay as they are.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this structure with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> Self
}

extension COSECountersignable {
  /// Reads the V2 countersignatures under ``COSELabel/countersignatureV2`` (11).
  ///
  /// - Parameter options: The options that bound the decoding of their protected headers, as they bound the message's.
  /// - Returns: The countersignatures in order; empty when there is none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when label 11 is in the protected bucket, or holds anything but one untagged COSE_Countersignature or a non-empty array of them.
  public func countersignatures(options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) -> [COSECountersignature] {
    try countersignatures(under: .countersignatureV2, options: options).list
  }

  /// Reads the V2 abbreviated countersignature under ``COSELabel/countersignature0V2`` (12).
  ///
  /// - Returns: The bare signature; `nil` when there is none.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when label 12 is in the protected bucket or is not a byte string.
  public func abbreviatedCountersignature() throws(COSEError) -> Data? {
    let label = COSELabel.countersignature0V2.cborValue
    guard headers.protected[label] == nil else { throw .invalidFormat("Countersignatures must be in the unprotected header") }
    guard let value = headers.unprotected[label] else { return nil }
    return try COSEParsing.bytes(value, "An abbreviated countersignature")
  }

  /// Reads the RFC 8152 countersignatures under ``COSELabel/countersignatureV1`` (7).
  ///
  /// RFC 9338 deprecates them; this package verifies them but does not make them.
  ///
  /// - Parameter options: The options that bound the decoding of their protected headers, as they bound the message's.
  /// - Returns: The countersignatures in order; empty when there is none.
  /// - Throws: As ``countersignatures(options:)`` does, for label 7.
  public func v1Countersignatures(options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) -> [COSECountersignature] {
    try countersignatures(under: .countersignatureV1, options: options).list
  }

  /// This structure with a V2 countersignature by `signer` added under ``COSELabel/countersignatureV2`` (11): as the value when it is the first, and in an array with the ones already there otherwise.
  ///
  /// `alg` goes into the countersignature's protected header as ``COSESign1/sign(payload:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)`` puts it there.
  ///
  /// - Parameters:
  ///   - protected: The countersignature's protected header, before `alg` is added.
  ///   - unprotected: The countersignature's unprotected header, for example its `kid`.
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  ///   - signer: The countersigner's key; its ``COSESigner/algorithm`` goes into `alg`.
  /// - Returns: This structure with the countersignature added.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a label 11 that ``countersignatures(options:)`` refuses, a countersignature label (7, 11 or 12) in `protected` or in this structure's protected header, an `alg` that is not the signer's, headers that ``COSEHeaders/init(protected:unprotected:)`` refuses, or content that ``countersignedContent(detachedPayload:)`` refuses; and, once those pass, whatever the signer throws: ``COSEError/invalidKey(_:)`` for the swift-crypto signers.
  public func countersigned(
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    using signer: some COSESigner
  ) throws(COSEError) -> Self {
    let existing = try countersignatures(under: .countersignatureV2, options: CBORDecodingOptions()).list
    try headers.protected.requireNoCountersignature()
    try protected.requireNoCountersignature()
    let signHeaders = try COSEParsing.headers(protected, unprotected, algorithm: signer.algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm)
    let content = try countersignedContent(detachedPayload: detachedPayload)
    let message = COSEStructure.countersignature(
      bodyProtectedBytes: headers.signedProtectedBytes,
      signProtectedBytes: signHeaders.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: content.payload,
      otherFields: content.otherFields
    )
    let countersignature = COSECountersignature(headers: signHeaders, signature: try signer.signature(over: message))
    return try replacingCountersignatures(existing + [countersignature], asArray: !existing.isEmpty)
  }

  /// This structure with `countersignature` added under ``COSELabel/countersignatureV2`` (11), as ``countersigned(protected:unprotected:externalAAD:detachedPayload:requireProtectedAlgorithm:using:)`` adds one.
  ///
  /// Nothing is checked: use it for a countersignature made elsewhere, such as one read with tag 19, and verify it with ``verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``.
  ///
  /// - Parameter countersignature: The countersignature to add.
  /// - Returns: This structure with the countersignature added.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a label 11 that ``countersignatures(options:)`` refuses.
  public func addingCountersignature(_ countersignature: COSECountersignature) throws(COSEError) -> Self {
    let existing = try countersignatures(under: .countersignatureV2, options: CBORDecodingOptions()).list
    return try replacingCountersignatures(existing + [countersignature], asArray: !existing.isEmpty)
  }

  /// This structure with the V2 countersignature at `index` replaced by `countersignature`, in the same form: used to put back a countersignature that has been countersigned itself.
  ///
  /// - Parameters:
  ///   - index: The position of the countersignature to replace.
  ///   - countersignature: The countersignature to put in its place.
  /// - Returns: This structure with the countersignature replaced.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a label 11 that ``countersignatures(options:)`` refuses or an index with no countersignature.
  public func replacingCountersignature(at index: Int, with countersignature: COSECountersignature) throws(COSEError) -> Self {
    var (list, isArray) = try countersignatures(under: .countersignatureV2, options: CBORDecodingOptions())
    guard list.indices.contains(index) else { throw .invalidFormat("No countersignature at index \(index)") }
    list[index] = countersignature
    return try replacingCountersignatures(list, asArray: isArray)
  }

  /// This structure with a V2 abbreviated countersignature by `signer` under ``COSELabel/countersignature0V2`` (12) (RFC 9338 §3.2).
  ///
  /// It carries no headers, so nothing names the signer or its algorithm: the verifier knows them from context. Its `Countersign_structure` has no `sign_protected` (RFC 9338 §3.3). go-cose writes an empty one, as the cose-wg/Examples vectors for label 9 do, so neither verifies the other's.
  ///
  /// - Parameters:
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - signer: The countersigner's key.
  /// - Returns: This structure with the abbreviated countersignature added.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when label 12 is already there, in either bucket, for label 7 or 11 in this structure's protected header, or for content that ``countersignedContent(detachedPayload:)`` refuses; and, once those pass, whatever the signer throws.
  public func countersignedAbbreviated(
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    using signer: some COSESigner
  ) throws(COSEError) -> Self {
    guard headers[.countersignature0V2] == nil else { throw .invalidFormat("The structure already has an abbreviated countersignature") }
    try headers.protected.requireNoCountersignature()
    let content = try countersignedContent(detachedPayload: detachedPayload)
    let message = COSEStructure.countersignature(
      bodyProtectedBytes: headers.signedProtectedBytes,
      signProtectedBytes: nil,
      externalAAD: externalAAD,
      payload: content.payload,
      otherFields: content.otherFields
    )
    var unprotected = headers.unprotected
    try unprotected.add(COSELabel.countersignature0V2.cborValue, .bytes(try signer.signature(over: message)))
    return try replacingUnprotected(unprotected)
  }

  /// Checks the V2 countersignature at `index`, as ``verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` checks it.
  ///
  /// Each call reads every countersignature under label 11, so calling it for each index takes time quadratic in their number. To check them all, read them once with ``countersignatures(options:)`` and pass each to ``verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``.
  ///
  /// - Parameters:
  ///   - index: The position of the countersignature. It is only a position, which the countersignature does not cover, so tell the countersigner by its `kid` and key.
  ///   - verifier: The public key, which gets the countersignature's `alg`.
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the verifier runs.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  ///   - options: Those of ``countersignatures(options:)``.
  /// - Throws: In this order: ``COSEError/invalidFormat(_:)`` for a label 11 that ``countersignatures(options:)`` refuses, an index with no countersignature, a countersignature label (7, 11 or 12) in this structure's or the countersignature's protected header, or content that ``countersignedContent(detachedPayload:)`` refuses; ``COSEError/criticalHeaderNotUnderstood(_:)`` for this structure's `crit`, then the countersignature's; ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg`; and ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` that `allowedAlgorithms` or the verifier refuses.
  public func verifyCountersignature(
    at index: Int,
    using verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = [],
    options: CBORDecodingOptions = CBORDecodingOptions()
  ) throws(COSEError) {
    try verifyCountersignature(
      countersignature(under: .countersignatureV2, at: index, options: options),
      using: verifier,
      externalAAD: externalAAD,
      detachedPayload: detachedPayload,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    )
  }

  /// Checks `countersignature` as a V2 countersignature on this structure, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// This checks neither the structure's own signature or tag nor the countersignatures it carries.
  ///
  /// The parameters are those of ``COSESign/verifySignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``. `alg` is read from the countersignature's headers, and `crit` is checked in this structure's headers and the countersignature's.
  ///
  /// - Parameters:
  ///   - countersignature: The countersignature to check: one that ``countersignatures(options:)`` read, or one read on its own with tag 19, which need not be added first.
  ///   - verifier: The public key, which gets the countersignature's `alg`.
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the verifier runs.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Throws: In this order: ``COSEError/invalidFormat(_:)`` for a countersignature label (7, 11 or 12) in this structure's or the countersignature's protected header, or content that ``countersignedContent(detachedPayload:)`` refuses; ``COSEError/criticalHeaderNotUnderstood(_:)`` for this structure's `crit`, then the countersignature's; ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg`; and ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` that `allowedAlgorithms` or the verifier refuses.
  public func verifyCountersignature(
    _ countersignature: COSECountersignature,
    using verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    try verify(
      countersignature,
      coveringOtherFields: true,
      using: verifier,
      externalAAD: externalAAD,
      detachedPayload: detachedPayload,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    )
  }

  /// Checks the V2 abbreviated countersignature under `algorithm`, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// The countersignature names no algorithm and no key, so both come from the context the caller shares with the signer.
  ///
  /// - Parameters:
  ///   - verifier: The countersigner's public key.
  ///   - algorithm: The countersignature's algorithm.
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Throws: In this order: ``COSEError/invalidFormat(_:)`` when there is no label 12, for one that ``abbreviatedCountersignature()`` refuses, for label 7 or 11 in this structure's protected header, or for content that ``countersignedContent(detachedPayload:)`` refuses; ``COSEError/criticalHeaderNotUnderstood(_:)`` for this structure's `crit`; and ``COSEError/unsupportedAlgorithm(_:)`` for an `algorithm` the verifier refuses.
  public func verifyAbbreviatedCountersignature(
    using verifier: some COSEVerifier,
    algorithm: COSEAlgorithm,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    guard let signature = try abbreviatedCountersignature() else { throw .invalidFormat("The structure has no abbreviated countersignature") }
    try headers.protected.requireNoCountersignature()
    let content = try countersignedContent(detachedPayload: detachedPayload)
    try headers.requireUnderstood(understoodCriticalLabels)
    let message = COSEStructure.countersignature(
      bodyProtectedBytes: headers.signedProtectedBytes,
      signProtectedBytes: nil,
      externalAAD: externalAAD,
      payload: content.payload,
      otherFields: content.otherFields
    )
    guard try verifier.isValidSignature(signature, over: message, algorithm: algorithm) else { throw .verificationFailed }
  }

  /// Checks the RFC 8152 countersignature at `index` under label 7, as ``verifyV1Countersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` checks it.
  ///
  /// It has the cost of ``verifyCountersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)`` for label 7. To check them all, read them once with ``v1Countersignatures(options:)`` and pass each to ``verifyV1Countersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``.
  ///
  /// - Parameters:
  ///   - index: The position of the countersignature. It is only a position, which the countersignature does not cover, so tell the countersigner by its `kid` and key.
  ///   - verifier: The public key, which gets the countersignature's `alg`.
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the verifier runs.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  ///   - options: Those of ``v1Countersignatures(options:)``.
  /// - Throws: The errors of ``verifyCountersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)``, for label 7.
  public func verifyV1Countersignature(
    at index: Int,
    using verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = [],
    options: CBORDecodingOptions = CBORDecodingOptions()
  ) throws(COSEError) {
    try verifyV1Countersignature(
      countersignature(under: .countersignatureV1, at: index, options: options),
      using: verifier,
      externalAAD: externalAAD,
      detachedPayload: detachedPayload,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    )
  }

  /// Checks `countersignature` as an RFC 8152 countersignature on this structure, as ``verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` checks a V2 one.
  ///
  /// Its `Countersign_structure` has no `other_fields`, so on a ``COSESign1``, ``COSEMac0`` or ``COSEMac`` it does not cover the signature or tag (RFC 9338 §1).
  ///
  /// - Parameters:
  ///   - countersignature: The RFC 8152 countersignature to check.
  ///   - verifier: The public key, which gets the countersignature's `alg`.
  ///   - externalAAD: The externally supplied data the countersignature covers; empty by default.
  ///   - detachedPayload: The payload or ciphertext when this structure does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the verifier runs.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Throws: The errors of ``verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, in the same order.
  public func verifyV1Countersignature(
    _ countersignature: COSECountersignature,
    using verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    try verify(
      countersignature,
      coveringOtherFields: false,
      using: verifier,
      externalAAD: externalAAD,
      detachedPayload: detachedPayload,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    )
  }

  /// The countersignatures under `label`, and whether they sit in an array rather than alone.
  private func countersignatures(under label: COSELabel, options: CBORDecodingOptions) throws(COSEError) -> (list: [COSECountersignature], isArray: Bool) {
    guard headers.protected[label.cborValue] == nil else { throw .invalidFormat("Countersignatures must be in the unprotected header") }
    guard let value = headers.unprotected[label.cborValue] else { return ([], false) }
    guard let items = value.arrayValue, let first = items.first else {
      throw .invalidFormat("A countersignature header holds one untagged COSE_Countersignature or a non-empty array of them")
    }
    if first.bytesValue != nil { return ([try COSECountersignature(value, options: options)], false) }
    var list: [COSECountersignature] = []
    list.reserveCapacity(items.count)
    for item in items {
      guard item.arrayValue != nil else { throw .invalidFormat("A countersignature in a header is an untagged array") }
      list.append(try COSECountersignature(item, options: options))
    }
    return (list, true)
  }

  private func replacingCountersignatures(_ list: [COSECountersignature], asArray: Bool) throws(COSEError) -> Self {
    let value: CBORValue = asArray ? .array(list.map { $0.cborValue(tagged: false) }) : list[0].cborValue(tagged: false)
    var unprotected = headers.unprotected
    do {
      try unprotected.updateValue(value, forKey: COSELabel.countersignatureV2.cborValue)
    } catch {
      throw COSEError(error)
    }
    return try replacingUnprotected(unprotected)
  }

  private func countersignature(under label: COSELabel, at index: Int, options: CBORDecodingOptions) throws(COSEError) -> COSECountersignature {
    let list = try countersignatures(under: label, options: options).list
    guard list.indices.contains(index) else { throw .invalidFormat("No countersignature at index \(index)") }
    return list[index]
  }

  private func verify(
    _ countersignature: COSECountersignature,
    coveringOtherFields: Bool,
    using verifier: some COSEVerifier,
    externalAAD: Data,
    detachedPayload: Data?,
    requireProtectedAlgorithm: Bool,
    allowedAlgorithms: Set<COSEAlgorithm>?,
    understoodCriticalLabels: Set<COSELabel>
  ) throws(COSEError) {
    // A countersignature passed by value has not been through the readers' placement checks.
    try headers.protected.requireNoCountersignature()
    try countersignature.headers.protected.requireNoCountersignature()
    let content = try countersignedContent(detachedPayload: detachedPayload)
    try headers.requireUnderstood(understoodCriticalLabels)
    try countersignature.headers.requireUnderstood(understoodCriticalLabels)
    let algorithm = try COSEParsing.algorithm(of: countersignature.headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms)
    let message = COSEStructure.countersignature(
      bodyProtectedBytes: headers.signedProtectedBytes,
      signProtectedBytes: countersignature.headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: content.payload,
      otherFields: coveringOtherFields ? content.otherFields : []
    )
    guard try verifier.isValidSignature(countersignature.signature, over: message, algorithm: algorithm) else { throw .verificationFailed }
  }
}

extension CBORMap {
  /// Refuses a countersignature label in a protected bucket: RFC 9338 §2 and §3.2 put countersignatures in the unprotected header, where the readers look for them.
  fileprivate func requireNoCountersignature() throws(COSEError) {
    let labels = [COSELabel.countersignatureV1, .countersignatureV2, .countersignature0V2]
    guard !labels.contains(where: { self[$0.cborValue] != nil }) else {
      throw .invalidFormat("Countersignatures must be in the unprotected header")
    }
  }
}

extension COSEHeaders {
  /// `headers` with `unprotected` in place of their unprotected bucket.
  ///
  /// The protected bucket keeps its bytes and its decoded map, so it is not decoded again.
  fileprivate init(_ headers: COSEHeaders, unprotected: CBORMap) throws(COSEError) {
    // Checks the two buckets together; the headers it builds are discarded.
    _ = try COSEHeaders(protected: headers.protected, unprotected: unprotected)
    protectedBytes = headers.protectedBytes
    protected = headers.protected
    self.unprotected = unprotected
  }
}

extension COSESign1: COSECountersignable {
  /// The payload, and the signature as the one element of `other_fields`: the context is `"CounterSignatureV2"`.
  ///
  /// - Parameter detachedPayload: The payload when the message does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, when both are present, or when the signature is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    guard !signature.isEmpty else { throw .invalidFormat("COSE_Sign1 has no signature to countersign") }
    return (covered, [signature])
  }

  /// This message with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this message with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSESign1 {
    COSESign1(headers: try COSEHeaders(headers, unprotected: unprotected), payload: payload, signature: signature)
  }
}

extension COSESign: COSECountersignable {
  /// The payload, and no `other_fields`: the signatures are not covered.
  ///
  /// A signature must still be there in each ``COSESignature``, since RFC 9338 §3.3 countersigns a finished message.
  ///
  /// - Parameter detachedPayload: The payload when the message does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, when both are present, or when a ``COSESignature`` has an empty signature.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    guard !signatures.contains(where: \.signature.isEmpty) else { throw .invalidFormat("COSE_Sign has a COSE_Signature with no signature to countersign") }
    return (covered, [])
  }

  /// This message with `unprotected` as its body's unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this message with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSESign {
    try COSESign(headers: try COSEHeaders(headers, unprotected: unprotected), payload: payload, signatures: signatures)
  }
}

extension COSESignature: COSECountersignable {
  /// The signature in the `payload` field, and no `other_fields`.
  ///
  /// A countersignature on a signer covers its signature, not the message's payload, so `detachedPayload` must be `nil`.
  ///
  /// - Parameter detachedPayload: Must be `nil`.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when `detachedPayload` is not `nil`, or when the signature is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    guard detachedPayload == nil else { throw .invalidFormat("A countersignature on a COSE_Signature covers its signature: pass no detached payload") }
    guard !signature.isEmpty else { throw .invalidFormat("COSE_Signature has no signature to countersign") }
    return (signature, [])
  }

  /// This signature with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this signature with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSESignature {
    COSESignature(headers: try COSEHeaders(headers, unprotected: unprotected), signature: signature)
  }
}

extension COSECountersignature: COSECountersignable {
  /// The signature in the `payload` field, and no `other_fields`, as for a ``COSESignature``.
  ///
  /// - Parameter detachedPayload: Must be `nil`.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when `detachedPayload` is not `nil`, or when the signature is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    guard detachedPayload == nil else { throw .invalidFormat("A countersignature on a COSE_Countersignature covers its signature: pass no detached payload") }
    guard !signature.isEmpty else { throw .invalidFormat("COSE_Countersignature has no signature to countersign") }
    return (signature, [])
  }

  /// This countersignature with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this countersignature with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSECountersignature {
    COSECountersignature(headers: try COSEHeaders(headers, unprotected: unprotected), signature: signature)
  }
}

extension COSEMac0: COSECountersignable {
  /// The payload, and the tag as the one element of `other_fields`: the context is `"CounterSignatureV2"`.
  ///
  /// - Parameter detachedPayload: The payload when the message does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, when both are present, or when the tag is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    guard !authenticationTag.isEmpty else { throw .invalidFormat("COSE_Mac0 has no tag to countersign") }
    return (covered, [authenticationTag])
  }

  /// This message with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this message with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSEMac0 {
    COSEMac0(headers: try COSEHeaders(headers, unprotected: unprotected), payload: payload, authenticationTag: authenticationTag)
  }
}

extension COSEMac: COSECountersignable {
  /// The payload, and the tag as the one element of `other_fields`: the context is `"CounterSignatureV2"`.
  ///
  /// The recipients are not covered.
  ///
  /// - Parameter detachedPayload: The payload when the message does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, when both are present, or when the tag is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    guard !authenticationTag.isEmpty else { throw .invalidFormat("COSE_Mac has no tag to countersign") }
    return (covered, [authenticationTag])
  }

  /// This message with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this message with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSEMac {
    try COSEMac(
      headers: try COSEHeaders(headers, unprotected: unprotected),
      payload: payload,
      authenticationTag: authenticationTag,
      recipients: recipients
    )
  }
}

extension COSEEncrypt0: COSECountersignable {
  /// The ciphertext in the `payload` field, and no `other_fields`.
  ///
  /// - Parameter detachedPayload: The ciphertext when the message does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the ciphertext is detached and `detachedPayload` is `nil`, when both are present, or when the ciphertext is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(ciphertext, detached: detachedPayload)
    guard !covered.isEmpty else { throw .invalidFormat("COSE_Encrypt0 has no ciphertext to countersign") }
    return (covered, [])
  }

  /// This message with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this message with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSEEncrypt0 {
    COSEEncrypt0(headers: try COSEHeaders(headers, unprotected: unprotected), ciphertext: ciphertext)
  }
}

extension COSEEncrypt: COSECountersignable {
  /// The ciphertext in the `payload` field, and no `other_fields`.
  ///
  /// The recipients are not covered.
  ///
  /// - Parameter detachedPayload: The ciphertext when the message does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the ciphertext is detached and `detachedPayload` is `nil`, when both are present, or when the ciphertext is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(ciphertext, detached: detachedPayload)
    guard !covered.isEmpty else { throw .invalidFormat("COSE_Encrypt has no ciphertext to countersign") }
    return (covered, [])
  }

  /// This message with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this message with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSEEncrypt {
    try COSEEncrypt(headers: try COSEHeaders(headers, unprotected: unprotected), ciphertext: ciphertext, recipients: recipients)
  }
}

extension COSERecipient: COSECountersignable {
  /// The ciphertext, the encrypted key, in the `payload` field, and no `other_fields`.
  ///
  /// The unprotected header and the nested recipients are not covered. A direct or direct key agreement recipient has an empty ciphertext, which is refused.
  ///
  /// - Parameter detachedPayload: The ciphertext when the recipient does not carry it.
  /// - Returns: The `payload` and `other_fields` of the `Countersign_structure`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the ciphertext is detached and `detachedPayload` is `nil`, when both are present, or when the ciphertext is empty.
  public func countersignedContent(detachedPayload: Data?) throws(COSEError) -> (payload: Data, otherFields: [Data]) {
    let covered = try COSEParsing.coveredPayload(ciphertext, detached: detachedPayload)
    guard !covered.isEmpty else { throw .invalidFormat("COSE_recipient has no ciphertext to countersign") }
    return (covered, [])
  }

  /// This recipient with `unprotected` as its unprotected header.
  ///
  /// - Parameter unprotected: The unprotected header to put in place.
  /// - Returns: A copy of this recipient with the new unprotected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for headers that ``COSEHeaders/init(protected:unprotected:)`` refuses.
  public func replacingUnprotected(_ unprotected: CBORMap) throws(COSEError) -> COSERecipient {
    COSERecipient(headers: try COSEHeaders(headers, unprotected: unprotected), ciphertext: ciphertext, recipients: recipients)
  }
}
