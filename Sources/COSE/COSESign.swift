import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Signature (RFC 9052 §4.1), `[protected, unprotected, signature]`.
public struct COSESignature: Hashable, Sendable {
  /// The signer's own headers, where its `alg` sits.
  public let headers: COSEHeaders
  /// The signature, in the form the algorithm defines (RFC 9053 §2).
  public let signature: Data

  /// A signature from its parts, as they are.
  public init(headers: COSEHeaders, signature: Data) {
    self.headers = headers
    self.signature = signature
  }

  init(_ value: CBORValue, options: CBORDecodingOptions) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: 0, name: "COSE_Signature", counts: 3...3)
    if case .tagged = value { throw .invalidFormat("COSE_Signature has no tag") }
    headers = try COSEHeaders(array, options: options)
    signature = try COSEParsing.bytes(array[2], "The signature")
  }

  var cborValue: CBORValue {
    .array(headers.cborValues + [.bytes(signature)])
  }
}

/// COSE_Sign (RFC 9052 §4.1), `[protected, unprotected, payload, [+ COSE_Signature]]`.
public struct COSESign: Hashable, Sendable {
  /// The CBOR tag of COSE_Sign (RFC 9052 §2).
  public static let tag: UInt64 = 98

  /// The body headers, shared by every signature.
  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  /// The signatures, at least one.
  public let signatures: [COSESignature]

  /// A message from its parts, as they are. Throws ``COSEError/invalidFormat(_:)`` if `signatures`
  /// is empty.
  public init(headers: COSEHeaders, payload: Data?, signatures: [COSESignature]) throws(COSEError) {
    guard !signatures.isEmpty else { throw .invalidFormat("A COSE_Sign needs at least one signature") }
    self.headers = headers
    self.payload = payload
    self.signatures = signatures
  }

  /// Reads the array, with or without tag 98.
  ///
  /// Throws ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, no
  /// signatures, a tagged COSE_Signature, or headers that
  /// ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Sign", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    guard let items = array[3].arrayValue, !items.isEmpty else {
      throw .invalidFormat("COSE_Sign needs at least one signature")
    }
    var signatures: [COSESignature] = []
    signatures.reserveCapacity(items.count)
    for item in items { signatures.append(try COSESignature(item, options: options)) }
    self.signatures = signatures
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does. Malformed CBOR throws
  /// ``COSEError/invalidFormat(_:)``.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR, wrapped in tag 98 unless `tagged` is `false`.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(payload), .array(signatures.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  /// The message encoded as CBOR, with tag 98 unless `tagged` is `false`.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Sig_structure` bytes for `signatures[index]`.
  ///
  /// Throws ``COSEError/invalidFormat(_:)`` for an index with no signature, when the payload is
  /// detached and `detachedPayload` is `nil`, or when both are present.
  public func toBeSigned(forSignatureAt index: Int, externalAAD: Data = Data(), detachedPayload: Data? = nil) throws(COSEError) -> Data {
    guard signatures.indices.contains(index) else { throw .invalidFormat("No signature at index \(index)") }
    return COSEStructure.signature(
      bodyProtectedBytes: headers.signedProtectedBytes,
      signProtectedBytes: signatures[index].headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    )
  }

  /// Checks `signatures[index]`, throwing ``COSEError/verificationFailed`` when it does not match.
  /// The other signatures are not looked at; the caller decides how many must pass.
  ///
  /// The parameters are those of ``COSESign1/verify(using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``.
  /// `alg` is read from the signature's headers, and `crit` is checked in both the body's and the
  /// signature's.
  ///
  /// Throws, in this order: ``COSEError/invalidFormat(_:)`` for an index or payload that
  /// ``toBeSigned(forSignatureAt:externalAAD:detachedPayload:)`` refuses;
  /// ``COSEError/criticalHeaderNotUnderstood(_:)`` for the body's `crit`, then the signature's;
  /// ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg`; and
  /// ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` that `allowedAlgorithms` or the verifier
  /// refuses.
  public func verifySignature(
    at index: Int,
    using verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    let message = try toBeSigned(forSignatureAt: index, externalAAD: externalAAD, detachedPayload: detachedPayload)
    let signature = signatures[index]
    try headers.requireUnderstood(understoodCriticalLabels)
    try signature.headers.requireUnderstood(understoodCriticalLabels)
    let algorithm = try COSEParsing.algorithm(of: signature.headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms)
    guard try verifier.isValidSignature(signature.signature, over: message, algorithm: algorithm) else { throw .verificationFailed }
  }

  /// One signer of a new COSE_Sign, with its own headers.
  public struct Signer: Sendable {
    /// The key that signs; its `algorithm` goes into this signature's `alg`.
    public var signer: any COSESigner
    /// This signature's protected header, before `alg` is added.
    public var protected: CBORMap
    /// This signature's unprotected header.
    public var unprotected: CBORMap

    /// A signer with its own headers.
    public init(_ signer: any COSESigner, protected: CBORMap = CBORMap(), unprotected: CBORMap = CBORMap()) {
      self.signer = signer
      self.protected = protected
      self.unprotected = unprotected
    }
  }

  /// Signs `payload` once per entry of `signers`, each with its own headers; `payload` is left out
  /// of the message when `detach` is set. Each signature gets its signer's `alg` as
  /// ``COSESign1/sign(payload:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)``
  /// adds it; `protected` and `unprotected` are the body headers.
  ///
  /// Throws ``COSEError/invalidFormat(_:)`` for no signers, an `alg` that is not its signer's, or
  /// headers that ``COSEHeaders/init(protected:unprotected:)`` refuses, and whatever a signer
  /// throws: ``COSEError/invalidKey(_:)`` for the swift-crypto signers.
  public static func sign(
    payload: Data,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    detach: Bool = false,
    requireProtectedAlgorithm: Bool = true,
    signers: [Signer]
  ) throws(COSEError) -> COSESign {
    guard !signers.isEmpty else { throw .invalidFormat("COSE_Sign needs at least one signature") }
    let body = try COSEHeaders(protected: protected, unprotected: unprotected)
    var signatures: [COSESignature] = []
    for entry in signers {
      let headers = try COSEParsing.headers(entry.protected, entry.unprotected, algorithm: entry.signer.algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm)
      let message = COSEStructure.signature(
        bodyProtectedBytes: body.signedProtectedBytes,
        signProtectedBytes: headers.signedProtectedBytes,
        externalAAD: externalAAD,
        payload: payload
      )
      signatures.append(COSESignature(headers: headers, signature: try entry.signer.signature(over: message)))
    }
    return try COSESign(headers: body, payload: detach ? nil : payload, signatures: signatures)
  }
}
