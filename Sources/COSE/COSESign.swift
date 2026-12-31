import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Signature (RFC 9052 §4.1), `[protected, unprotected, signature]`.
public struct COSESignature: Hashable, Sendable {
  public let headers: COSEHeaders
  public let signature: Data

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
  public static let tag: UInt64 = 98

  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  public let signatures: [COSESignature]

  /// Throws if `signatures` is empty.
  public init(headers: COSEHeaders, payload: Data?, signatures: [COSESignature]) throws(COSEError) {
    guard !signatures.isEmpty else { throw .invalidFormat("A COSE_Sign needs at least one signature") }
    self.headers = headers
    self.payload = payload
    self.signatures = signatures
  }

  /// Reads the array, with or without tag 98.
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

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(payload), .array(signatures.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Sig_structure` bytes for `signatures[index]`.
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
    public var signer: any COSESigner
    public var protected: CBORMap
    public var unprotected: CBORMap

    public init(_ signer: any COSESigner, protected: CBORMap = CBORMap(), unprotected: CBORMap = CBORMap()) {
      self.signer = signer
      self.protected = protected
      self.unprotected = unprotected
    }
  }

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
