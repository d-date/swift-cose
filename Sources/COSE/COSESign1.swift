import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Sign1 (RFC 9052 §4.2), `[protected, unprotected, payload, signature]`.
public struct COSESign1: Hashable, Sendable {
  public static let tag: UInt64 = 18

  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  public let signature: Data

  public init(headers: COSEHeaders, payload: Data?, signature: Data) {
    self.headers = headers
    self.payload = payload
    self.signature = signature
  }

  /// Reads the array, with or without tag 18.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Sign1", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    signature = try COSEParsing.bytes(array[3], "The signature")
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(payload), .bytes(signature)], tag: Self.tag, tagged: tagged)
  }

  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Sig_structure` bytes. The payload is the one in the message, or
  /// `detachedPayload` when the message has none.
  public func toBeSigned(externalAAD: Data = Data(), detachedPayload: Data? = nil) throws(COSEError) -> Data {
    COSEStructure.signature1(
      protectedBytes: headers.signedProtectedBytes,
      externalAAD: externalAAD,
      payload: try COSEParsing.coveredPayload(payload, detached: detachedPayload)
    )
  }

  /// Checks the signature, throwing ``COSEError/verificationFailed`` when it does not match.
  ///
  /// - Parameters:
  ///   - requireProtectedAlgorithm: whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: when not `nil`, the only `alg` values accepted; any other throws
  ///     ``COSEError/unsupportedAlgorithm(_:)`` before the verifier runs.
  ///   - understoodCriticalLabels: the `crit` labels the caller handles; any other fails.
  public func verify(
    using verifier: some COSEVerifier,
    externalAAD: Data = Data(),
    detachedPayload: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) {
    try headers.requireUnderstood(understoodCriticalLabels)
    let algorithm = try COSEParsing.algorithm(of: headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms)
    let message = try toBeSigned(externalAAD: externalAAD, detachedPayload: detachedPayload)
    guard try verifier.isValidSignature(signature, over: message, algorithm: algorithm) else { throw .verificationFailed }
  }

  /// Signs `payload`, which is left out of the message when `detach` is set.
  /// `alg` is added to the protected header unless it is already there; one in `unprotected` is
  /// refused unless `requireProtectedAlgorithm` is `false`.
  public static func sign(
    payload: Data,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    detach: Bool = false,
    requireProtectedAlgorithm: Bool = true,
    using signer: some COSESigner
  ) throws(COSEError) -> COSESign1 {
    let headers = try COSEParsing.headers(protected, unprotected, algorithm: signer.algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm)
    let message = COSEStructure.signature1(protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD, payload: payload)
    return COSESign1(headers: headers, payload: detach ? nil : payload, signature: try signer.signature(over: message))
  }
}
