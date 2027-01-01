import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Sign1 (RFC 9052 §4.2), `[protected, unprotected, payload, signature]`.
public struct COSESign1: Hashable, Sendable {
  /// The CBOR tag of COSE_Sign1 (RFC 9052 §2).
  public static let tag: UInt64 = 18

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached payload.
  public let payload: Data?
  /// The signature, in the form the algorithm defines (RFC 9053 §2).
  public let signature: Data

  /// A message from its parts, as they are; ``sign(payload:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)`` makes a signed one.
  ///
  /// - Parameters:
  ///   - headers: The protected and unprotected headers.
  ///   - payload: The payload, or `nil` for a detached payload.
  ///   - signature: The signature, in the form the algorithm defines.
  public init(headers: COSEHeaders, payload: Data?, signature: Data) {
    self.headers = headers
    self.payload = payload
    self.signature = signature
  }

  /// Reads the array, with or without tag 18.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - options: The options that bound the decoding of the protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Sign1", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    payload = try COSEParsing.optionalBytes(array[2], "The payload")
    signature = try COSEParsing.bytes(array[3], "The signature")
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The encoded message.
  ///   - options: The options that bound the decoding of `data` and of its protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// Returns the message as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 18.
  /// - Returns: The message as CBOR, wrapped in tag 18 unless `tagged` is `false`.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(payload), .bytes(signature)], tag: Self.tag, tagged: tagged)
  }

  /// Encodes the message as CBOR.
  ///
  /// - Parameter tagged: Whether to start the encoding with tag 18.
  /// - Returns: The message encoded as CBOR, with tag 18 unless `tagged` is `false`.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// Builds the `Sig_structure` bytes.
  ///
  /// The payload is the one in the message, or `detachedPayload` when the message has none.
  ///
  /// - Parameters:
  ///   - externalAAD: The externally supplied data the signature covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  /// - Returns: The `Sig_structure` bytes.
  /// - Throws: ``COSEError/invalidFormat(_:)`` when the payload is detached and `detachedPayload` is `nil`, or when both are present.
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
  ///   - verifier: The public key, which gets the message's `alg`.
  ///   - externalAAD: The externally supplied data the signature covers; empty by default.
  ///   - detachedPayload: The payload when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the verifier runs.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Throws: ``COSEError/criticalHeaderNotUnderstood(_:)`` first, then ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg` or a payload as ``toBeSigned(externalAAD:detachedPayload:)`` refuses, and ``COSEError/unsupportedAlgorithm(_:)`` from the verifier for an `alg` its key cannot use.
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

  /// Signs `payload`.
  ///
  /// `alg` is added to the protected header unless it is already there; one in `unprotected` is refused unless `requireProtectedAlgorithm` is `false`.
  ///
  /// - Parameters:
  ///   - payload: The payload to sign.
  ///   - protected: The protected header, before `alg` is added.
  ///   - unprotected: The unprotected header.
  ///   - externalAAD: The externally supplied data the signature covers; empty by default.
  ///   - detach: Whether to leave `payload` out of the message.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  ///   - signer: The key that signs; its ``COSESigner/algorithm`` goes into `alg`.
  /// - Returns: The signed message.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for an `alg` that is not the signer's, or headers that ``COSEHeaders/init(protected:unprotected:)`` refuses, and whatever the signer throws: ``COSEError/invalidKey(_:)`` for the swift-crypto signers.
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
