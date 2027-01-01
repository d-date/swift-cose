import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The X.509 header parameters of RFC 9360.
///
/// Certificates are DER bytes; this package does not parse them, build paths or validate them (RFC 5280), and the contents of every parameter are untrusted input.
extension COSELabel {
  /// An unordered bag of certificates.
  public static let x5bag: COSELabel = 32
  /// An ordered chain of certificates, end-entity certificate first.
  public static let x5chain: COSELabel = 33
  /// The hash of the end-entity certificate.
  public static let x5t: COSELabel = 34
  /// A URI of the certificate or chain.
  public static let x5u: COSELabel = 35
}

/// `COSE_CertHash`: `[hashAlg, hashValue]` (RFC 9360 §2).
public struct COSECertHash: Hashable, Sendable {
  /// `hashAlg`, an RFC 9054 hash algorithm such as ``COSEAlgorithm/sha256``.
  public let algorithm: COSEAlgorithm
  /// `hashValue`, the digest of the DER certificate.
  public let value: Data

  /// A hash as given; neither the algorithm nor the length is checked.
  ///
  /// - Parameters:
  ///   - algorithm: The `hashAlg`.
  ///   - value: The `hashValue`.
  public init(algorithm: COSEAlgorithm, value: Data) {
    self.algorithm = algorithm
    self.value = value
  }

  /// The hash of `certificate` under an RFC 9054 `algorithm`.
  ///
  /// - Parameters:
  ///   - algorithm: The RFC 9054 hash algorithm.
  ///   - certificate: The DER certificate to hash.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` when `algorithm` is not an RFC 9054 hash.
  public init(algorithm: COSEAlgorithm, certificate: Data) throws(COSEError) {
    self.init(algorithm: algorithm, value: try algorithm.digest(of: certificate))
  }

  /// Reads `[hashAlg, hashValue]`.
  ///
  /// The algorithm is not checked until ``matches(certificate:)``.
  ///
  /// - Parameter value: The CBOR array `[hashAlg, hashValue]`.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for anything but a two-element array of an integer or text algorithm and a byte string.
  public init(_ value: CBORValue) throws(COSEError) {
    guard let array = value.arrayValue, array.count == 2 else {
      throw .invalidFormat("x5t must be an array of two elements")
    }
    guard let algorithm = COSEAlgorithm(cbor: array[0]) else {
      throw .invalidFormat("The x5t hash algorithm must be an integer or a text string")
    }
    guard let hash = array[1].bytesValue else {
      throw .invalidFormat("The x5t hash value must be a byte string")
    }
    self.init(algorithm: algorithm, value: hash)
  }

  /// `[hashAlg, hashValue]`, the value of an `x5t` header.
  public var cborValue: CBORValue { .array([algorithm.cborValue, .bytes(value)]) }

  /// Whether the DER `certificate` hashes to ``value``.
  ///
  /// A Filter Only algorithm (``COSEAlgorithm/isFilterOnly``) can narrow candidates, but a match does not identify a certificate on its own.
  ///
  /// - Parameter certificate: The DER certificate.
  /// - Returns: Whether `certificate` hashes to ``value``.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` when ``algorithm`` is not an RFC 9054 hash.
  public func matches(certificate: Data) throws(COSEError) -> Bool {
    try algorithm.digest(of: certificate) == value
  }
}

extension COSEHeaders {
  /// The value of `x5bag` or `x5chain`: one certificate as a byte string, two or more as an array of byte strings (RFC 9360 §2).
  ///
  /// - Parameter certificates: The DER certificates.
  /// - Returns: The `x5bag` or `x5chain` value.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for no certificates or an empty one.
  public static func certificatesValue(_ certificates: [Data]) throws(COSEError) -> CBORValue {
    guard let first = certificates.first else { throw .invalidFormat("A certificate parameter needs at least one certificate") }
    guard !certificates.contains(where: \.isEmpty) else { throw .invalidFormat("A certificate must not be empty") }
    return certificates.count == 1 ? .bytes(first) : .array(certificates.map { .bytes($0) })
  }

  /// The DER certificates of `x5bag`, in the order sent (the bag is unordered).
  ///
  /// See ``x5chain(requireProtected:)`` for the rules.
  ///
  /// - Parameter requireProtected: As in ``x5chain(requireProtected:)``.
  /// - Returns: The certificates; `nil` without the parameter.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for each refusal that ``x5chain(requireProtected:)`` describes.
  public func x5bag(requireProtected: Bool = false) throws(COSEError) -> [Data]? {
    try certificates(.x5bag, requireProtected: requireProtected)
  }

  /// The DER certificates of `x5chain`, end-entity certificate first.
  ///
  /// A byte string, an array of byte strings and a one-element array are accepted; an empty array, a non-byte-string element or an empty certificate is refused. The parameter may sit in either bucket, but RFC 9360 requires the end-entity certificate to be integrity protected by COSE.
  ///
  /// - Parameter requireProtected: Refuses the unprotected bucket, for a caller that has no `x5t` in the protected bucket or `external_aad` covering it.
  /// - Returns: The certificates; `nil` without the parameter.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for each refusal.
  public func x5chain(requireProtected: Bool = false) throws(COSEError) -> [Data]? {
    try certificates(.x5chain, requireProtected: requireProtected)
  }

  /// The `x5t` thumbprint of the end-entity certificate.
  ///
  /// - Parameter requireProtected: As in ``x5chain(requireProtected:)``.
  /// - Returns: The thumbprint; `nil` without the parameter.
  /// - Throws: ``COSEError/invalidFormat(_:)`` as ``COSECertHash/init(_:)`` does, or for an unprotected `x5t` when `requireProtected` is set.
  public func x5t(requireProtected: Bool = false) throws(COSEError) -> COSECertHash? {
    guard let value = try value(.x5t, requireProtected: requireProtected) else { return nil }
    return try COSECertHash(value)
  }

  /// The `x5u` URI, carried as written and never fetched.
  ///
  /// A protected `x5u` covers the URI only, so the certificates it returns still need a protected `x5t` or `external_aad` that covers them.
  ///
  /// - Parameter requireProtected: As in ``x5chain(requireProtected:)``.
  /// - Returns: The URI; `nil` without the parameter.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for a value that is not a text string, or for an unprotected `x5u` when `requireProtected` is set.
  public func x5u(requireProtected: Bool = false) throws(COSEError) -> String? {
    guard let value = try value(.x5u, requireProtected: requireProtected) else { return nil }
    guard let uri = value.textValue else { throw .invalidFormat("x5u must be a text string") }
    return uri
  }

  private func certificates(_ label: COSELabel, requireProtected: Bool) throws(COSEError) -> [Data]? {
    guard let value = try value(label, requireProtected: requireProtected) else { return nil }
    let certificates: [Data]
    if let bytes = value.bytesValue {
      certificates = [bytes]
    } else if let array = value.arrayValue, !array.isEmpty {
      certificates = try array.map { (element) throws(COSEError) in
        guard let bytes = element.bytesValue else { throw .invalidFormat("\(label) must hold byte strings") }
        return bytes
      }
    } else {
      throw .invalidFormat("\(label) must be a byte string or a non-empty array of byte strings")
    }
    guard !certificates.contains(where: \.isEmpty) else { throw .invalidFormat("A certificate in \(label) is empty") }
    return certificates
  }

  private func value(_ label: COSELabel, requireProtected: Bool) throws(COSEError) -> CBORValue? {
    if let value = protected[label.cborValue] { return value }
    guard let value = unprotected[label.cborValue] else { return nil }
    if requireProtected { throw .invalidFormat("\(label) must be in the protected header") }
    return value
  }
}
