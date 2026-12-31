import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Encrypt0 (RFC 9052 §5.2), `[protected, unprotected, ciphertext]`.
/// The structure only: this package implements no content encryption.
public struct COSEEncrypt0: Hashable, Sendable {
  /// The CBOR tag of COSE_Encrypt0 (RFC 9052 §2).
  public static let tag: UInt64 = 16

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached ciphertext.
  public let ciphertext: Data?

  /// A message from its parts, as they are.
  public init(headers: COSEHeaders, ciphertext: Data?) {
    self.headers = headers
    self.ciphertext = ciphertext
  }

  /// Reads the array, with or without tag 16.
  ///
  /// Throws ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, or
  /// headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Encrypt0", counts: 3...3)
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does. Malformed CBOR throws
  /// ``COSEError/invalidFormat(_:)``.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR, wrapped in tag 16 unless `tagged` is `false`.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(ciphertext)], tag: Self.tag, tagged: tagged)
  }

  /// The message encoded as CBOR, with tag 16 unless `tagged` is `false`.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Enc_structure` bytes that an AEAD algorithm takes as additional authenticated data.
  public func additionalAuthenticatedData(externalAAD: Data = Data()) -> Data {
    COSEStructure.encryption(context: .encrypt0, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
  }
}

/// COSE_Encrypt (RFC 9052 §5.1), `[protected, unprotected, ciphertext, [+ COSE_recipient]]`.
/// The structure only.
public struct COSEEncrypt: Hashable, Sendable {
  /// The CBOR tag of COSE_Encrypt (RFC 9052 §2).
  public static let tag: UInt64 = 96

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached ciphertext.
  public let ciphertext: Data?
  /// The recipients, at least one.
  public let recipients: [COSERecipient]

  /// A message from its parts, as they are. Throws ``COSEError/invalidFormat(_:)`` if `recipients`
  /// is empty.
  public init(headers: COSEHeaders, ciphertext: Data?, recipients: [COSERecipient]) throws(COSEError) {
    guard !recipients.isEmpty else { throw .invalidFormat("A COSE_Encrypt needs at least one recipient") }
    self.headers = headers
    self.ciphertext = ciphertext
    self.recipients = recipients
  }

  /// Reads the array, with or without tag 96.
  ///
  /// Throws ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, no
  /// recipients, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Encrypt", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
    recipients = try COSERecipient.list(array[3], options: options)
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does. Malformed CBOR throws
  /// ``COSEError/invalidFormat(_:)``.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR, wrapped in tag 96 unless `tagged` is `false`.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(ciphertext), .array(recipients.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  /// The message encoded as CBOR, with tag 96 unless `tagged` is `false`.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Enc_structure` bytes that an AEAD algorithm takes as additional authenticated data.
  public func additionalAuthenticatedData(externalAAD: Data = Data()) -> Data {
    COSEStructure.encryption(context: .encrypt, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
  }
}
