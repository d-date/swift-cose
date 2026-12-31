import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Encrypt0 (RFC 9052 §5.2), `[protected, unprotected, ciphertext]`.
/// The structure only: this package implements no content encryption.
public struct COSEEncrypt0: Hashable, Sendable {
  public static let tag: UInt64 = 16

  public let headers: COSEHeaders
  /// `nil` for a detached ciphertext.
  public let ciphertext: Data?

  public init(headers: COSEHeaders, ciphertext: Data?) {
    self.headers = headers
    self.ciphertext = ciphertext
  }

  /// Reads the array, with or without tag 16.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Encrypt0", counts: 3...3)
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(ciphertext)], tag: Self.tag, tagged: tagged)
  }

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
  public static let tag: UInt64 = 96

  public let headers: COSEHeaders
  /// `nil` for a detached ciphertext.
  public let ciphertext: Data?
  public let recipients: [COSERecipient]

  /// Throws if `recipients` is empty.
  public init(headers: COSEHeaders, ciphertext: Data?, recipients: [COSERecipient]) throws(COSEError) {
    guard !recipients.isEmpty else { throw .invalidFormat("A COSE_Encrypt needs at least one recipient") }
    self.headers = headers
    self.ciphertext = ciphertext
    self.recipients = recipients
  }

  /// Reads the array, with or without tag 96.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Encrypt", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
    recipients = try COSERecipient.list(array[3], options: options)
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(ciphertext), .array(recipients.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  public func additionalAuthenticatedData(externalAAD: Data = Data()) -> Data {
    COSEStructure.encryption(context: .encrypt, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
  }
}
