import CBOR

/// An integer or text value from an IANA COSE registry.
///
/// The registries are open, so these types are structs and anyone can mint a value: nothing here is a closed enum. Minor releases add registered values as statics, so a package that adds its own publicly should give them a prefix, or keep them internal.
public protocol COSEIdentifier: Hashable, Sendable, ExpressibleByIntegerLiteral, ExpressibleByStringLiteral, CustomStringConvertible {
  /// The identifier as a CBOR integer or text string.
  var cborValue: CBORValue { get }
  /// Use ``init(cbor:)`` for untrusted input.
  ///
  /// - Parameter value: The CBOR value, which must be an integer or a text string.
  init(uncheckedCBORValue value: CBORValue)
}

extension COSEIdentifier {
  /// The integer identifier `value`.
  ///
  /// - Parameter value: The integer.
  public init(_ value: Int64) {
    self.init(uncheckedCBORValue: CBORValue(value))
  }

  /// The text identifier `value`.
  ///
  /// - Parameter value: The text.
  public init(_ value: String) {
    self.init(uncheckedCBORValue: .text(value))
  }

  /// `nil` unless `value` is an integer that fits `Int64` or a text string.
  ///
  /// - Parameter value: The CBOR value to read.
  public init?(cbor value: CBORValue) {
    switch value {
    case .text: break
    default: guard value.int64Value != nil else { return nil }
    }
    self.init(uncheckedCBORValue: value)
  }

  /// The integer identifier written as a literal, as in `let es256: COSEAlgorithm = -7`.
  ///
  /// - Parameter value: The literal's value.
  public init(integerLiteral value: Int64) {
    self.init(value)
  }

  /// The text identifier written as a literal.
  ///
  /// - Parameter value: The literal's value.
  public init(stringLiteral value: String) {
    self.init(value)
  }

  /// The integer value; `nil` for a text identifier or an integer outside `Int64`.
  public var int64Value: Int64? { cborValue.int64Value }
  /// The text value; `nil` for an integer identifier.
  public var textValue: String? { cborValue.textValue }

  /// The integer in decimal, or the text in double quotes.
  public var description: String {
    switch cborValue {
    case .text(let text): "\"\(text)\""
    default: int64Value.map { String($0) } ?? "\(cborValue)"
    }
  }
}
