import CBOR

/// An integer or text value from an IANA COSE registry. The registries are
/// open, so these types are structs and anyone can mint a value: nothing here
/// is a closed enum.
public protocol COSEIdentifier: Hashable, Sendable, ExpressibleByIntegerLiteral, ExpressibleByStringLiteral, CustomStringConvertible {
  var cborValue: CBORValue { get }
  /// `value` must be an integer or a text string; use ``init(cbor:)`` for untrusted input.
  init(uncheckedCBORValue value: CBORValue)
}

extension COSEIdentifier {
  public init(_ value: Int64) {
    self.init(uncheckedCBORValue: CBORValue(value))
  }

  public init(_ value: String) {
    self.init(uncheckedCBORValue: .text(value))
  }

  /// `nil` unless `value` is an integer that fits `Int64` or a text string.
  public init?(cbor value: CBORValue) {
    switch value {
    case .text: break
    default: guard value.int64Value != nil else { return nil }
    }
    self.init(uncheckedCBORValue: value)
  }

  public init(integerLiteral value: Int64) {
    self.init(value)
  }

  public init(stringLiteral value: String) {
    self.init(value)
  }

  public var int64Value: Int64? { cborValue.int64Value }
  public var textValue: String? { cborValue.textValue }

  public var description: String {
    switch cborValue {
    case .text(let text): "\"\(text)\""
    default: int64Value.map { String($0) } ?? "\(cborValue)"
    }
  }
}
