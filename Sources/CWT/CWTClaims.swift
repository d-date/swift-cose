import CBOR
import COSE

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// NumericDate (RFC 8392 §2): seconds since 1970-01-01T00:00:00Z, as an integer
/// or a floating-point number. The form read is the form written back.
public enum CWTNumericDate: Hashable, Sendable {
  case integer(Int64)
  case fractional(Double)

  public var secondsSinceEpoch: Double {
    switch self {
    case .integer(let seconds): Double(seconds)
    case .fractional(let seconds): seconds
    }
  }

  public var date: Date { Date(timeIntervalSince1970: secondsSinceEpoch) }

  /// An integer when `date` is a whole number of seconds, a floating-point number otherwise.
  public init(_ date: Date) {
    let seconds = date.timeIntervalSince1970
    if let whole = Int64(exactly: seconds) {
      self = .integer(whole)
    } else {
      self = .fractional(seconds)
    }
  }

  /// `nil` unless `value` is an integer or a finite floating-point number.
  init?(cbor value: CBORValue) {
    if let seconds = value.int64Value {
      self = .integer(seconds)
      return
    }
    let seconds: Double
    switch value {
    case .float(let number): seconds = Double(number)
    case .double(let number): seconds = number
    default: return nil
    }
    guard seconds.isFinite else { return nil }
    self = .fractional(seconds)
  }

  var cborValue: CBORValue {
    switch self {
    case .integer(let seconds): CBORValue(seconds)
    case .fractional(let seconds): .double(seconds)
    }
  }
}

/// A CWT Claims Set (RFC 8392 §3, §4): a CBOR map with integer or text keys.
///
/// The registered claims are typed and checked when the set is read or built.
/// Every other claim stays in the map as it came, so it survives a round trip.
public struct CWTClaims: Hashable, Sendable {
  public private(set) var map: CBORMap

  public init() {
    map = CBORMap()
  }

  public init(_ value: CBORValue) throws(CWTError) {
    guard let map = value.mapValue else { throw .invalidFormat("The Claims Set must be a CBOR map") }
    for entry in map {
      guard COSELabel(cbor: entry.key) != nil else { throw .invalidFormat("Claim keys must be integers or text strings") }
      try Self.validate(entry.key, entry.value)
    }
    self.map = map
  }

  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(CWTError) {
    do {
      try self.init(try CBORValue(decoding: data, options: options))
    } catch let error as CWTError {
      throw error
    } catch {
      throw .invalidFormat("CBOR: \(error)")
    }
  }

  public var cborValue: CBORValue { .map(map) }
  public var encoded: Data { cborValue.encoded }

  public var issuer: String? {
    get { map[1]?.textValue }
    set { replace(1, newValue.map { .text($0) }) }
  }

  public var subject: String? {
    get { map[2]?.textValue }
    set { replace(2, newValue.map { .text($0) }) }
  }

  /// The audience as a list, whether it was written as one string or an array.
  /// Setting one audience writes a string, several write an array, and an empty list
  /// removes the claim as `nil` does, which leaves the token valid for any audience: check a
  /// computed list for emptiness before assigning it. An empty `aud` array is refused when read.
  public var audience: [String]? {
    get {
      switch map[3] {
      case .text(let audience)?: [audience]
      case .array(let audiences)?: audiences.compactMap(\.textValue)
      default: nil
      }
    }
    set {
      guard let audience = newValue, !audience.isEmpty else { return replace(3, nil) }
      replace(3, audience.count == 1 ? .text(audience[0]) : .array(audience.map { .text($0) }))
    }
  }

  public var expirationTime: CWTNumericDate? {
    get { map[4].flatMap { CWTNumericDate(cbor: $0) } }
    set { replace(4, newValue?.cborValue) }
  }

  public var notBefore: CWTNumericDate? {
    get { map[5].flatMap { CWTNumericDate(cbor: $0) } }
    set { replace(5, newValue?.cborValue) }
  }

  public var issuedAt: CWTNumericDate? {
    get { map[6].flatMap { CWTNumericDate(cbor: $0) } }
    set { replace(6, newValue?.cborValue) }
  }

  public var cwtID: Data? {
    get { map[7]?.bytesValue }
    set { replace(7, newValue.map { .bytes($0) }) }
  }

  /// Any claim, registered or not.
  public subscript(label: COSELabel) -> CBORValue? {
    map[label.cborValue]
  }

  /// Sets or, with `nil`, removes a claim. A registered claim must have the type RFC 8392 §4 gives it.
  public mutating func set(_ value: CBORValue?, for label: COSELabel) throws(CWTError) {
    if let value { try Self.validate(label.cborValue, value) }
    replace(label.cborValue, value)
  }

  /// Checks `exp` and `nbf` against `now`, allowing `leeway` seconds of clock difference
  /// either way. The token is expired from `exp` on. An `exp`, `nbf` or `iat`, `now` or
  /// `leeway` that is not a finite number, and a negative `leeway`, fail the check; `iat`
  /// is not compared with `now`.
  public func validateTime(at now: Date, leeway: TimeInterval = 0) throws(CWTError) {
    let seconds = now.timeIntervalSince1970
    guard seconds.isFinite else { throw .invalidFormat("The time to check against is not finite") }
    guard leeway.isFinite, leeway >= 0 else { throw .invalidFormat("The leeway must be finite and not negative") }
    let slack = leeway
    if let raw = map[6], CWTNumericDate(cbor: raw) == nil { throw .invalidFormat("iat is not a finite NumericDate") }
    if let raw = map[4] {
      guard let expiration = CWTNumericDate(cbor: raw), seconds < expiration.secondsSinceEpoch + slack else { throw .expired }
    }
    if let raw = map[5] {
      guard let notBefore = CWTNumericDate(cbor: raw), seconds + slack >= notBefore.secondsSinceEpoch else { throw .notYetValid }
    }
  }

  private mutating func replace(_ key: CBORValue, _ value: CBORValue?) {
    var entries = map.entries.filter { $0.key != key }.map { ($0.key, $0.value) }
    if let value {
      if let position = map.entries.firstIndex(where: { $0.key == key }) {
        entries.insert((key, value), at: position)
      } else {
        entries.append((key, value))
      }
    }
    map = try! CBORMap(entries)
  }

  private static func validate(_ key: CBORValue, _ value: CBORValue) throws(CWTError) {
    guard let number = key.int64Value else { return }
    let valid =
      switch number {
      case 1, 2: value.textValue != nil
      case 3: value.textValue != nil || (value.arrayValue.map { !$0.isEmpty && $0.allSatisfy { $0.textValue != nil } } ?? false)
      case 4, 5, 6: CWTNumericDate(cbor: value) != nil
      case 7: value.bytesValue != nil
      default: true
      }
    guard valid else { throw .invalidFormat("Claim \(number) has the wrong type") }
  }
}
