import CBOR
import COSE

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// NumericDate (RFC 8392 §2): seconds since 1970-01-01T00:00:00Z, as an integer or a floating-point number.
///
/// The form read is the form written back.
public enum CWTNumericDate: Hashable, Sendable {
  /// Whole seconds, written as a CBOR integer.
  case integer(Int64)
  /// Seconds as a floating-point number, written as a double-precision float.
  case fractional(Double)

  /// The seconds as a `Double`; an integer beyond 2^53 loses precision.
  public var secondsSinceEpoch: Double {
    switch self {
    case .integer(let seconds): Double(seconds)
    case .fractional(let seconds): seconds
    }
  }

  /// The time as a `Date`.
  public var date: Date { Date(timeIntervalSince1970: secondsSinceEpoch) }

  /// An integer when `date` is a whole number of seconds, a floating-point number otherwise.
  ///
  /// - Parameter date: The time to represent.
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
/// The registered claims are typed and checked when the set is read or built. Every other claim stays in the map as it came, so it survives a round trip.
public struct CWTClaims: Hashable, Sendable {
  /// Every claim, in the order read or set.
  ///
  /// It changes only through the typed properties and ``set(_:for:)``.
  public private(set) var map: CBORMap

  /// An empty Claims Set.
  public init() {
    map = CBORMap()
  }

  /// Reads a Claims Set.
  ///
  /// - Parameter value: The CBOR value to read.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for a non-map, a key that is not an integer or a text string, or a registered claim (RFC 8392 §3.1) of the wrong type: `iss` and `sub` text, `aud` text or a non-empty array of text, `exp`, `nbf` and `iat` a finite NumericDate, `cti` bytes.
  public init(_ value: CBORValue) throws(CWTError) {
    guard let map = value.mapValue else { throw .invalidFormat("The Claims Set must be a CBOR map") }
    for entry in map {
      guard COSELabel(cbor: entry.key) != nil else { throw .invalidFormat("Claim keys must be integers or text strings") }
      try Self.validate(entry.key, entry.value)
    }
    self.map = map
  }

  /// Decodes `data` and reads it as ``init(_:)`` does.
  ///
  /// - Parameters:
  ///   - data: The encoded Claims Set.
  ///   - options: The options for decoding `data`.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(CWTError) {
    do {
      try self.init(try CBORValue(decoding: data, options: options))
    } catch let error as CWTError {
      throw error
    } catch {
      throw .invalidFormat("CBOR: \(error)")
    }
  }

  /// The Claims Set as a CBOR map.
  public var cborValue: CBORValue { .map(map) }
  /// The Claims Set encoded as CBOR, its claims in map order.
  public var encoded: Data { cborValue.encoded }

  /// `iss` (1).
  ///
  /// Setting `nil` removes the claim.
  public var issuer: String? {
    get { map[1]?.textValue }
    set { replace(1, newValue.map { .text($0) }) }
  }

  /// `sub` (2).
  ///
  /// Setting `nil` removes the claim.
  public var subject: String? {
    get { map[2]?.textValue }
    set { replace(2, newValue.map { .text($0) }) }
  }

  /// The audience as a list, whether it was written as one string or an array.
  ///
  /// Setting one audience writes a string, several write an array, and an empty list removes the claim as `nil` does. RFC 7519 §4.1.3 lets any recipient accept a token without `aud`, though ``validateAudience(_:)`` refuses one, so check a computed list for emptiness before assigning it. An empty `aud` array is refused when read.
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

  /// `exp` (4), the time from which the token is expired.
  ///
  /// Setting `nil` removes the claim. Setting a date that is not finite stops the program, since a NumericDate is finite (RFC 8392 §2); ``set(_:for:)`` refuses one with an error instead.
  public var expirationTime: CWTNumericDate? {
    get { map[4].flatMap { CWTNumericDate(cbor: $0) } }
    set {
      precondition(newValue?.secondsSinceEpoch.isFinite ?? true, "exp must be a finite NumericDate")
      replace(4, newValue?.cborValue)
    }
  }

  /// `nbf` (5), the time before which the token is not valid.
  ///
  /// Setting `nil` removes the claim. Setting a date that is not finite stops the program, since a NumericDate is finite (RFC 8392 §2); ``set(_:for:)`` refuses one with an error instead.
  public var notBefore: CWTNumericDate? {
    get { map[5].flatMap { CWTNumericDate(cbor: $0) } }
    set {
      precondition(newValue?.secondsSinceEpoch.isFinite ?? true, "nbf must be a finite NumericDate")
      replace(5, newValue?.cborValue)
    }
  }

  /// `iat` (6), the time the token was issued.
  ///
  /// Setting `nil` removes the claim. Setting a date that is not finite stops the program, since a NumericDate is finite (RFC 8392 §2); ``set(_:for:)`` refuses one with an error instead.
  public var issuedAt: CWTNumericDate? {
    get { map[6].flatMap { CWTNumericDate(cbor: $0) } }
    set {
      precondition(newValue?.secondsSinceEpoch.isFinite ?? true, "iat must be a finite NumericDate")
      replace(6, newValue?.cborValue)
    }
  }

  /// `cti` (7), the token's unique identifier.
  ///
  /// Setting `nil` removes the claim.
  public var cwtID: Data? {
    get { map[7]?.bytesValue }
    set { replace(7, newValue.map { .bytes($0) }) }
  }

  /// Any claim, registered or not.
  ///
  /// - Parameter label: The claim's key.
  /// - Returns: The claim's value, or `nil` when the set has no such claim.
  public subscript(label: COSELabel) -> CBORValue? {
    map[label.cborValue]
  }

  /// Sets or, with `nil`, removes a claim.
  ///
  /// A registered claim must have the type RFC 8392 §4 gives it.
  ///
  /// - Parameters:
  ///   - value: The claim's value, or `nil` to remove the claim.
  ///   - label: The claim's key.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for a registered claim of the wrong type.
  public mutating func set(_ value: CBORValue?, for label: COSELabel) throws(CWTError) {
    if let value { try Self.validate(label.cborValue, value) }
    replace(label.cborValue, value)
  }

  /// Checks `exp` and `nbf` against `now`, allowing `leeway` seconds of clock difference either way.
  ///
  /// The token is expired from `exp` on. An `exp`, `nbf` or `iat`, `now` or `leeway` that is not a finite number, and a negative `leeway`, fail the check; `iat` is not compared with `now`.
  ///
  /// - Parameters:
  ///   - now: The time to check against.
  ///   - leeway: The seconds of clock difference allowed either way.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for a `now`, `leeway` or `iat` that is not finite, or a negative `leeway`; ``CWTError/expired`` when `exp` fails the check; ``CWTError/notYetValid`` when `nbf` fails it.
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

  /// Checks that `iss` is `issuer`.
  ///
  /// The two are compared as UTF-8 bytes, so case counts and no Unicode or URI normalisation is applied (RFC 7519 §2, StringOrURI). A missing `iss` fails.
  ///
  /// This reads the claims only: run it on claims whose signature, MAC or decryption has been checked, or use ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``.
  ///
  /// - Parameter issuer: The issuer that `iss` must be.
  /// - Throws: ``CWTError/issuerMismatch``.
  public func validateIssuer(_ issuer: String) throws(CWTError) {
    guard map[1] == .text(issuer) else { throw .issuerMismatch }
  }

  /// Checks that `aud` is `audience`, or an array that holds it at any position, compared as ``validateIssuer(_:)`` compares.
  ///
  /// A missing `aud` fails.
  ///
  /// This reads the claims only: run it on claims whose signature, MAC or decryption has been checked, or use ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``.
  ///
  /// - Parameter audience: The audience that `aud` must be or hold.
  /// - Throws: ``CWTError/audienceMismatch``.
  public func validateAudience(_ audience: String) throws(CWTError) {
    let expected = CBORValue.text(audience)
    guard map[3] == expected || map[3]?.arrayValue?.contains(expected) == true else { throw .audienceMismatch }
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
