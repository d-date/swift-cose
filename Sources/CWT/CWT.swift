import CBOR
import COSE

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// A CBOR Web Token (RFC 8392): a COSE message whose payload is a Claims Set,
/// or another COSE message when CWTs are nested.
public enum CWT: Hashable, Sendable {
  /// The CWT tag (RFC 8392 §6). When present it prefixes a tagged COSE message.
  public static let tag: UInt64 = 61

  case sign1(COSESign1)
  case sign(COSESign)
  case mac0(COSEMac0)
  case mac(COSEMac)
  case encrypt0(COSEEncrypt0)
  case encrypt(COSEEncrypt)

  public enum Kind: Hashable, Sendable, CaseIterable {
    case sign1, sign, mac0, mac, encrypt0, encrypt

    public var tag: UInt64 {
      switch self {
      case .sign1: COSESign1.tag
      case .sign: COSESign.tag
      case .mac0: COSEMac0.tag
      case .mac: COSEMac.tag
      case .encrypt0: COSEEncrypt0.tag
      case .encrypt: COSEEncrypt.tag
      }
    }

    init?(tag: UInt64) {
      guard let kind = Self.allCases.first(where: { $0.tag == tag }) else { return nil }
      self = kind
    }
  }

  public var kind: Kind {
    switch self {
    case .sign1: .sign1
    case .sign: .sign
    case .mac0: .mac0
    case .mac: .mac
    case .encrypt0: .encrypt0
    case .encrypt: .encrypt
    }
  }

  /// Reads a CWT, with or without tag 61.
  ///
  /// The COSE tag tells the message type; without one, `kind` must say (RFC 8392 §7.2, step 3).
  /// Tag 61 must be followed by a COSE tag, and one COSE tag that disagrees with `kind` is refused.
  public init(_ value: CBORValue, kind: Kind? = nil, options: CBORDecodingOptions = CBORDecodingOptions()) throws(CWTError) {
    var inner = value
    if case .tagged(Self.tag, let content) = value {
      guard case .tagged(let found, _) = content, Kind(tag: found) != nil else {
        throw .invalidFormat("The CWT tag must be followed by a COSE tag")
      }
      inner = content
    }
    let resolved: Kind
    if case .tagged(let found, _) = inner {
      guard let known = Kind(tag: found) else { throw .invalidFormat("Tag \(found) is not a COSE message tag") }
      guard kind == nil || kind == known else { throw .invalidFormat("The COSE tag is \(known), not \(kind!)") }
      resolved = known
    } else {
      guard let kind else { throw .invalidFormat("An untagged CWT needs the message kind") }
      resolved = kind
    }
    do {
      switch resolved {
      case .sign1: self = .sign1(try COSESign1(inner, options: options))
      case .sign: self = .sign(try COSESign(inner, options: options))
      case .mac0: self = .mac0(try COSEMac0(inner, options: options))
      case .mac: self = .mac(try COSEMac(inner, options: options))
      case .encrypt0: self = .encrypt0(try COSEEncrypt0(inner, options: options))
      case .encrypt: self = .encrypt(try COSEEncrypt(inner, options: options))
      }
    } catch {
      throw .cose(error)
    }
  }

  public init(decoding data: Data, kind: Kind? = nil, options: CBORDecodingOptions = CBORDecodingOptions()) throws(CWTError) {
    let value: CBORValue
    do {
      value = try CBORValue(decoding: data, options: options)
    } catch {
      throw .invalidFormat("CBOR: \(error)")
    }
    try self.init(value, kind: kind, options: options)
  }

  /// With `cwtTagged` the COSE message is wrapped in tag 61; with `coseTagged` it carries its own tag.
  /// Tag 61 must be followed by a COSE tag when read back, so `cwtTagged` writes the COSE tag too.
  public func cborValue(cwtTagged: Bool = false, coseTagged: Bool = true) -> CBORValue {
    let coseTagged = coseTagged || cwtTagged
    let message: CBORValue =
      switch self {
      case .sign1(let message): message.cborValue(tagged: coseTagged)
      case .sign(let message): message.cborValue(tagged: coseTagged)
      case .mac0(let message): message.cborValue(tagged: coseTagged)
      case .mac(let message): message.cborValue(tagged: coseTagged)
      case .encrypt0(let message): message.cborValue(tagged: coseTagged)
      case .encrypt(let message): message.cborValue(tagged: coseTagged)
      }
    return cwtTagged ? .tagged(Self.tag, message) : message
  }

  public func encoded(cwtTagged: Bool = false, coseTagged: Bool = true) -> Data {
    cborValue(cwtTagged: cwtTagged, coseTagged: coseTagged).encoded
  }

  public var headers: COSEHeaders {
    switch self {
    case .sign1(let message): message.headers
    case .sign(let message): message.headers
    case .mac0(let message): message.headers
    case .mac(let message): message.headers
    case .encrypt0(let message): message.headers
    case .encrypt(let message): message.headers
    }
  }

  /// The payload of a signed or MACed message; `nil` when it is detached, and for encrypted messages.
  public var payload: Data? {
    switch self {
    case .sign1(let message): message.payload
    case .sign(let message): message.payload
    case .mac0(let message): message.payload
    case .mac(let message): message.payload
    case .encrypt0, .encrypt: nil
    }
  }

  /// Whether `cty` says the content is a CWT (`application/cwt`, or CoAP content format 61).
  /// Nesting is recognised by the content's own tag; this only reports what the sender declared.
  public var declaresCWTContentType: Bool {
    switch headers[.contentType] {
    case .text("application/cwt")?: true
    case .unsigned(61)?: true
    default: false
    }
  }

  /// The key material that checks the message.
  ///
  /// A minor release may add cases, so a `switch` over this type outside the package needs
  /// an `@unknown default`.
  @nonexhaustive
  public enum Verifier: Sendable {
    /// For COSE_Sign1 and COSE_Sign.
    case signature(any COSEVerifier)
    /// For COSE_Mac0 and COSE_Mac, with a key the caller already holds.
    case authentication(any COSEAuthenticator)
  }

  public struct VerificationOptions: Sendable {
    public var externalAAD: Data
    public var detachedPayload: Data?
    public var requireProtectedAlgorithm: Bool
    /// The algorithms the message's `alg` may name; `nil` takes any the key accepts, except that
    /// a MAC with HMAC 256/64 needs it named here or a ``COSEKey`` authenticator whose `alg` is
    /// HMAC 256/64.
    public var allowedAlgorithms: Set<COSEAlgorithm>?
    public var understoodCriticalLabels: Set<COSELabel>
    /// Which signature of a COSE_Sign the verifier checks.
    public var signatureIndex: Int
    /// How the payload, and a nested CWT in it, are decoded.
    public var decodingOptions: CBORDecodingOptions

    public init(
      externalAAD: Data = Data(),
      detachedPayload: Data? = nil,
      requireProtectedAlgorithm: Bool = true,
      allowedAlgorithms: Set<COSEAlgorithm>? = nil,
      understoodCriticalLabels: Set<COSELabel> = [],
      signatureIndex: Int = 0,
      decodingOptions: CBORDecodingOptions = CBORDecodingOptions()
    ) {
      self.externalAAD = externalAAD
      self.detachedPayload = detachedPayload
      self.requireProtectedAlgorithm = requireProtectedAlgorithm
      self.allowedAlgorithms = allowedAlgorithms
      self.understoodCriticalLabels = understoodCriticalLabels
      self.signatureIndex = signatureIndex
      self.decodingOptions = decodingOptions
    }
  }

  /// Runs the COSE check and reads what the message carries (RFC 8392 §7.2, steps 4 to 7).
  /// A nested CWT comes back as ``CWTContent/nested(_:)`` for the caller to check with its own key.
  /// An encrypted message is refused: decrypt it, then read the plaintext with ``CWTContent/init(plaintext:)``.
  public func verifiedContent(using verifier: Verifier, options: VerificationOptions = VerificationOptions()) throws(CWTError) -> CWTContent {
    let carried: Data?
    do {
      switch (self, verifier) {
      case (.sign1(let message), .signature(let verifier)):
        try message.verify(
          using: verifier,
          externalAAD: options.externalAAD,
          detachedPayload: options.detachedPayload,
          requireProtectedAlgorithm: options.requireProtectedAlgorithm,
          allowedAlgorithms: options.allowedAlgorithms,
          understoodCriticalLabels: options.understoodCriticalLabels
        )
        carried = message.payload
      case (.sign(let message), .signature(let verifier)):
        try message.verifySignature(
          at: options.signatureIndex,
          using: verifier,
          externalAAD: options.externalAAD,
          detachedPayload: options.detachedPayload,
          requireProtectedAlgorithm: options.requireProtectedAlgorithm,
          allowedAlgorithms: options.allowedAlgorithms,
          understoodCriticalLabels: options.understoodCriticalLabels
        )
        carried = message.payload
      case (.mac0(let message), .authentication(let key)):
        try message.verify(
          using: key,
          externalAAD: options.externalAAD,
          detachedPayload: options.detachedPayload,
          requireProtectedAlgorithm: options.requireProtectedAlgorithm,
          allowedAlgorithms: options.allowedAlgorithms,
          understoodCriticalLabels: options.understoodCriticalLabels
        )
        carried = message.payload
      case (.mac(let message), .authentication(let key)):
        try message.verify(
          using: key,
          externalAAD: options.externalAAD,
          detachedPayload: options.detachedPayload,
          requireProtectedAlgorithm: options.requireProtectedAlgorithm,
          allowedAlgorithms: options.allowedAlgorithms,
          understoodCriticalLabels: options.understoodCriticalLabels
        )
        carried = message.payload
      case (.encrypt0, _), (.encrypt, _):
        throw COSEError.invalidFormat("An encrypted CWT has to be decrypted by the caller first")
      default:
        throw COSEError.invalidFormat("The verifier does not fit a \(kind) message")
      }
    } catch let error as COSEError {
      throw .cose(error)
    } catch {
      preconditionFailure("COSE verification throws only COSEError: \(error)")
    }
    guard let plaintext = carried ?? options.detachedPayload else { throw .invalidFormat("The payload is detached and none was given") }
    return try CWTContent(plaintext: plaintext, options: options.decodingOptions)
  }

  /// Checks the message, then `exp` and `nbf` against `now` (see ``CWTClaims/validateTime(at:leeway:)``).
  /// A nested CWT is refused here; unwrap it with ``verifiedContent(using:options:)`` and check the inner one.
  public func validatedClaims(
    using verifier: Verifier,
    options: VerificationOptions = VerificationOptions(),
    at now: Date,
    leeway: TimeInterval = 0
  ) throws(CWTError) -> CWTClaims {
    guard case .claims(let claims) = try verifiedContent(using: verifier, options: options) else {
      throw .invalidFormat("The payload is a nested CWT, not a Claims Set")
    }
    try claims.validateTime(at: now, leeway: leeway)
    return claims
  }

  /// A COSE_Sign1 over `content`. A nested CWT goes in as the tagged COSE message (RFC 8392 §7.1, step 5).
  public static func signed(
    _ content: CWTContent,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    detach: Bool = false,
    using signer: some COSESigner
  ) throws(CWTError) -> CWT {
    do {
      return .sign1(
        try COSESign1.sign(
          payload: content.encoded,
          protected: protected,
          unprotected: unprotected,
          externalAAD: externalAAD,
          detach: detach,
          using: signer
        )
      )
    } catch {
      throw .cose(error)
    }
  }

  /// A COSE_Mac0 over `content`.
  public static func authenticated(
    _ content: CWTContent,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    detach: Bool = false,
    using key: some COSEAuthenticator
  ) throws(CWTError) -> CWT {
    do {
      return .mac0(
        try COSEMac0.authenticate(
          payload: content.encoded,
          algorithm: algorithm,
          protected: protected,
          unprotected: unprotected,
          externalAAD: externalAAD,
          detach: detach,
          using: key
        )
      )
    } catch {
      throw .cose(error)
    }
  }
}

/// What a CWT's payload holds: the Claims Set, or a CWT that was signed, MACed or encrypted before.
public enum CWTContent: Hashable, Sendable {
  case claims(CWTClaims)
  case nested(CWT)

  /// Reads a decoded payload. A COSE tag (after an optional tag 61) means a nested CWT,
  /// so the plaintext of a nested message is told from a Claims Set by its first item.
  public init(plaintext: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(CWTError) {
    let value: CBORValue
    do {
      value = try CBORValue(decoding: plaintext, options: options)
    } catch {
      throw .invalidFormat("CBOR: \(error)")
    }
    if case .tagged = value {
      self = .nested(try CWT(value, options: options))
    } else {
      self = .claims(try CWTClaims(value))
    }
  }

  /// The bytes a COSE message carries as its payload or plaintext.
  public var encoded: Data {
    switch self {
    case .claims(let claims): claims.encoded
    case .nested(let cwt): cwt.encoded()
    }
  }
}
