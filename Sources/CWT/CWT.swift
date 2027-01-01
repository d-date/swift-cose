import CBOR
import COSE

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// A CBOR Web Token (RFC 8392): a COSE message whose payload is a Claims Set, or another COSE message when CWTs are nested.
public enum CWT: Hashable, Sendable {
  /// The CWT tag (RFC 8392 §6).
  ///
  /// When present it prefixes a tagged COSE message.
  public static let tag: UInt64 = 61

  /// A CWT signed with one signature.
  case sign1(COSESign1)
  /// A CWT signed with one or more signatures.
  case sign(COSESign)
  /// A CWT MACed with a key the parties share.
  case mac0(COSEMac0)
  /// A CWT MACed, with recipients that identify or carry the key.
  case mac(COSEMac)
  /// An encrypted CWT, checked with ``Verifier/decryption(_:)``.
  case encrypt0(COSEEncrypt0)
  /// An encrypted CWT with recipients, checked with ``Verifier/decryption(_:)``, which takes direct recipients only.
  case encrypt(COSEEncrypt)

  /// The COSE message type of a CWT, which an untagged one cannot tell by itself.
  public enum Kind: Hashable, Sendable, CaseIterable {
    /// The six COSE message types, named as the ``CWT`` cases.
    case sign1, sign, mac0, mac, encrypt0, encrypt

    /// The CBOR tag of the COSE message type, such as 18 for ``sign1``.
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

  /// The COSE message type.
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
  /// The COSE tag tells the message type; without one, `kind` must say (RFC 8392 §7.2, step 3). Tag 61 must be followed by a COSE tag, and one COSE tag that disagrees with `kind` is refused.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - kind: The COSE message type, which a value without a COSE tag needs.
  ///   - options: The options for decoding the COSE message.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for a tag that is not a COSE message tag, tag 61 without a COSE tag, a COSE tag that disagrees with `kind`, or an untagged value without `kind`; ``CWTError/cose(_:)`` for a malformed COSE message.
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

  /// Decodes `data` and reads it as ``init(_:kind:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The encoded CWT.
  ///   - kind: The COSE message type, as in ``init(_:kind:options:)``.
  ///   - options: The options for decoding `data` and the COSE message.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, kind: Kind? = nil, options: CBORDecodingOptions = CBORDecodingOptions()) throws(CWTError) {
    let value: CBORValue
    do {
      value = try CBORValue(decoding: data, options: options)
    } catch {
      throw .invalidFormat("CBOR: \(error)")
    }
    try self.init(value, kind: kind, options: options)
  }

  /// The token as a CBOR value.
  ///
  /// Tag 61 must be followed by a COSE tag when read back, so `cwtTagged` writes the COSE tag too.
  ///
  /// - Parameters:
  ///   - cwtTagged: Whether the COSE message is wrapped in tag 61.
  ///   - coseTagged: Whether the COSE message carries its own tag.
  /// - Returns: The COSE message, wrapped in tag 61 when `cwtTagged` is `true`.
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

  /// The token encoded as CBOR; the tags are as in ``cborValue(cwtTagged:coseTagged:)``.
  ///
  /// - Parameters:
  ///   - cwtTagged: Whether the COSE message is wrapped in tag 61.
  ///   - coseTagged: Whether the COSE message carries its own tag; `cwtTagged` writes it too.
  /// - Returns: The encoded bytes of ``cborValue(cwtTagged:coseTagged:)``.
  public func encoded(cwtTagged: Bool = false, coseTagged: Bool = true) -> Data {
    cborValue(cwtTagged: cwtTagged, coseTagged: coseTagged).encoded
  }

  /// The headers of the outer COSE message.
  ///
  /// For a COSE_Sign each signature has its own as well.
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
  ///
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
  /// A minor release may add cases, so a `switch` over this type outside the package needs an `@unknown default`.
  @nonexhaustive
  public enum Verifier: Sendable {
    /// For COSE_Sign1 and COSE_Sign.
    case signature(any COSEVerifier)
    /// For COSE_Mac0 and COSE_Mac, with a key the caller already holds.
    case authentication(any COSEAuthenticator)
    /// For COSE_Encrypt0 and COSE_Encrypt, with the content key the caller already holds.
    ///
    /// The content is read once its tag verifies, and every recipient of a COSE_Encrypt must be direct (see `COSEEncrypt.decrypt`).
    case decryption(any COSEContentKey)
    /// For a nested CWT (RFC 8392 §7.2, step 6): one verifier for each layer, outermost first.
    ///
    /// The token must have a layer for every verifier. Content that is a Claims Set before the last verifier is refused, so a token without the layer a verifier expects, such as an encrypted Claims Set where an encrypted and signed one is expected, does not pass. A CWT nested past the last verifier comes back from ``CWT/verifiedContent(using:options:)`` as ``CWTContent/nested(_:)``, and ``CWT/validatedClaims(using:options:at:leeway:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)`` refuse it.
    ///
    /// Every layer is checked with the same options, except that ``VerificationOptions/detachedPayload`` is for the outermost layer only. So ``VerificationOptions/allowedAlgorithms`` must hold the `alg` of every layer, and ``VerificationOptions/externalAAD``, ``VerificationOptions/requireProtectedAlgorithm``, ``VerificationOptions/understoodCriticalLabels``, ``VerificationOptions/signatureIndex`` and ``VerificationOptions/decodingOptions`` apply to every layer. When a layer needs other options, check one layer at a time with ``CWT/verifiedContent(using:options:)``.
    case layers([Verifier])
  }

  /// How ``verifiedContent(using:options:)`` and ``validatedClaims(using:options:at:leeway:)`` run the COSE check.
  public struct VerificationOptions: Sendable {
    /// The externally supplied data that the signature, MAC or encryption tag covers; empty by default.
    public var externalAAD: Data
    /// The payload of a message that does not carry it, or for an encrypted message the ciphertext; `nil` by default.
    public var detachedPayload: Data?
    /// Whether `alg` must be in the protected header; `true` by default.
    public var requireProtectedAlgorithm: Bool
    /// The algorithms the message's `alg` may name; `nil` takes any the key accepts, except that a MAC with HMAC 256/64 needs it named here or a `COSEKey` authenticator whose `alg` is HMAC 256/64.
    public var allowedAlgorithms: Set<COSEAlgorithm>?
    /// The `crit` labels the caller handles; any other fails the check.
    ///
    /// Empty by default.
    public var understoodCriticalLabels: Set<COSELabel>
    /// Which signature of a COSE_Sign the verifier checks; 0 by default.
    public var signatureIndex: Int
    /// How the payload or plaintext, and a nested CWT in it, are decoded.
    public var decodingOptions: CBORDecodingOptions

    /// Options with the given values; each default is the one its property names.
    ///
    /// - Parameters:
    ///   - externalAAD: The externally supplied data that the signature, MAC or encryption tag covers.
    ///   - detachedPayload: The payload of a message that does not carry it, or for an encrypted message the ciphertext.
    ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected header.
    ///   - allowedAlgorithms: The algorithms the message's `alg` may name, as ``allowedAlgorithms`` describes.
    ///   - understoodCriticalLabels: The `crit` labels the caller handles.
    ///   - signatureIndex: Which signature of a COSE_Sign the verifier checks.
    ///   - decodingOptions: How the payload or plaintext, and a nested CWT in it, are decoded.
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

  /// Runs the COSE check and reads what the message carries (RFC 8392 §7.2, steps 4 to 7): the payload of a signed or MACed message, or the plaintext of an encrypted one.
  ///
  /// A nested CWT comes back as ``CWTContent/nested(_:)`` for the caller to check with its own key, unless a ``Verifier/layers(_:)`` verifier checks it.
  ///
  /// - Parameters:
  ///   - verifier: The key material that checks the message.
  ///   - options: How the COSE check runs.
  /// - Returns: What the message carries: a Claims Set or a nested CWT.
  /// - Throws: ``CWTError/cose(_:)`` when the COSE check fails or the verifier does not fit its kind (``Verifier/signature(_:)`` for COSE_Sign1 and COSE_Sign, ``Verifier/authentication(_:)`` for COSE_Mac0 and COSE_Mac, ``Verifier/decryption(_:)`` for COSE_Encrypt0 and COSE_Encrypt); then as ``CWTContent/init(plaintext:options:)`` does for a verified payload, and ``CWTError/invalidFormat(_:)``, with nothing of the plaintext in its message, for a decrypted plaintext that is not a Claims Set or a CWT. ``Verifier/layers(_:)`` throws ``CWTError/invalidFormat(_:)`` for an empty list, then what each layer's check throws, and ``CWTError/invalidFormat(_:)`` for a Claims Set before the last verifier.
  public func verifiedContent(using verifier: Verifier, options: VerificationOptions = VerificationOptions()) throws(CWTError) -> CWTContent {
    switch verifier {
    case .layers(let verifiers):
      guard let outermost = verifiers.first else { throw .invalidFormat("Verifier.layers needs a verifier for each layer") }
      var content = try verifiedContent(using: outermost, options: options)
      var inner = options
      inner.detachedPayload = nil
      for verifier in verifiers.dropFirst() {
        guard case .nested(let token) = content else { throw .invalidFormat("The token has fewer layers than verifiers") }
        content = try token.verifiedContent(using: verifier, options: inner)
      }
      return content
    case .decryption(let key):
      let plaintext = try decrypted(using: key, options: options)
      do {
        return try CWTContent(plaintext: plaintext, options: options.decodingOptions)
      } catch {
        throw .invalidFormat("The plaintext is not a Claims Set or a CWT")
      }
    case .signature, .authentication:
      break
    }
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

  private func decrypted(using key: any COSEContentKey, options: VerificationOptions) throws(CWTError) -> Data {
    do throws(COSEError) {
      switch self {
      case .encrypt0(let message):
        return try message.decrypt(
          using: key,
          externalAAD: options.externalAAD,
          detachedCiphertext: options.detachedPayload,
          requireProtectedAlgorithm: options.requireProtectedAlgorithm,
          allowedAlgorithms: options.allowedAlgorithms,
          understoodCriticalLabels: options.understoodCriticalLabels
        )
      case .encrypt(let message):
        return try message.decrypt(
          using: key,
          externalAAD: options.externalAAD,
          detachedCiphertext: options.detachedPayload,
          requireProtectedAlgorithm: options.requireProtectedAlgorithm,
          allowedAlgorithms: options.allowedAlgorithms,
          understoodCriticalLabels: options.understoodCriticalLabels
        )
      case .sign1, .sign, .mac0, .mac:
        throw COSEError.invalidFormat("The verifier does not fit a \(kind) message")
      }
    } catch {
      throw .cose(error)
    }
  }

  /// Checks the message, then `exp` and `nbf` against `now` (see ``CWTClaims/validateTime(at:leeway:)``).
  ///
  /// A nested CWT is refused here; check it with a ``Verifier/layers(_:)`` verifier, or unwrap it with ``verifiedContent(using:options:)`` and check the inner one.
  ///
  /// - Parameters:
  ///   - verifier: The key material that checks the message.
  ///   - options: How the COSE check runs.
  ///   - now: The time to check `exp` and `nbf` against.
  ///   - leeway: The seconds of clock difference allowed either way, as in ``CWTClaims/validateTime(at:leeway:)``.
  /// - Returns: The claims.
  /// - Throws: As ``verifiedContent(using:options:)`` and ``CWTClaims/validateTime(at:leeway:)`` do, and ``CWTError/invalidFormat(_:)`` for a nested CWT.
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

  /// Checks as ``validatedClaims(using:options:at:leeway:)`` does, then that `iss` is `issuer` and that `aud` is `audience` or holds it (see ``CWTClaims/validateIssuer(_:)`` and ``CWTClaims/validateAudience(_:)``).
  ///
  /// The claims are read only once the signature or MAC has verified or the plaintext has decrypted, so a forged token fails the COSE check whatever it claims.
  ///
  /// It takes one issuer, since a key trusted for several would let each issue tokens in the others' names, and one audience, since the caller is the one principal that has to find itself in `aud` (RFC 7519 §4.1.3). A recipient known by several names calls ``validatedClaims(using:options:at:leeway:)`` and ``CWTClaims/validateIssuer(_:)`` once, then accepts the token when ``CWTClaims/validateAudience(_:)`` passes for any one of its names.
  ///
  /// - Parameters:
  ///   - verifier: The key material that checks the message.
  ///   - options: How the COSE check runs.
  ///   - now: The time to check `exp` and `nbf` against.
  ///   - leeway: The seconds of clock difference allowed either way, as in ``CWTClaims/validateTime(at:leeway:)``.
  ///   - issuer: The issuer that `iss` must be.
  ///   - audience: The audience that `aud` must be or hold.
  /// - Returns: The claims.
  /// - Throws: As ``validatedClaims(using:options:at:leeway:)`` does, then ``CWTError/issuerMismatch``, then ``CWTError/audienceMismatch``.
  public func validatedClaims(
    using verifier: Verifier,
    options: VerificationOptions = VerificationOptions(),
    at now: Date,
    leeway: TimeInterval = 0,
    issuer: String,
    audience: String
  ) throws(CWTError) -> CWTClaims {
    let claims = try validatedClaims(using: verifier, options: options, at: now, leeway: leeway)
    try claims.validateIssuer(issuer)
    try claims.validateAudience(audience)
    return claims
  }

  /// A COSE_Sign1 over `content`.
  ///
  /// A nested CWT goes in as the tagged COSE message (RFC 8392 §7.1, step 5). The other parameters are those of `COSESign1.sign`, with `alg` always protected.
  ///
  /// - Parameters:
  ///   - content: The Claims Set or nested CWT to sign.
  ///   - protected: The protected header.
  ///   - unprotected: The unprotected header.
  ///   - externalAAD: The externally supplied data the signature covers.
  ///   - detach: Whether the payload is left out of the message.
  ///   - signer: The key that signs the message.
  /// - Returns: The signed token.
  /// - Throws: ``CWTError/cose(_:)`` for what `COSESign1.sign` throws.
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
  ///
  /// A nested CWT goes in as the tagged COSE message. The other parameters are those of `COSEMac0.authenticate`, with `alg` always protected.
  ///
  /// - Parameters:
  ///   - content: The Claims Set or nested CWT to MAC.
  ///   - algorithm: The MAC algorithm.
  ///   - protected: The protected header.
  ///   - unprotected: The unprotected header.
  ///   - externalAAD: The externally supplied data the MAC covers.
  ///   - detach: Whether the payload is left out of the message.
  ///   - key: The key that computes the MAC.
  /// - Returns: The MACed token.
  /// - Throws: ``CWTError/cose(_:)`` for what `COSEMac0.authenticate` throws.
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

  /// A COSE_Encrypt0 of `content` under `algorithm` (RFC 8392 §7.1, step 4).
  ///
  /// A nested CWT goes in as the tagged COSE message. The other parameters are those of `COSEEncrypt0.encrypt`, with `alg` always protected. There is no `detach`, since the ciphertext exists only in the result.
  ///
  /// - Parameters:
  ///   - content: The Claims Set or nested CWT to encrypt.
  ///   - algorithm: The content encryption algorithm.
  ///   - protected: The protected header.
  ///   - unprotected: The unprotected header.
  ///   - externalAAD: The externally supplied data the encryption tag covers.
  ///   - nonce: The nonce; by default a fresh random IV. Keep that default unless the protocol makes sure a key never sees a nonce twice (see `COSENonce`).
  ///   - key: The content key.
  /// - Returns: The encrypted token.
  /// - Throws: ``CWTError/cose(_:)`` for what `COSEEncrypt0.encrypt` throws.
  public static func encrypted(
    _ content: CWTContent,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    nonce: COSENonce = .random,
    using key: some COSEContentKey
  ) throws(CWTError) -> CWT {
    do {
      return .encrypt0(
        try COSEEncrypt0.encrypt(
          plaintext: content.encoded,
          algorithm: algorithm,
          protected: protected,
          unprotected: unprotected,
          externalAAD: externalAAD,
          nonce: nonce,
          using: key
        )
      )
    } catch {
      throw .cose(error)
    }
  }

  /// A COSE_Encrypt of `content` under `algorithm` with one direct recipient, `[h'', {1: -6, 4: recipientKeyID}, h'']`, where `kid` is left out when `recipientKeyID` is `nil` (RFC 9052 §8.5.1).
  ///
  /// The other parameters work as in ``encrypted(_:algorithm:protected:unprotected:externalAAD:nonce:using:)``.
  ///
  /// - Parameters:
  ///   - content: The Claims Set or nested CWT to encrypt.
  ///   - algorithm: The content encryption algorithm.
  ///   - protected: The protected header.
  ///   - unprotected: The unprotected header.
  ///   - recipientKeyID: The recipient's `kid`, left out when `nil`.
  ///   - externalAAD: The externally supplied data the encryption tag covers.
  ///   - nonce: The nonce; by default a fresh random IV.
  ///   - key: The key the sender and the recipient already share.
  /// - Returns: The encrypted token.
  /// - Throws: ``CWTError/cose(_:)`` for what `COSEEncrypt.encrypt` throws.
  public static func encrypted(
    _ content: CWTContent,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    recipientKeyID: Data?,
    externalAAD: Data = Data(),
    nonce: COSENonce = .random,
    using key: some COSEContentKey
  ) throws(CWTError) -> CWT {
    do {
      return .encrypt(
        try COSEEncrypt.encrypt(
          plaintext: content.encoded,
          algorithm: algorithm,
          protected: protected,
          unprotected: unprotected,
          keyID: recipientKeyID,
          externalAAD: externalAAD,
          nonce: nonce,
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
  /// A Claims Set.
  case claims(CWTClaims)
  /// An inner CWT, which the caller verifies with its own key.
  case nested(CWT)

  /// Reads a decoded payload.
  ///
  /// A COSE tag (after an optional tag 61) means a nested CWT, so the plaintext of a nested message is told from a Claims Set by its first item.
  ///
  /// - Parameters:
  ///   - plaintext: The bytes a COSE message carries as its payload or plaintext.
  ///   - options: How `plaintext`, and a nested CWT in it, are decoded.
  /// - Throws: ``CWTError/invalidFormat(_:)`` for malformed CBOR, or as ``CWT/init(_:kind:options:)`` or ``CWTClaims/init(_:)`` does.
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
