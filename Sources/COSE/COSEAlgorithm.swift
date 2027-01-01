import CBOR

/// A COSE algorithm identifier (RFC 9053 and the IANA registry).
///
/// The type is open: a package that implements an algorithm this one does not declares it next to its own verifier. Minor releases add registered algorithms, so give a public declaration a prefix or keep it internal. With a private-use value, below -65536,
///
/// ```swift
/// extension COSEAlgorithm {
///   static let acmeSignature: COSEAlgorithm = -65537
/// }
/// ```
public struct COSEAlgorithm: COSEIdentifier {
  /// The identifier as a CBOR integer or text string.
  public let cborValue: CBORValue

  /// `value` as it is, unchecked.
  ///
  /// Use ``COSEIdentifier/init(cbor:)`` for untrusted input.
  ///
  /// - Parameter value: The CBOR value, which must be an integer or a text string.
  public init(uncheckedCBORValue value: CBORValue) {
    cborValue = value
  }

  /// ES256 (-7): ECDSA with SHA-256 (RFC 9053 §2.1).
  ///
  /// P-256 keys sign and verify it. The IANA registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2); ``esp256`` is the fully-specified identifier for P-256.
  public static let es256: COSEAlgorithm = -7
  /// ES384 (-35): ECDSA with SHA-384 (RFC 9053 §2.1).
  ///
  /// P-384 keys sign and verify it. The IANA registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2); ``esp384`` is the fully-specified identifier for P-384.
  public static let es384: COSEAlgorithm = -35
  /// ES512 (-36): ECDSA with SHA-512 (RFC 9053 §2.1).
  ///
  /// P-521 keys sign and verify it. The IANA registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2); ``esp512`` is the fully-specified identifier for P-521.
  public static let es512: COSEAlgorithm = -36
  /// EdDSA (-8) (RFC 9053 §2.2).
  ///
  /// Ed25519 keys sign and verify it. The IANA registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2); ``ed25519`` is the fully-specified identifier for Ed25519.
  public static let eddsa: COSEAlgorithm = -8

  /// ESP256 (-9): ECDSA on P-256 with SHA-256, fully specified (RFC 9864): the curve is part of the identifier.
  ///
  /// P-256 keys verify it; sign with it through ``COSESigner/declaring(_:)``.
  public static let esp256: COSEAlgorithm = -9
  /// ESP384 (-51): ECDSA on P-384 with SHA-384, fully specified (RFC 9864).
  ///
  /// P-384 keys verify it.
  public static let esp384: COSEAlgorithm = -51
  /// ESP512 (-52): ECDSA on P-521 with SHA-512, fully specified (RFC 9864).
  ///
  /// P-521 keys verify it.
  public static let esp512: COSEAlgorithm = -52
  /// Ed25519 (-19): EdDSA on Ed25519, fully specified (RFC 9864).
  ///
  /// Ed25519 keys verify it.
  public static let ed25519: COSEAlgorithm = -19

  /// HMAC 256/64 (4): HMAC with SHA-256, tag truncated to 8 bytes (RFC 9053 §3.1).
  ///
  /// MAC verification takes it only when `allowedAlgorithms` names it or the authenticator comes from a ``COSEKey`` whose `alg` is HMAC 256/64.
  public static let hmacSHA256Truncated64: COSEAlgorithm = 4
  /// HMAC 256/256 (5): HMAC with SHA-256, a 32-byte tag (RFC 9053 §3.1).
  public static let hmacSHA256: COSEAlgorithm = 5
  /// HMAC 384/384 (6): HMAC with SHA-384, a 48-byte tag (RFC 9053 §3.1).
  public static let hmacSHA384: COSEAlgorithm = 6
  /// HMAC 512/512 (7): HMAC with SHA-512, a 64-byte tag (RFC 9053 §3.1).
  public static let hmacSHA512: COSEAlgorithm = 7

  /// A128GCM (1): AES-GCM with a 16-byte key, a 12-byte nonce and a 16-byte tag (RFC 9053 §4.1).
  public static let a128GCM: COSEAlgorithm = 1
  /// A192GCM (2): AES-GCM with a 24-byte key, a 12-byte nonce and a 16-byte tag (RFC 9053 §4.1).
  public static let a192GCM: COSEAlgorithm = 2
  /// A256GCM (3): AES-GCM with a 32-byte key, a 12-byte nonce and a 16-byte tag (RFC 9053 §4.1).
  public static let a256GCM: COSEAlgorithm = 3
  /// ChaCha20/Poly1305 (24): a 32-byte key, a 12-byte nonce and a 16-byte tag (RFC 9053 §4.3).
  public static let chaCha20Poly1305: COSEAlgorithm = 24

  /// direct (-6): a recipient algorithm, not a content one.
  ///
  /// The key the sender and recipient already share is the content key (RFC 9053 §6.1.1). ``COSEEncrypt`` writes and reads it.
  public static let direct: COSEAlgorithm = -6

  /// The registry name, such as `ES256`, `HMAC 256/64` or `A128GCM`, for a signature, HMAC or
  /// content encryption algorithm this package declares, and for `direct`; otherwise the integer,
  /// or the text in double quotes.
  public var description: String {
    switch int64Value {
    case -7: "ES256"
    case -35: "ES384"
    case -36: "ES512"
    case -8: "EdDSA"
    case -9: "ESP256"
    case -51: "ESP384"
    case -52: "ESP512"
    case -19: "Ed25519"
    case -48: "ML-DSA-44"
    case -49: "ML-DSA-65"
    case -50: "ML-DSA-87"
    case 4: "HMAC 256/64"
    case 5: "HMAC 256/256"
    case 6: "HMAC 384/384"
    case 7: "HMAC 512/512"
    case 1: "A128GCM"
    case 2: "A192GCM"
    case 3: "A256GCM"
    case 24: "ChaCha20/Poly1305"
    case -6: "direct"
    default: cborValue.textValue.map { "\"\($0)\"" } ?? int64Value.map { String($0) } ?? "\(cborValue)"
    }
  }
}
