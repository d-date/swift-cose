import CBOR

/// A COSE algorithm identifier (RFC 9053 and the IANA registry).
///
/// The type is open: a package that implements an algorithm this one does not
/// declares it next to its own verifier. Minor releases add registered
/// algorithms, so give a public declaration a prefix or keep it internal. With a
/// private-use value, below -65536,
///
///     extension COSEAlgorithm {
///       static let acmeSignature: COSEAlgorithm = -65537
///     }
public struct COSEAlgorithm: COSEIdentifier {
  /// The identifier as a CBOR integer or text string.
  public let cborValue: CBORValue

  /// `value` as it is, unchecked: it must be an integer or a text string. Use
  /// ``COSEIdentifier/init(cbor:)`` for untrusted input.
  public init(uncheckedCBORValue value: CBORValue) {
    cborValue = value
  }

  /// ES256 (-7): ECDSA with SHA-256 (RFC 9053 §2.1). P-256 keys sign and verify it. The IANA
  /// registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2);
  /// ``esp256`` is the fully-specified identifier for P-256.
  public static let es256: COSEAlgorithm = -7
  /// ES384 (-35): ECDSA with SHA-384 (RFC 9053 §2.1). P-384 keys sign and verify it. The IANA
  /// registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2);
  /// ``esp384`` is the fully-specified identifier for P-384.
  public static let es384: COSEAlgorithm = -35
  /// ES512 (-36): ECDSA with SHA-512 (RFC 9053 §2.1). P-521 keys sign and verify it. The IANA
  /// registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2);
  /// ``esp512`` is the fully-specified identifier for P-521.
  public static let es512: COSEAlgorithm = -36
  /// EdDSA (-8) (RFC 9053 §2.2). Ed25519 keys sign and verify it. The IANA
  /// registry marks it Deprecated because it does not name the curve (RFC 9864 §4.2.2);
  /// ``ed25519`` is the fully-specified identifier for Ed25519.
  public static let eddsa: COSEAlgorithm = -8

  /// ESP256 (-9): ECDSA on P-256 with SHA-256, fully specified (RFC 9864): the curve is part of
  /// the identifier. P-256 keys verify it; sign with it through ``COSESigner/declaring(_:)``.
  public static let esp256: COSEAlgorithm = -9
  /// ESP384 (-51): ECDSA on P-384 with SHA-384, fully specified (RFC 9864). P-384 keys verify it.
  public static let esp384: COSEAlgorithm = -51
  /// ESP512 (-52): ECDSA on P-521 with SHA-512, fully specified (RFC 9864). P-521 keys verify it.
  public static let esp512: COSEAlgorithm = -52
  /// Ed25519 (-19): EdDSA on Ed25519, fully specified (RFC 9864). Ed25519 keys verify it.
  public static let ed25519: COSEAlgorithm = -19

  /// HMAC 256/64 (4): HMAC with SHA-256, tag truncated to 8 bytes (RFC 9053 §3.1). MAC
  /// verification takes it only when `allowedAlgorithms` names it or the authenticator comes
  /// from a ``COSEKey`` whose `alg` is HMAC 256/64.
  public static let hmacSHA256Truncated64: COSEAlgorithm = 4
  /// HMAC 256/256 (5): HMAC with SHA-256, a 32-byte tag (RFC 9053 §3.1).
  public static let hmacSHA256: COSEAlgorithm = 5
  /// HMAC 384/384 (6): HMAC with SHA-384, a 48-byte tag (RFC 9053 §3.1).
  public static let hmacSHA384: COSEAlgorithm = 6
  /// HMAC 512/512 (7): HMAC with SHA-512, a 64-byte tag (RFC 9053 §3.1).
  public static let hmacSHA512: COSEAlgorithm = 7

  /// The registry name, such as `ES256` or `HMAC 256/64`, for a signature or HMAC algorithm this
  /// package declares; otherwise the integer, or the text in double quotes.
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
    default: cborValue.textValue.map { "\"\($0)\"" } ?? int64Value.map { String($0) } ?? "\(cborValue)"
    }
  }
}
