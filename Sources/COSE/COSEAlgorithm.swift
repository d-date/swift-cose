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

  /// A128KW (-3): a recipient algorithm.
  ///
  /// AES Key Wrap with a 16-byte key encrypts the content key (RFC 9053 §6.2.1).
  public static let a128KW: COSEAlgorithm = -3
  /// A192KW (-4): a recipient algorithm.
  ///
  /// AES Key Wrap with a 24-byte key encrypts the content key (RFC 9053 §6.2.1).
  public static let a192KW: COSEAlgorithm = -4
  /// A256KW (-5): a recipient algorithm.
  ///
  /// AES Key Wrap with a 32-byte key encrypts the content key (RFC 9053 §6.2.1).
  public static let a256KW: COSEAlgorithm = -5

  /// direct+HKDF-SHA-256 (-10): a recipient algorithm.
  ///
  /// HKDF with SHA-256 derives the content key from a secret the sender and recipient already share (RFC 9053 §6.1.2).
  public static let directHKDFSHA256: COSEAlgorithm = -10
  /// direct+HKDF-SHA-512 (-11): a recipient algorithm.
  ///
  /// HKDF with SHA-512 derives the content key from a secret the sender and recipient already share (RFC 9053 §6.1.2).
  public static let directHKDFSHA512: COSEAlgorithm = -11

  /// ECDH-ES + HKDF-256 (-25): a recipient algorithm.
  ///
  /// HKDF with SHA-256 derives the content key from ECDH with an ephemeral sender key (RFC 9053 §6.3.1).
  public static let ecdhESHKDF256: COSEAlgorithm = -25
  /// ECDH-ES + HKDF-512 (-26): a recipient algorithm.
  ///
  /// HKDF with SHA-512 derives the content key from ECDH with an ephemeral sender key (RFC 9053 §6.3.1).
  public static let ecdhESHKDF512: COSEAlgorithm = -26
  /// ECDH-SS + HKDF-256 (-27): a recipient algorithm.
  ///
  /// HKDF with SHA-256 derives the content key from ECDH with a static sender key (RFC 9053 §6.3.1).
  public static let ecdhSSHKDF256: COSEAlgorithm = -27
  /// ECDH-SS + HKDF-512 (-28): a recipient algorithm.
  ///
  /// HKDF with SHA-512 derives the content key from ECDH with a static sender key (RFC 9053 §6.3.1).
  public static let ecdhSSHKDF512: COSEAlgorithm = -28

  /// ECDH-ES + A128KW (-29): a recipient algorithm.
  ///
  /// ECDH with an ephemeral sender key and HKDF with SHA-256 derive a 16-byte AES Key Wrap key for the content key (RFC 9053 §6.4.1).
  public static let ecdhESA128KW: COSEAlgorithm = -29
  /// ECDH-ES + A192KW (-30): a recipient algorithm.
  ///
  /// ECDH with an ephemeral sender key and HKDF with SHA-256 derive a 24-byte AES Key Wrap key for the content key (RFC 9053 §6.4.1).
  public static let ecdhESA192KW: COSEAlgorithm = -30
  /// ECDH-ES + A256KW (-31): a recipient algorithm.
  ///
  /// ECDH with an ephemeral sender key and HKDF with SHA-256 derive a 32-byte AES Key Wrap key for the content key (RFC 9053 §6.4.1).
  public static let ecdhESA256KW: COSEAlgorithm = -31
  /// ECDH-SS + A128KW (-32): a recipient algorithm.
  ///
  /// ECDH with a static sender key and HKDF with SHA-256 derive a 16-byte AES Key Wrap key for the content key (RFC 9053 §6.4.1).
  public static let ecdhSSA128KW: COSEAlgorithm = -32
  /// ECDH-SS + A192KW (-33): a recipient algorithm.
  ///
  /// ECDH with a static sender key and HKDF with SHA-256 derive a 24-byte AES Key Wrap key for the content key (RFC 9053 §6.4.1).
  public static let ecdhSSA192KW: COSEAlgorithm = -33
  /// ECDH-SS + A256KW (-34): a recipient algorithm.
  ///
  /// ECDH with a static sender key and HKDF with SHA-256 derive a 32-byte AES Key Wrap key for the content key (RFC 9053 §6.4.1).
  public static let ecdhSSA256KW: COSEAlgorithm = -34

  /// The registry name, such as `ES256`, `HMAC 256/64`, `A128GCM` or `A128KW`, for a signature, HMAC, content encryption or recipient algorithm this package declares; otherwise the integer, or the text in double quotes.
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
    case -3: "A128KW"
    case -4: "A192KW"
    case -5: "A256KW"
    case -10: "direct+HKDF-SHA-256"
    case -11: "direct+HKDF-SHA-512"
    case -25: "ECDH-ES + HKDF-256"
    case -26: "ECDH-ES + HKDF-512"
    case -27: "ECDH-SS + HKDF-256"
    case -28: "ECDH-SS + HKDF-512"
    case -29: "ECDH-ES + A128KW"
    case -30: "ECDH-ES + A192KW"
    case -31: "ECDH-ES + A256KW"
    case -32: "ECDH-SS + A128KW"
    case -33: "ECDH-SS + A192KW"
    case -34: "ECDH-SS + A256KW"
    default: cborValue.textValue.map { "\"\($0)\"" } ?? int64Value.map { String($0) } ?? "\(cborValue)"
    }
  }
}
