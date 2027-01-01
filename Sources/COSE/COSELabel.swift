import CBOR

/// A header or key parameter label: an integer or a text string (RFC 9052 §1.4).
public struct COSELabel: COSEIdentifier {
  /// The label as a CBOR integer or text string.
  public let cborValue: CBORValue

  /// `value` as it is, unchecked.
  ///
  /// Use ``COSEIdentifier/init(cbor:)`` for untrusted input.
  ///
  /// - Parameter value: The CBOR value, which must be an integer or a text string.
  public init(uncheckedCBORValue value: CBORValue) {
    cborValue = value
  }

  /// `alg` (1), the algorithm of the signature, MAC or encryption (RFC 9052 §3.1).
  public static let algorithm: COSELabel = 1
  /// `crit` (2), the labels a recipient must understand (RFC 9052 §3.1).
  ///
  /// It must be protected.
  public static let critical: COSELabel = 2
  /// `content type` (3), a text media type or an integer CoAP content format (RFC 9052 §3.1).
  public static let contentType: COSELabel = 3
  /// `kid` (4), the key identifier, a byte string (RFC 9052 §3.1).
  public static let keyID: COSELabel = 4
  /// `IV` (5), the full initialization vector (RFC 9052 §3.1).
  ///
  /// It excludes `Partial IV`.
  public static let iv: COSELabel = 5
  /// `Partial IV` (6), combined with the key's Base IV (RFC 9052 §3.1).
  ///
  /// It excludes `IV`.
  public static let partialIV: COSELabel = 6
  /// `counter signature` (7), one RFC 8152 countersignature or an array of them, in the unprotected header.
  ///
  /// RFC 9338 deprecates it for ``countersignatureV2``.
  public static let countersignatureV1: COSELabel = 7
  /// `Countersignature version 2` (11), one ``COSECountersignature`` or an array of them, in the unprotected header (RFC 9338 §2).
  public static let countersignatureV2: COSELabel = 11
  /// `Countersignature0 version 2` (12), an abbreviated countersignature: the bare signature, in the unprotected header (RFC 9338 §3.2).
  public static let countersignature0V2: COSELabel = 12

  /// `ephemeral key` (-1), the sender's ephemeral public COSE_Key, for ECDH-ES (RFC 9053 §6.3.1).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let ephemeralKey: COSELabel = -1
  /// `static key` (-2), the sender's static public COSE_Key, for ECDH-SS (RFC 9053 §6.3.1).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let staticKey: COSELabel = -2
  /// `static key id` (-3), the identifier of the sender's static public key, a byte string, for ECDH-SS (RFC 9053 §6.3.1).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let staticKeyID: COSELabel = -3
  /// `salt` (-20), the HKDF salt, a byte string (RFC 9053 §5.1).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let salt: COSELabel = -20
  /// `PartyU identity` (-21), a byte string for the KDF context (RFC 9053 §5.2).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let partyUIdentity: COSELabel = -21
  /// `PartyU nonce` (-22), a byte string or an integer for the KDF context (RFC 9053 §5.2).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let partyUNonce: COSELabel = -22
  /// `PartyU other` (-23), a byte string for the KDF context (RFC 9053 §5.2).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let partyUOther: COSELabel = -23
  /// `PartyV identity` (-24), a byte string for the KDF context (RFC 9053 §5.2).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let partyVIdentity: COSELabel = -24
  /// `PartyV nonce` (-25), a byte string or an integer for the KDF context (RFC 9053 §5.2).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let partyVNonce: COSELabel = -25
  /// `PartyV other` (-26), a byte string for the KDF context (RFC 9053 §5.2).
  ///
  /// An algorithm-specific label of the recipient layer.
  public static let partyVOther: COSELabel = -26
}
