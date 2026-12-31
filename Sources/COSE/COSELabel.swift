import CBOR

/// A header or key parameter label: an integer or a text string (RFC 9052 §1.4).
public struct COSELabel: COSEIdentifier {
  /// The label as a CBOR integer or text string.
  public let cborValue: CBORValue

  /// `value` as it is, unchecked: it must be an integer or a text string. Use
  /// ``COSEIdentifier/init(cbor:)`` for untrusted input.
  public init(uncheckedCBORValue value: CBORValue) {
    cborValue = value
  }

  /// `alg` (1), the algorithm of the signature, MAC or encryption (RFC 9052 §3.1).
  public static let algorithm: COSELabel = 1
  /// `crit` (2), the labels a recipient must understand (RFC 9052 §3.1). It must be protected.
  public static let critical: COSELabel = 2
  /// `content type` (3), a text media type or an integer CoAP content format (RFC 9052 §3.1).
  public static let contentType: COSELabel = 3
  /// `kid` (4), the key identifier, a byte string (RFC 9052 §3.1).
  public static let keyID: COSELabel = 4
  /// `IV` (5), the full initialization vector (RFC 9052 §3.1). It excludes `Partial IV`.
  public static let iv: COSELabel = 5
  /// `Partial IV` (6), combined with the key's Base IV (RFC 9052 §3.1). It excludes `IV`.
  public static let partialIV: COSELabel = 6
}
