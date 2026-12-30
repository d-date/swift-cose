import CBOR

/// A COSE algorithm identifier (RFC 9053 and the IANA registry).
///
/// The type is open: a package that implements an algorithm this one does not
/// declares it next to its own verifier,
///
///     extension COSEAlgorithm {
///       static let esb256: COSEAlgorithm = -261
///     }
public struct COSEAlgorithm: COSEIdentifier {
  public let cborValue: CBORValue

  public init(uncheckedCBORValue value: CBORValue) {
    cborValue = value
  }

  public static let es256: COSEAlgorithm = -7
  public static let es384: COSEAlgorithm = -35
  public static let es512: COSEAlgorithm = -36
  public static let eddsa: COSEAlgorithm = -8

  /// RFC 9864 fully-specified algorithms: the curve is part of the identifier.
  public static let esp256: COSEAlgorithm = -9
  public static let esp384: COSEAlgorithm = -51
  public static let esp512: COSEAlgorithm = -52
  public static let ed25519: COSEAlgorithm = -19

  public static let hmacSHA256Truncated64: COSEAlgorithm = 4
  public static let hmacSHA256: COSEAlgorithm = 5
  public static let hmacSHA384: COSEAlgorithm = 6
  public static let hmacSHA512: COSEAlgorithm = 7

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
