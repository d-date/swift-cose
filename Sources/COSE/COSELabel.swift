import CBOR

/// A header or key parameter label: an integer or a text string (RFC 9052 §1.4).
public struct COSELabel: COSEIdentifier {
  public let cborValue: CBORValue

  public init(uncheckedCBORValue value: CBORValue) {
    cborValue = value
  }

  public static let algorithm: COSELabel = 1
  public static let critical: COSELabel = 2
  public static let contentType: COSELabel = 3
  public static let keyID: COSELabel = 4
  public static let iv: COSELabel = 5
  public static let partialIV: COSELabel = 6
}
