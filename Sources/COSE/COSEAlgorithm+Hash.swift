import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The hash algorithms of RFC 9054.
extension COSEAlgorithm {
  /// SHA-1 (-14), Filter Only (see ``isFilterOnly``).
  public static let sha1: COSEAlgorithm = -14
  /// SHA-256/64 (-15): SHA-256 truncated to 8 bytes, Filter Only (see ``isFilterOnly``).
  public static let sha256Truncated64: COSEAlgorithm = -15
  /// SHA-256 (-16).
  public static let sha256: COSEAlgorithm = -16
  /// SHA-512/256 (-17): the SHA-512/t variant with a 256-bit output (FIPS 180-4), not a truncated SHA-512.
  public static let sha512Truncated256: COSEAlgorithm = -17
  /// SHAKE128 with a 256-bit output.
  public static let shake128: COSEAlgorithm = -18
  /// SHA-384 (-43).
  public static let sha384: COSEAlgorithm = -43
  /// SHA-512 (-44).
  public static let sha512: COSEAlgorithm = -44
  /// SHAKE256 with a 512-bit output.
  public static let shake256: COSEAlgorithm = -45

  /// Whether this is one of the eight RFC 9054 hash algorithms.
  public var isHash: Bool { digestLength != nil }

  /// The digest size in bytes; `nil` for an algorithm that is not an RFC 9054 hash.
  public var digestLength: Int? {
    switch int64Value {
    case -14: 20
    case -15: 8
    case -16, -17, -18: 32
    case -43: 48
    case -44, -45: 64
    default: nil
    }
  }

  /// RFC 9054 marks SHA-1 and SHA-256/64 "Filter Only": they select among candidates and must not be the only thing that establishes identity.
  public var isFilterOnly: Bool { int64Value == -14 || int64Value == -15 }

  /// The digest of `data` under this RFC 9054 hash algorithm.
  ///
  /// - Parameter data: The bytes to hash.
  /// - Returns: The digest.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` when this algorithm is not an RFC 9054 hash.
  public func digest(of data: some ContiguousBytes) throws(COSEError) -> Data {
    guard let id = int64Value, isHash else { throw .unsupportedAlgorithm(self) }
    return data.withUnsafeBytes { bytes -> Data in
      switch id {
      case -14: Data(Insecure.SHA1.hash(data: bytes))
      case -15: Data(SHA256.hash(data: bytes).prefix(8))
      case -16: Data(SHA256.hash(data: bytes))
      case -17: Data(SHA512t256.hash(bytes))
      case -18: Data(Keccak.shake128(bytes))
      case -43: Data(SHA384.hash(data: bytes))
      case -44: Data(SHA512.hash(data: bytes))
      default: Data(Keccak.shake256(bytes))
      }
    }
  }
}
