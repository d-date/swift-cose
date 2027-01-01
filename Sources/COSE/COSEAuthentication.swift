import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Computes and checks COSE authentication tags (RFC 9053 §3).
///
/// Conform a type from any package to add a MAC this one does not implement.
public protocol COSEAuthenticator: Sendable {
  /// Computes the tag of `message` under `algorithm`.
  ///
  /// - Parameters:
  ///   - message: The bytes the tag covers.
  ///   - algorithm: The algorithm the tag is computed under.
  /// - Returns: The tag.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm the key cannot use.
  func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data
  /// Checks whether `tag` is the tag of `message` under `algorithm`.
  ///
  /// - Parameters:
  ///   - tag: The tag to check.
  ///   - message: The bytes the tag covers.
  ///   - algorithm: The message's `alg`.
  /// - Returns: `true` when `tag` is the tag of `message` under `algorithm`, and `false` for a tag that does not match.
  /// - Throws: As ``authenticationCode(for:algorithm:)`` does.
  func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool
}

extension COSEAuthenticator {
  /// Computes the tag with ``authenticationCode(for:algorithm:)`` and compares it with `tag` in constant time.
  ///
  /// - Parameters:
  ///   - tag: The tag to compare with the computed one.
  ///   - message: The bytes the tag covers.
  ///   - algorithm: The algorithm the tag is computed under.
  /// - Returns: Whether the computed tag equals `tag`.
  /// - Throws: As ``authenticationCode(for:algorithm:)`` does.
  public func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    constantTimeEqual(tag, try authenticationCode(for: message, algorithm: algorithm))
  }
}

func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
  guard a.count == b.count else { return false }
  var difference: UInt8 = 0
  for (x, y) in zip(a, b) { difference |= x ^ y }
  return difference == 0
}

/// HMAC 256/64, 256/256, 384/384 and 512/512 with a `SymmetricKey`.
///
/// The key must be at least as long as the hash output (RFC 9053 §3.1, RFC 2104 §3).
extension SymmetricKey: COSEAuthenticator {
  private func requireMinimumLength(for algorithm: COSEAlgorithm) throws(COSEError) {
    let minimum: Int
    switch algorithm {
    case .hmacSHA256Truncated64, .hmacSHA256: minimum = 32
    case .hmacSHA384: minimum = 48
    case .hmacSHA512: minimum = 64
    default: return
    }
    guard bitCount / 8 >= minimum else {
      throw .invalidKey("\(algorithm) needs a key of at least \(minimum) bytes")
    }
  }

  /// Computes the HMAC tag of `message`.
  ///
  /// - Parameters:
  ///   - message: The bytes the tag covers.
  ///   - algorithm: One of the four HMACs.
  /// - Returns: The tag, truncated to 8 bytes for HMAC 256/64.
  /// - Throws: ``COSEError/invalidKey(_:)`` for a key shorter than the hash output, and ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm that is not one of the four HMACs.
  public func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data {
    try requireMinimumLength(for: algorithm)
    return switch algorithm {
    case .hmacSHA256Truncated64: Data(HMAC<SHA256>.authenticationCode(for: message, using: self).prefix(8))
    case .hmacSHA256: Data(HMAC<SHA256>.authenticationCode(for: message, using: self))
    case .hmacSHA384: Data(HMAC<SHA384>.authenticationCode(for: message, using: self))
    case .hmacSHA512: Data(HMAC<SHA512>.authenticationCode(for: message, using: self))
    default: throw .unsupportedAlgorithm(algorithm)
    }
  }

  /// Checks whether `tag` is the HMAC tag of `message`, compared in constant time.
  ///
  /// - Parameters:
  ///   - tag: The tag to check.
  ///   - message: The bytes the tag covers.
  ///   - algorithm: One of the four HMACs.
  /// - Returns: Whether `tag` is the HMAC tag of `message`.
  /// - Throws: As ``authenticationCode(for:algorithm:)`` does.
  public func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    try requireMinimumLength(for: algorithm)
    return switch algorithm {
    case .hmacSHA256: HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: message, using: self)
    case .hmacSHA384: HMAC<SHA384>.isValidAuthenticationCode(tag, authenticating: message, using: self)
    case .hmacSHA512: HMAC<SHA512>.isValidAuthenticationCode(tag, authenticating: message, using: self)
    default: constantTimeEqual(tag, try authenticationCode(for: message, algorithm: algorithm))
    }
  }
}
