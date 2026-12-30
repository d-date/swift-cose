import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Computes and checks COSE authentication tags (RFC 9053 §3). Conform a type
/// from any package to add a MAC this one does not implement.
public protocol COSEAuthenticator: Sendable {
  func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data
  func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool
}

extension COSEAuthenticator {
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

/// HMAC 256/64, 256/256, 384/384 and 512/512 with a ``SymmetricKey``.
extension SymmetricKey: COSEAuthenticator {
  public func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data {
    switch algorithm {
    case .hmacSHA256Truncated64: Data(HMAC<SHA256>.authenticationCode(for: message, using: self).prefix(8))
    case .hmacSHA256: Data(HMAC<SHA256>.authenticationCode(for: message, using: self))
    case .hmacSHA384: Data(HMAC<SHA384>.authenticationCode(for: message, using: self))
    case .hmacSHA512: Data(HMAC<SHA512>.authenticationCode(for: message, using: self))
    default: throw .unsupportedAlgorithm(algorithm)
    }
  }

  public func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    switch algorithm {
    case .hmacSHA256: HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: message, using: self)
    case .hmacSHA384: HMAC<SHA384>.isValidAuthenticationCode(tag, authenticating: message, using: self)
    case .hmacSHA512: HMAC<SHA512>.isValidAuthenticationCode(tag, authenticating: message, using: self)
    default: constantTimeEqual(tag, try authenticationCode(for: message, algorithm: algorithm))
    }
  }
}
