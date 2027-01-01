import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The families of the recipient algorithms this package reads (RFC 9053 §5, §6).
enum RecipientFamily: Hashable {
  /// direct (-6): the shared key is the content or MAC key (RFC 9053 §6.1.1).
  case direct
  /// direct+HKDF (-10, -11): HKDF derives the key from a shared secret (RFC 9053 §6.1.2).
  case keyDerivation
  /// A128KW, A192KW and A256KW (-3 to -5): the key is wrapped under a shared KEK (RFC 9053 §6.2.1).
  case keyWrap
  /// ECDH-ES or ECDH-SS (-25 to -34): HKDF over the shared secret derives the key, or with
  /// `keyWrap` the KEK that wraps it (RFC 9053 §6.3.1, §6.4.1).
  case keyAgreement(isStatic: Bool, keyWrap: COSEAlgorithm?)
}

extension COSEAlgorithm {
  /// The family of direct and of the 15 recipient algorithms of RFC 9053 §6; `nil` for every other
  /// algorithm, such as HKDF-AES (-12, -13), RSA-OAEP or a content algorithm.
  var recipientFamily: RecipientFamily? {
    switch self {
    case .direct: .direct
    case .directHKDFSHA256, .directHKDFSHA512: .keyDerivation
    case .a128KW, .a192KW, .a256KW: .keyWrap
    case .ecdhESHKDF256, .ecdhESHKDF512: .keyAgreement(isStatic: false, keyWrap: nil)
    case .ecdhSSHKDF256, .ecdhSSHKDF512: .keyAgreement(isStatic: true, keyWrap: nil)
    case .ecdhESA128KW: .keyAgreement(isStatic: false, keyWrap: .a128KW)
    case .ecdhESA192KW: .keyAgreement(isStatic: false, keyWrap: .a192KW)
    case .ecdhESA256KW: .keyAgreement(isStatic: false, keyWrap: .a256KW)
    case .ecdhSSA128KW: .keyAgreement(isStatic: true, keyWrap: .a128KW)
    case .ecdhSSA192KW: .keyAgreement(isStatic: true, keyWrap: .a192KW)
    case .ecdhSSA256KW: .keyAgreement(isStatic: true, keyWrap: .a256KW)
    default: nil
    }
  }

  /// The MAC key length in bytes of an HMAC that a recipient carries: the hash output, which a
  /// derived key must match (RFC 9053 §3.1); `nil` for every other algorithm.
  var macKeyLength: Int? {
    switch self {
    case .hmacSHA256Truncated64, .hmacSHA256: 32
    case .hmacSHA384: 48
    case .hmacSHA512: 64
    default: nil
    }
  }

  /// The key-encryption key length in bytes of A128KW, A192KW and A256KW (RFC 9053 §6.2.1); `nil`
  /// for every other algorithm.
  var keyWrapLength: Int? {
    switch self {
    case .a128KW: 16
    case .a192KW: 24
    case .a256KW: 32
    default: nil
    }
  }
}
