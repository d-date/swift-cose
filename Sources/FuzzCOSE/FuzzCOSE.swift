import COSE
import CWT
import Crypto
import Foundation

private enum Keys {
  static let verifier = P256.Signing.PrivateKey().publicKey
  static let authenticator = SymmetricKey(data: Data(repeating: 1, count: 32))
  /// Every HMAC the key can check, so inputs with HMAC 256/64 still reach the tag compare.
  static let macAlgorithms: Set<COSEAlgorithm> = [.hmacSHA256Truncated64, .hmacSHA256, .hmacSHA384, .hmacSHA512]
  /// A 32-byte key, so A256GCM and ChaCha20/Poly1305 inputs reach the tag check, with a Base IV
  /// for inputs that carry a Partial IV.
  static let contentKey = try! COSEKey.symmetric(SymmetricKey(data: Data(repeating: 2, count: 32)), baseIV: Data(repeating: 3, count: 12)).contentKey()
}

#if FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
  @c(LLVMFuzzerTestOneInput)
#endif
public func fuzzCOSE(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
  let bytes = Data(bytes: data, count: size)

  func roundTrip<Message: Hashable>(_ parse: (Data) throws -> Message, _ encode: (Message) -> Data) {
    guard let message = try? parse(bytes) else { return }
    let encoded = encode(message)
    guard let again = try? parse(encoded), again == message, encode(again) == encoded else {
      preconditionFailure("Re-encoding \(bytes as NSData) did not parse back to the same message")
    }
  }

  roundTrip({ try COSESign1(decoding: $0) }, { $0.encoded() })
  roundTrip({ try COSESign(decoding: $0) }, { $0.encoded() })
  roundTrip({ try COSEMac0(decoding: $0) }, { $0.encoded() })
  roundTrip({ try COSEMac(decoding: $0) }, { $0.encoded() })
  roundTrip({ try COSEEncrypt0(decoding: $0) }, { $0.encoded() })
  roundTrip({ try COSEEncrypt(decoding: $0) }, { $0.encoded() })
  roundTrip({ try CWT(decoding: $0) }, { $0.encoded() })
  roundTrip({ try CWTClaims(decoding: $0) }, { $0.encoded })
  roundTrip({ try CWTContent(plaintext: $0) }, { $0.encoded })
  roundTrip({ try COSEKey(decoding: $0) }, { $0.encoded })
  roundTrip({ try COSEKeySet(decoding: $0) }, { $0.encoded })

  if let message = try? COSESign1(decoding: bytes) {
    _ = try? message.verify(using: Keys.verifier, detachedPayload: message.payload == nil ? Data() : nil, requireProtectedAlgorithm: false)
  }
  if let message = try? COSEMac0(decoding: bytes) {
    _ = try? message.verify(
      using: Keys.authenticator,
      detachedPayload: message.payload == nil ? Data() : nil,
      requireProtectedAlgorithm: false,
      allowedAlgorithms: Keys.macAlgorithms
    )
  }
  if let message = try? COSEEncrypt0(decoding: bytes) {
    _ = try? message.decrypt(using: Keys.contentKey, detachedCiphertext: message.ciphertext == nil ? Data() : nil, requireProtectedAlgorithm: false)
  }
  if let message = try? COSEEncrypt(decoding: bytes) {
    _ = try? message.decrypt(using: Keys.contentKey, detachedCiphertext: message.ciphertext == nil ? Data() : nil, requireProtectedAlgorithm: false)
  }
  func readX509(_ headers: COSEHeaders) {
    let certificates = (try? headers.x5chain()) ?? (try? headers.x5bag()) ?? nil
    if let thumbprint = (try? headers.x5t()) ?? nil {
      for certificate in certificates ?? [] { _ = try? thumbprint.matches(certificate: certificate) }
    }
    _ = try? headers.x5u()
  }

  if let message = try? COSESign1(decoding: bytes) { readX509(message.headers) }
  if let message = try? COSESign(decoding: bytes) {
    readX509(message.headers)
    for signature in message.signatures { readX509(signature.headers) }
  }
  for algorithm: COSEAlgorithm in [.sha1, .sha256Truncated64, .sha256, .sha512Truncated256, .shake128, .sha384, .sha512, .shake256] {
    precondition((try? algorithm.digest(of: bytes))?.count == algorithm.digestLength)
  }

  if let message = try? CWT(decoding: bytes) {
    _ = try? message.verifiedContent(using: .signature(Keys.verifier), options: .init(detachedPayload: message.payload == nil ? Data() : nil, requireProtectedAlgorithm: false))
    _ = try? message.verifiedContent(
      using: .authentication(Keys.authenticator),
      options: .init(detachedPayload: message.payload == nil ? Data() : nil, requireProtectedAlgorithm: false, allowedAlgorithms: Keys.macAlgorithms)
    )
    _ = try? message.verifiedContent(using: .decryption(Keys.contentKey), options: .init(requireProtectedAlgorithm: false))
  }
  if let key = try? COSEKey(decoding: bytes) {
    _ = try? key.p256PublicKey()
    _ = try? key.p384PublicKey()
    _ = try? key.p521PublicKey()
    _ = try? key.p256PrivateKey()
    _ = try? key.ed25519PublicKey()
    _ = try? key.symmetricKey()
    if #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) {
      _ = try? key.mldsa65PublicKey()
      _ = try? key.mldsa65PrivateKey()
      _ = try? key.mldsa87PrivateKey()
    }
  }
  return 0
}
