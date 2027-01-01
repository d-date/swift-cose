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
  /// Keys of 16, 24 and 32 bytes, for AES-GCM, key wrap and direct+HKDF, and of 64 for HMAC 512/512.
  static let recipientKeys = [16, 24, 32, 64].map { SymmetricKey(data: Data(repeating: 4, count: $0)) }
  /// Every content, MAC and recipient algorithm, so no input stops at `allowedAlgorithms`, and
  /// HMAC 256/64 and ECDH-ES in a COSE_Mac are read.
  static let recipientAlgorithms: Set<COSEAlgorithm> = macAlgorithms.union([
    .a128GCM, .a192GCM, .a256GCM, .chaCha20Poly1305, .direct, .a128KW, .a192KW, .a256KW, .directHKDFSHA256, .directHKDFSHA512,
    .ecdhESHKDF256, .ecdhESHKDF512, .ecdhSSHKDF256, .ecdhSSHKDF512, .ecdhESA128KW, .ecdhESA192KW, .ecdhESA256KW,
    .ecdhSSA128KW, .ecdhSSA192KW, .ecdhSSA256KW,
  ])
  /// A sender's static key, so ECDH-SS inputs pass the senderKey check.
  static let senderKey = try! COSEKey(verifier)
}

/// Reads and checks every countersignature on `target`, and those on them. Putting the first
/// one back must give `target` again.
private func checkCountersignatures<Target: COSECountersignable & Hashable>(_ target: Target) {
  let detached: [Data?] = [nil, Data()]
  _ = try? target.abbreviatedCountersignature()
  for payload in detached {
    _ = try? target.verifyAbbreviatedCountersignature(using: Keys.verifier, algorithm: .es256, detachedPayload: payload)
  }
  for countersignature in (try? target.v1Countersignatures()) ?? [] {
    for payload in detached {
      _ = try? target.verifyV1Countersignature(countersignature, using: Keys.verifier, detachedPayload: payload, requireProtectedAlgorithm: false)
    }
  }
  _ = try? target.verifyV1Countersignature(at: 0, using: Keys.verifier, requireProtectedAlgorithm: false)
  _ = try? target.verifyCountersignature(at: 0, using: Keys.verifier, requireProtectedAlgorithm: false)
  guard let countersignatures = try? target.countersignatures() else { return }
  for countersignature in countersignatures {
    for payload in detached {
      _ = try? target.verifyCountersignature(countersignature, using: Keys.verifier, detachedPayload: payload, requireProtectedAlgorithm: false)
    }
    checkCountersignatures(countersignature)
  }
  if let first = countersignatures.first {
    precondition((try? target.replacingCountersignature(at: 0, with: first)) == target, "Putting back a countersignature changed \(target)")
  }
}

private func checkCountersignatures(of recipients: [COSERecipient]) {
  for recipient in recipients {
    checkCountersignatures(recipient)
    checkCountersignatures(of: recipient.recipients ?? [])
  }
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
  roundTrip({ try COSECountersignature(decoding: $0) }, { $0.encoded() })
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
    for index in message.recipients.indices {
      for key in Keys.recipientKeys {
        _ = try? message.decrypt(
          recipientAt: index,
          using: key,
          detachedCiphertext: message.ciphertext == nil ? Data() : nil,
          requireProtectedAlgorithm: false,
          allowedAlgorithms: Keys.recipientAlgorithms
        )
      }
      // The gates that only a nil allowedAlgorithms opens, and the senderKey path of ECDH-SS.
      let detached = message.ciphertext == nil ? Data() : nil
      _ = try? message.decrypt(recipientAt: index, using: Keys.recipientKeys[2], detachedCiphertext: detached, requireProtectedAlgorithm: false)
      _ = try? message.decrypt(
        recipientAt: index,
        using: Keys.recipientKeys[2],
        senderKey: Keys.senderKey,
        detachedCiphertext: detached,
        requireProtectedAlgorithm: false,
        allowedAlgorithms: Keys.recipientAlgorithms
      )
    }
  }
  if let message = try? COSEMac(decoding: bytes) {
    for index in message.recipients.indices {
      for key in Keys.recipientKeys {
        _ = try? message.verify(
          recipientAt: index,
          using: key,
          detachedPayload: message.payload == nil ? Data() : nil,
          requireProtectedAlgorithm: false,
          allowedAlgorithms: Keys.recipientAlgorithms
        )
      }
      let detached = message.payload == nil ? Data() : nil
      _ = try? message.verify(recipientAt: index, using: Keys.recipientKeys[2], detachedPayload: detached, requireProtectedAlgorithm: false)
      _ = try? message.verify(
        recipientAt: index,
        using: Keys.recipientKeys[2],
        senderKey: Keys.senderKey,
        detachedPayload: detached,
        requireProtectedAlgorithm: false,
        allowedAlgorithms: Keys.recipientAlgorithms
      )
    }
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
  if let message = try? COSESign1(decoding: bytes) { checkCountersignatures(message) }
  if let message = try? COSESign(decoding: bytes) {
    checkCountersignatures(message)
    for signature in message.signatures { checkCountersignatures(signature) }
  }
  if let message = try? COSEMac0(decoding: bytes) { checkCountersignatures(message) }
  if let message = try? COSEMac(decoding: bytes) {
    checkCountersignatures(message)
    checkCountersignatures(of: message.recipients)
  }
  if let message = try? COSEEncrypt0(decoding: bytes) { checkCountersignatures(message) }
  if let message = try? COSEEncrypt(decoding: bytes) {
    checkCountersignatures(message)
    checkCountersignatures(of: message.recipients)
  }
  if let countersignature = try? COSECountersignature(decoding: bytes) { checkCountersignatures(countersignature) }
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
