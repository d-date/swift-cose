import CBOR
import COSE
import CWT
import Crypto

import Foundation

/// A content key without the AEAD: it returns the fixed ciphertext or plaintext, so the package's own work is what is timed.
struct NullContentKey: COSEContentKey {
  let plaintext: Data
  let ciphertext: Data
  func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data { ciphertext }
  func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data { plaintext }
}

/// `NullContentKey` with a Base IV that is a slice of a larger buffer, so that reading it retains the buffer, as a Base IV decoded from a larger message does.
struct NullBaseIVKey: COSEContentKey {
  let plaintext: Data
  let ciphertext: Data
  let baseIV: Data?
  func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data { ciphertext }
  func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data { plaintext }
}

/// An authenticator without the HMAC: it returns the fixed tag and accepts it.
struct FixedTagAuthenticator: COSEAuthenticator {
  let tag: Data
  func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data { tag }
  func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool { tag == self.tag }
}

/// What one encryption or MAC fixture is made of.
struct Material: Sendable {
  let key: SymmetricKey
  let content: Data
  let aad: Data
  /// The nonce that swift-crypto gets, which for a Partial IV is already XORed into the Base IV.
  let iv: Data
  let keyID: Data
  /// The message the decrypt or verify workloads read, and that the producers must write again.
  let wire: Data
  let allowed: Set<COSEAlgorithm>
}

/// A decrypt or verify case, and the producers that write its message with the real key and with the null one.
struct Sealed: Sendable {
  let material: Material
  let reading: Case
  let seal: @Sendable () throws -> Data
  let sealNull: @Sendable () throws -> Data
}

func aesOpen(_ sealed: Data, key: SymmetricKey, iv: Data, aad: Data) throws -> Int {
  let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
  return try AES.GCM.open(box, using: key, authenticating: aad).count
}

func aesSeal(_ plaintext: Data, key: SymmetricKey, iv: Data, aad: Data) throws -> Int {
  let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: iv), authenticating: aad)
  return box.ciphertext.count + box.tag.count
}

/// The work a producer returns: it depends on every byte it wrote.
func producedWork(_ wire: Data) -> Int { Int(truncatingIfNeeded: fnv(wire) & 0xFFFF) + wire.count }

/// Builds a `Sealed` once per process and checks, before the first timed run, that both producers write the fixture's bytes.
final class LazySealed {
  let name: String
  let build: () -> Sealed
  private var built: Sealed?

  init(_ name: String, build: @escaping () -> Sealed) {
    self.name = name
    self.build = build
  }

  func get() -> Sealed {
    if let built { return built }
    let made = build()
    do {
      if try made.seal() != made.material.wire { fail("\(name): seal wrote other bytes than the fixture") }
      if try made.sealNull() != made.material.wire { fail("\(name): null seal wrote other bytes than the fixture") }
    } catch { fail("\(name): \(error)") }
    built = made
    return made
  }
}

/// Registers the five reading workloads of `registerCase` and `/seal`, `/sealbare` and `/sealnull`: the producer, swift-crypto alone, and the producer with the crypto stubbed out.
func registerSealed(_ name: String, digest: UInt64, sealBare: @escaping (Material) throws -> Int, build: @escaping () -> Sealed) {
  let lazy = LazySealed(name, build: build)
  registerCase(name, digest: digest) { lazy.get().reading }
  register("\(name)/seal") { producedWork(try lazy.get().seal()) }
  register("\(name)/sealbare") { try sealBare(lazy.get().material) }
  register("\(name)/sealnull") { producedWork(try lazy.get().sealNull()) }
}

enum EncryptionFixtures {
  static let a256: Set<COSEAlgorithm> = [.a256GCM]

  static func claims() -> CWTClaims {
    var claims = CWTClaims()
    try! claims.set(.text("coap://as.example.com"), for: 1)
    try! claims.set(.text("erikw"), for: 2)
    try! claims.set(.text("coap://light.example.com"), for: 3)
    try! claims.set(.unsigned(1_444_064_944), for: 4)
    try! claims.set(.unsigned(1_443_944_944), for: 5)
    try! claims.set(.unsigned(1_443_944_944), for: 6)
    try! claims.set(.bytes(Data([0x0B, 0x71])), for: 7)
    return claims
  }

  static func directRecipient(_ keyID: Data) -> COSERecipient {
    let map = try! CBORMap([(COSELabel.algorithm.cborValue, COSEAlgorithm.direct.cborValue), (COSELabel.keyID.cborValue, .bytes(keyID))])
    return COSERecipient(headers: try! COSEHeaders(unprotected: map), ciphertext: Data())
  }

  /// 8a. COSE_Encrypt0, A256GCM, 256-byte plaintext, 16 bytes of external AAD.
  static func encrypt0() -> Sealed {
    var rng = SplitMix64(state: 0xE0_0001)
    let key = SymmetricKey(data: rng.bytes(32))
    let plaintext = rng.bytes(256)
    let aad = rng.bytes(16)
    let iv = rng.bytes(12)
    let wire = try! COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, externalAAD: aad, nonce: .iv(iv), using: key).encoded()
    let m = Material(key: key, content: plaintext, aad: aad, iv: iv, keyID: Data(), wire: wire, allowed: a256)
    let message = try! COSEEncrypt0(decoding: m.wire)
    let sealed = message.ciphertext!
    let structure = message.additionalAuthenticatedData(externalAAD: m.aad)
    let null = NullContentKey(plaintext: m.content, ciphertext: sealed)
    let bad = Fixtures.flipLast(m.wire)
    let reading = Case(
      verify: { try COSEEncrypt0(decoding: m.wire).decrypt(using: m.key, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      parse: { try COSEEncrypt0(decoding: m.wire).ciphertext?.count ?? 0 },
      decode: { try topLevelItems(m.wire) },
      bare: { try aesOpen(sealed, key: m.key, iv: m.iv, aad: structure) },
      nullCrypto: { try COSEEncrypt0(decoding: m.wire).decrypt(using: null, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      tampered: { try COSEEncrypt0(decoding: bad).decrypt(using: m.key, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      expectedWork: m.content.count,
      digest: fnv(m.wire)
    )
    return Sealed(
      material: m,
      reading: reading,
      seal: { try COSEEncrypt0.encrypt(plaintext: m.content, algorithm: .a256GCM, externalAAD: m.aad, nonce: .iv(m.iv), using: m.key).encoded() },
      sealNull: { try COSEEncrypt0.encrypt(plaintext: m.content, algorithm: .a256GCM, externalAAD: m.aad, nonce: .iv(m.iv), using: null).encoded() }
    )
  }

  /// 8b. COSE_Encrypt with one direct recipient that has a kid, A256GCM, 256-byte plaintext, external AAD.
  static func encryptDirect() -> Sealed {
    var rng = SplitMix64(state: 0xE0_0002)
    let key = SymmetricKey(data: rng.bytes(32))
    let plaintext = rng.bytes(256)
    let aad = rng.bytes(16)
    let iv = rng.bytes(12)
    let keyID = rng.bytes(16)
    let wire = try! COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, keyID: keyID, externalAAD: aad, nonce: .iv(iv), using: key).encoded()
    let m = Material(key: key, content: plaintext, aad: aad, iv: iv, keyID: keyID, wire: wire, allowed: a256)
    let message = try! COSEEncrypt(decoding: m.wire)
    let sealed = message.ciphertext!
    let structure = message.additionalAuthenticatedData(externalAAD: m.aad)
    let null = NullContentKey(plaintext: m.content, ciphertext: sealed)
    // The message ends with the recipient's empty ciphertext, so flip the content's tag instead.
    let bad = Fixtures.flipLast(of: sealed, in: m.wire)
    let reading = Case(
      verify: { try COSEEncrypt(decoding: m.wire).decrypt(using: m.key, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      parse: { try COSEEncrypt(decoding: m.wire).recipients.count },
      decode: { try topLevelItems(m.wire) },
      bare: { try aesOpen(sealed, key: m.key, iv: m.iv, aad: structure) },
      nullCrypto: { try COSEEncrypt(decoding: m.wire).decrypt(using: null, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      tampered: { try COSEEncrypt(decoding: bad).decrypt(using: m.key, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      expectedWork: m.content.count,
      digest: fnv(m.wire)
    )
    return Sealed(
      material: m,
      reading: reading,
      seal: {
        try COSEEncrypt.encrypt(plaintext: m.content, algorithm: .a256GCM, keyID: m.keyID, externalAAD: m.aad, nonce: .iv(m.iv), using: m.key).encoded()
      },
      sealNull: {
        try COSEEncrypt.encrypt(plaintext: m.content, algorithm: .a256GCM, keyID: m.keyID, externalAAD: m.aad, nonce: .iv(m.iv), using: null).encoded()
      }
    )
  }

  /// 9a. COSE_Mac with one direct recipient that has a kid, HMAC 256/256, 200-byte attached payload, external AAD.
  static func macDirect() -> Sealed {
    var rng = SplitMix64(state: 0xAC_0003)
    let key = SymmetricKey(data: rng.bytes(32))
    let payload = rng.bytes(200)
    let aad = rng.bytes(16)
    let keyID = rng.bytes(16)
    let recipients = [directRecipient(keyID)]
    let wire = try! COSEMac.authenticate(payload: payload, algorithm: .hmacSHA256, recipients: recipients, externalAAD: aad, using: key).encoded()
    let m = Material(key: key, content: payload, aad: aad, iv: Data(), keyID: keyID, wire: wire, allowed: Fixtures.hmac256)
    let message = try! COSEMac(decoding: m.wire)
    let structure = try! message.toBeMACed(externalAAD: m.aad)
    let tag = message.authenticationTag
    let null = FixedTagAuthenticator(tag: tag)
    // The message ends with the recipient's empty ciphertext, so flip the tag instead.
    let bad = Fixtures.flipLast(of: tag, in: m.wire)
    let reading = Case(
      verify: {
        let message = try COSEMac(decoding: m.wire)
        try message.verify(using: m.key, externalAAD: m.aad, allowedAlgorithms: m.allowed)
        return (message.payload?.count ?? 0) + message.authenticationTag.count
      },
      parse: { try COSEMac(decoding: m.wire).recipients.count },
      decode: { try topLevelItems(m.wire) },
      bare: {
        guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: structure, using: m.key) else { throw Refused() }
        return m.content.count + tag.count
      },
      nullCrypto: {
        let message = try COSEMac(decoding: m.wire)
        try message.verify(using: null, externalAAD: m.aad, allowedAlgorithms: m.allowed)
        return (message.payload?.count ?? 0) + message.authenticationTag.count
      },
      tampered: {
        try COSEMac(decoding: bad).verify(using: m.key, externalAAD: m.aad, allowedAlgorithms: m.allowed)
        return 0
      },
      expectedWork: m.content.count + 32,
      digest: fnv(m.wire)
    )
    return Sealed(
      material: m,
      reading: reading,
      seal: {
        try COSEMac.authenticate(payload: m.content, algorithm: .hmacSHA256, recipients: recipients, externalAAD: m.aad, using: m.key).encoded()
      },
      sealNull: {
        try COSEMac.authenticate(payload: m.content, algorithm: .hmacSHA256, recipients: recipients, externalAAD: m.aad, using: null).encoded()
      }
    )
  }

  /// 9b and 10a. An encrypted CWT: the claims of 6-cwt in a COSE_Encrypt0 (9b) or a COSE_Encrypt with a direct recipient (10a), A256GCM.
  static func cwt(recipient: Bool) -> Sealed {
    var rng = SplitMix64(state: recipient ? 0xC7_0005 : 0xC7_0004)
    let key = SymmetricKey(data: rng.bytes(32))
    let iv = rng.bytes(12)
    let keyID = rng.bytes(16)
    let content = CWTContent.claims(claims())
    let token =
      recipient
      ? try! CWT.encrypted(content, algorithm: .a256GCM, recipientKeyID: keyID, nonce: .iv(iv), using: key)
      : try! CWT.encrypted(content, algorithm: .a256GCM, nonce: .iv(iv), using: key)
    let m = Material(key: key, content: claims().encoded, aad: Data(), iv: iv, keyID: keyID, wire: token.encoded(), allowed: a256)
    let sealed: Data
    let structure: Data
    switch token {
    case .encrypt0(let message):
      sealed = message.ciphertext!
      structure = message.additionalAuthenticatedData()
    case .encrypt(let message):
      sealed = message.ciphertext!
      structure = message.additionalAuthenticatedData()
    default: fatalError("not encrypted")
    }
    let null = NullContentKey(plaintext: m.content, ciphertext: sealed)
    // A COSE_Encrypt ends with the recipient's empty ciphertext, so flip the content's tag in both forms.
    let bad = Fixtures.flipLast(of: sealed, in: m.wire)
    let now = Date(timeIntervalSince1970: 1_444_000_000)
    let options = CWT.VerificationOptions(allowedAlgorithms: m.allowed)
    let expected = claims().map.count
    let reading = Case(
      verify: { try CWT(decoding: m.wire).validatedClaims(using: .decryption(m.key), options: options, at: now).map.count },
      parse: {
        switch try CWT(decoding: m.wire) {
        case .encrypt0(let message): message.ciphertext?.count ?? 0
        case .encrypt(let message): message.ciphertext?.count ?? 0
        default: 0
        }
      },
      decode: { try topLevelItems(m.wire) },
      bare: {
        _ = try aesOpen(sealed, key: m.key, iv: m.iv, aad: structure)
        return expected
      },
      nullCrypto: { try CWT(decoding: m.wire).validatedClaims(using: .decryption(null), options: options, at: now).map.count },
      tampered: { try CWT(decoding: bad).validatedClaims(using: .decryption(m.key), options: options, at: now).map.count },
      expectedWork: expected,
      digest: fnv(m.wire)
    )
    return Sealed(
      material: m,
      reading: reading,
      seal: {
        recipient
          ? try CWT.encrypted(content, algorithm: .a256GCM, recipientKeyID: m.keyID, nonce: .iv(m.iv), using: m.key).encoded()
          : try CWT.encrypted(content, algorithm: .a256GCM, nonce: .iv(m.iv), using: m.key).encoded()
      },
      sealNull: {
        recipient
          ? try CWT.encrypted(content, algorithm: .a256GCM, recipientKeyID: m.keyID, nonce: .iv(m.iv), using: null).encoded()
          : try CWT.encrypted(content, algorithm: .a256GCM, nonce: .iv(m.iv), using: null).encoded()
      }
    )
  }

  /// 11 and 12. COSE_Encrypt0 as in 8a, under a key with a 12-byte Base IV: with a full IV (11), which the Base IV leaves as it is, and with a 2-byte Partial IV (12), which is XORed into it.
  ///
  /// The real key is the `contentKey()` of a `COSEKey`, and the null key a `NullBaseIVKey`.
  static func encrypt0BaseIV(partialIV: Bool) -> Sealed {
    var rng = SplitMix64(state: partialIV ? 0xE0_0012 : 0xE0_0011)
    let key = SymmetricKey(data: rng.bytes(32))
    let plaintext = rng.bytes(256)
    let aad = rng.bytes(16)
    let buffer = rng.bytes(64)
    let baseIV = buffer[buffer.startIndex + 8..<buffer.startIndex + 20]
    let nonce = partialIV ? COSENonce.partialIV(Data([0x01, 0x02])) : .iv(rng.bytes(12))
    let contentKey = try! COSEKey.symmetric(key, baseIV: Data(baseIV)).contentKey()
    let message = try! COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, externalAAD: aad, nonce: nonce, using: contentKey)
    let iv = message.headers.iv ?? Data(zip(baseIV, Data(count: 10) + message.headers.partialIV!).map { $0 ^ $1 })
    let m = Material(key: key, content: plaintext, aad: aad, iv: iv, keyID: Data(), wire: message.encoded(), allowed: a256)
    let sealed = message.ciphertext!
    let structure = message.additionalAuthenticatedData(externalAAD: m.aad)
    let null = NullBaseIVKey(plaintext: m.content, ciphertext: sealed, baseIV: baseIV)
    let bad = Fixtures.flipLast(m.wire)
    let reading = Case(
      verify: { try COSEEncrypt0(decoding: m.wire).decrypt(using: contentKey, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      parse: { try COSEEncrypt0(decoding: m.wire).ciphertext?.count ?? 0 },
      decode: { try topLevelItems(m.wire) },
      bare: { try aesOpen(sealed, key: m.key, iv: m.iv, aad: structure) },
      nullCrypto: { try COSEEncrypt0(decoding: m.wire).decrypt(using: null, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      tampered: { try COSEEncrypt0(decoding: bad).decrypt(using: contentKey, externalAAD: m.aad, allowedAlgorithms: m.allowed).count },
      expectedWork: m.content.count,
      digest: fnv(m.wire)
    )
    return Sealed(
      material: m,
      reading: reading,
      seal: { try COSEEncrypt0.encrypt(plaintext: m.content, algorithm: .a256GCM, externalAAD: m.aad, nonce: nonce, using: contentKey).encoded() },
      sealNull: { try COSEEncrypt0.encrypt(plaintext: m.content, algorithm: .a256GCM, externalAAD: m.aad, nonce: nonce, using: null).encoded() }
    )
  }
}

func registerEncryption() {
  registerSealed("8a-encrypt0", digest: EncryptionExpectations.encrypt0, sealBare: SealBare.aes(encrypt0: true)) { EncryptionFixtures.encrypt0() }
  registerSealed("8b-encrypt-direct", digest: EncryptionExpectations.encryptDirect, sealBare: SealBare.aes(encrypt0: false)) {
    EncryptionFixtures.encryptDirect()
  }
  registerSealed("9a-mac-direct", digest: EncryptionExpectations.macDirect, sealBare: SealBare.hmac()) { EncryptionFixtures.macDirect() }
  registerSealed("9b-cwt-encrypt0", digest: EncryptionExpectations.cwtEncrypt0, sealBare: SealBare.aes(encrypt0: true)) {
    EncryptionFixtures.cwt(recipient: false)
  }
  registerSealed("10a-cwt-encrypt", digest: EncryptionExpectations.cwtEncrypt, sealBare: SealBare.aes(encrypt0: false)) {
    EncryptionFixtures.cwt(recipient: true)
  }
  registerSealed("11-encrypt0-baseiv", digest: EncryptionExpectations.encrypt0BaseIV, sealBare: SealBare.aes(encrypt0: true)) {
    EncryptionFixtures.encrypt0BaseIV(partialIV: false)
  }
  registerSealed("12-encrypt0-partialiv", digest: EncryptionExpectations.encrypt0PartialIV, sealBare: SealBare.aes(encrypt0: true)) {
    EncryptionFixtures.encrypt0BaseIV(partialIV: true)
  }
}

/// swift-crypto alone for the producers: the AEAD seal or the HMAC over the bytes the producer gives it, built once outside the timed runs, as `bare` does.
enum SealBare {
  final class Cache { var bytes: Data? }

  static func aes(encrypt0: Bool) -> (Material) throws -> Int {
    let cache = Cache()
    return { m in
      if cache.bytes == nil {
        cache.bytes =
          encrypt0
          ? try COSEEncrypt0(decoding: m.wire).additionalAuthenticatedData(externalAAD: m.aad)
          : try COSEEncrypt(decoding: m.wire).additionalAuthenticatedData(externalAAD: m.aad)
      }
      return try aesSeal(m.content, key: m.key, iv: m.iv, aad: cache.bytes!)
    }
  }

  static func hmac() -> (Material) throws -> Int {
    let cache = Cache()
    return { m in
      if cache.bytes == nil { cache.bytes = try COSEMac(decoding: m.wire).toBeMACed(externalAAD: m.aad) }
      return HMAC<SHA256>.authenticationCode(for: cache.bytes!, using: m.key).byteCount
    }
  }
}

enum EncryptionExpectations {
  static let encrypt0: UInt64 = 12_079_018_752_241_421_319
  static let encryptDirect: UInt64 = 10_458_058_153_472_177_894
  static let macDirect: UInt64 = 2_989_811_917_231_096_354
  static let cwtEncrypt0: UInt64 = 3_224_345_005_068_820_104
  static let cwtEncrypt: UInt64 = 17_324_613_708_000_336_222
  static let encrypt0BaseIV: UInt64 = 16_318_736_876_517_875_563
  static let encrypt0PartialIV: UInt64 = 1_903_082_490_882_647_208
}
