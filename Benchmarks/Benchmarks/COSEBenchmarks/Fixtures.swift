import CBOR
import COSE
import CWT
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

struct SplitMix64 {
  var state: UInt64

  mutating func next() -> UInt64 {
    state &+= 0x9E37_79B9_7F4A_7C15
    var z = state
    z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
    z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
    return z ^ (z >> 31)
  }

  mutating func bytes(_ count: Int) -> Data {
    Data((0..<count).map { _ in UInt8(truncatingIfNeeded: next() >> 24) })
  }
}

func fnv(_ data: some Sequence<UInt8>) -> UInt64 {
  data.reduce(0xCBF2_9CE4_8422_2325) { ($0 ^ UInt64($1)) &* 0x0000_0100_0000_01B3 }
}

/// One verification workload. Every closure does the work a consumer does for one message and returns a number that depends on what it read, so that the tally shows the work happened.
struct Case: Sendable {
  /// Parse, build the structure and verify.
  var verify: @Sendable () throws -> Int
  /// Parse only.
  var parse: @Sendable () throws -> Int
  /// swift-cbor decoding the same bytes into a tree, which is the floor of `parse`.
  var decode: @Sendable () throws -> Int
  /// The swift-crypto call alone, on the bytes the message would give it.
  var bare: @Sendable () throws -> Int
  /// `verify` with a verifier that accepts everything, so the crypto is out of the time.
  var nullCrypto: (@Sendable () throws -> Int)?
  /// A tampered copy of the message that `verify` has to refuse.
  var tampered: (@Sendable () throws -> Int)?
  /// What `verify` returns, and the digest of the deterministic bytes of the fixture.
  var expectedWork: Int
  var digest: UInt64
}

struct NullVerifier: COSEVerifier {
  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool { true }
}

struct NullAuthenticator: COSEAuthenticator {
  func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data { Data() }
  func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool { true }
}

struct Refused: Error {}

/// Decodes `data` with swift-cbor alone and counts the items directly under the top level.
func topLevelItems(_ data: Data) throws -> Int {
  switch try CBORValue(decoding: data) {
  case .tagged(_, let content): content.arrayValue?.count ?? 0
  case .array(let items): items.count
  case .map(let map): map.count
  default: 0
  }
}

enum Fixtures {
  static let es256: Set<COSEAlgorithm> = [.es256]
  static let hmac256: Set<COSEAlgorithm> = [.hmacSHA256]

  static func p256Key(seed: UInt64) -> P256.Signing.PrivateKey {
    var rng = SplitMix64(state: seed)
    return try! P256.Signing.PrivateKey(rawRepresentation: rng.bytes(32))
  }

  static func flipLast(_ data: Data) -> Data {
    var copy = data
    copy[copy.index(before: copy.endIndex)] ^= 1
    return copy
  }

  /// A copy of `data` with the last byte of `part` flipped, for a message whose last byte is not in its tag or ciphertext: the message still decodes, so only the cryptographic check can refuse it. `part` must occur in `data` exactly once.
  static func flipLast(of part: Data, in data: Data) -> Data {
    guard let range = data.range(of: part), data.range(of: part, options: .backwards) == range else {
      fatalError("the part does not occur in the message exactly once")
    }
    var copy = data
    copy[copy.index(before: range.upperBound)] ^= 1
    return copy
  }

  /// 1. mdoc issuerAuth: ES256, x5chain of two ~800-byte certificates in the unprotected header, a ~3 KB tag-24 MSO payload.
  static func issuerAuth() -> Case {
    var rng = SplitMix64(state: 0x15_5AE5)
    let key = p256Key(seed: 1)
    let certificates = [rng.bytes(812), rng.bytes(790)]
    let mso = CBORValue.tagged(24, .bytes(rng.bytes(3000))).encoded
    let message = try! COSESign1.sign(
      payload: mso,
      unprotected: try! CBORMap([(.unsigned(33), try! COSEHeaders.certificatesValue(certificates))]),
      using: key
    )
    let wire = message.encoded()
    let publicKey = key.publicKey
    let structure = try! message.toBeSigned()
    let signature = message.signature
    let bad = flipLast(wire)
    let allowed = es256
    let expected = mso.count + certificates.reduce(0) { $0 + $1.count }
    return Case(
      verify: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: publicKey, allowedAlgorithms: allowed)
        return (message.payload?.count ?? 0) + (try message.headers.x5chain()?.reduce(0) { $0 + $1.count } ?? 0)
      },
      parse: {
        let message = try COSESign1(decoding: wire)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      decode: { try topLevelItems(wire) },
      bare: {
        guard let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
          publicKey.isValidSignature(parsed, for: structure)
        else { throw Refused() }
        return expected
      },
      nullCrypto: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: NullVerifier(), allowedAlgorithms: allowed)
        return (message.payload?.count ?? 0) + (try message.headers.x5chain()?.reduce(0) { $0 + $1.count } ?? 0)
      },
      tampered: {
        let message = try COSESign1(decoding: bad)
        try message.verify(using: publicKey, allowedAlgorithms: allowed)
        return 0
      },
      expectedWork: expected,
      digest: fnv(mso) ^ fnv(certificates.joined())
    )
  }

  /// 2. DeviceMac: COSE_Mac0, HMAC 256/256, ~200-byte detached payload, external AAD.
  static func deviceMac() -> Case {
    var rng = SplitMix64(state: 0xDE_71CE)
    let key = SymmetricKey(data: rng.bytes(32))
    let payload = rng.bytes(200)
    let aad = rng.bytes(32)
    let message = try! COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, externalAAD: aad, detach: true, using: key)
    let wire = message.encoded()
    let structure = try! message.toBeMACed(externalAAD: aad, detachedPayload: payload)
    let tag = message.authenticationTag
    let bad = flipLast(wire)
    let allowed = hmac256
    return Case(
      verify: {
        let message = try COSEMac0(decoding: wire)
        try message.verify(using: key, externalAAD: aad, detachedPayload: payload, allowedAlgorithms: allowed)
        return payload.count + message.authenticationTag.count
      },
      parse: {
        let message = try COSEMac0(decoding: wire)
        return message.authenticationTag.count
      },
      decode: { try topLevelItems(wire) },
      bare: {
        guard HMAC<SHA256>.isValidAuthenticationCode(tag, authenticating: structure, using: key) else { throw Refused() }
        return payload.count + tag.count
      },
      nullCrypto: {
        let message = try COSEMac0(decoding: wire)
        try message.verify(using: NullAuthenticator(), externalAAD: aad, detachedPayload: payload, allowedAlgorithms: allowed)
        return payload.count + message.authenticationTag.count
      },
      tampered: {
        let message = try COSEMac0(decoding: bad)
        try message.verify(using: key, externalAAD: aad, detachedPayload: payload, allowedAlgorithms: allowed)
        return 0
      },
      expectedWork: payload.count + 32,
      digest: fnv(payload) ^ fnv(aad)
    )
  }

  /// 3. DeviceSignature: COSE_Sign1, ES256, ~200-byte detached payload.
  static func deviceSignature() -> Case {
    var rng = SplitMix64(state: 0xDE_5167)
    let key = p256Key(seed: 3)
    let payload = rng.bytes(200)
    let message = try! COSESign1.sign(payload: payload, detach: true, using: key)
    let wire = message.encoded()
    let publicKey = key.publicKey
    let structure = try! message.toBeSigned(detachedPayload: payload)
    let signature = message.signature
    let bad = flipLast(wire)
    let allowed = es256
    return Case(
      verify: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: publicKey, detachedPayload: payload, allowedAlgorithms: allowed)
        return payload.count + message.signature.count
      },
      parse: {
        let message = try COSESign1(decoding: wire)
        return message.signature.count
      },
      decode: { try topLevelItems(wire) },
      bare: {
        guard let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
          publicKey.isValidSignature(parsed, for: structure)
        else { throw Refused() }
        return payload.count + signature.count
      },
      nullCrypto: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: NullVerifier(), detachedPayload: payload, allowedAlgorithms: allowed)
        return payload.count + message.signature.count
      },
      tampered: {
        let message = try COSESign1(decoding: bad)
        try message.verify(using: publicKey, detachedPayload: payload, allowedAlgorithms: allowed)
        return 0
      },
      expectedWork: payload.count + 64,
      digest: fnv(payload)
    )
  }

  /// 4a. Ed25519 Sign1, attached 256-byte payload.
  static func ed25519() -> Case {
    var rng = SplitMix64(state: 0xED_2551)
    let key = try! Curve25519.Signing.PrivateKey(rawRepresentation: rng.bytes(32))
    let payload = rng.bytes(256)
    let message = try! COSESign1.sign(payload: payload, using: key)
    let wire = message.encoded()
    let publicKey = key.publicKey
    let structure = try! message.toBeSigned()
    let signature = message.signature
    let bad = flipLast(wire)
    let allowed: Set<COSEAlgorithm> = [.eddsa]
    return Case(
      verify: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: publicKey, allowedAlgorithms: allowed)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      parse: {
        let message = try COSESign1(decoding: wire)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      decode: { try topLevelItems(wire) },
      bare: {
        guard publicKey.isValidSignature(signature, for: structure) else { throw Refused() }
        return payload.count + signature.count
      },
      nullCrypto: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: NullVerifier(), allowedAlgorithms: allowed)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      tampered: {
        let message = try COSESign1(decoding: bad)
        try message.verify(using: publicKey, allowedAlgorithms: allowed)
        return 0
      },
      expectedWork: payload.count + 64,
      digest: fnv(payload)
    )
  }

  /// 4b. ML-DSA-65 Sign1, attached 256-byte payload.
  @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
  static func mldsa65() -> Case {
    var rng = SplitMix64(state: 0x3D_5A65)
    let key = try! MLDSA65.PrivateKey()
    let payload = rng.bytes(256)
    let message = try! COSESign1.sign(payload: payload, using: key)
    let wire = message.encoded()
    let publicKey = key.publicKey
    let structure = try! message.toBeSigned()
    let signature = message.signature
    let bad = flipLast(wire)
    let allowed: Set<COSEAlgorithm> = [.mldsa65]
    return Case(
      verify: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: publicKey, allowedAlgorithms: allowed)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      parse: {
        let message = try COSESign1(decoding: wire)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      decode: { try topLevelItems(wire) },
      bare: {
        guard publicKey.isValidSignature(signature, for: structure) else { throw Refused() }
        return payload.count + signature.count
      },
      nullCrypto: {
        let message = try COSESign1(decoding: wire)
        try message.verify(using: NullVerifier(), allowedAlgorithms: allowed)
        return (message.payload?.count ?? 0) + message.signature.count
      },
      tampered: {
        let message = try COSESign1(decoding: bad)
        try message.verify(using: publicKey, allowedAlgorithms: allowed)
        return 0
      },
      expectedWork: payload.count + signature.count,
      digest: fnv(payload)
    )
  }

  /// 5a. One EC2 P-256 COSE_Key with kid and alg: parse and convert to a swift-crypto public key.
  static func key() -> Case {
    var rng = SplitMix64(state: 0x4E_0001)
    let key = p256Key(seed: 5)
    let wire = try! COSEKey(key.publicKey, keyID: rng.bytes(16), algorithm: .es256).encoded
    let x963 = key.publicKey.x963Representation
    return Case(
      verify: {
        let key = try COSEKey(decoding: wire).p256PublicKey()
        return key.x963Representation.count
      },
      parse: {
        let key = try COSEKey(decoding: wire)
        return key.keyID?.count ?? 0
      },
      decode: { try topLevelItems(wire) },
      bare: {
        let key = try P256.Signing.PublicKey(x963Representation: x963)
        return key.x963Representation.count
      },
      nullCrypto: nil,
      tampered: nil,
      expectedWork: 65,
      digest: fnv(wire)
    )
  }

  /// 5b. A COSE_KeySet of 10 EC2 P-256 keys: parse and convert each.
  static func keySet() -> Case {
    var rng = SplitMix64(state: 0x4E_0010)
    let keys = (0..<10).map { p256Key(seed: 100 + UInt64($0)) }
    let set = COSEKeySet(keys: try! keys.map { try COSEKey($0.publicKey, keyID: rng.bytes(16), algorithm: .es256) })
    let wire = set.encoded
    let x963 = keys.map { $0.publicKey.x963Representation }
    return Case(
      verify: {
        var total = 0
        for key in try COSEKeySet(decoding: wire).keys { total += try key.p256PublicKey().x963Representation.count }
        return total
      },
      parse: {
        try COSEKeySet(decoding: wire).keys.count
      },
      decode: { try topLevelItems(wire) },
      bare: {
        var total = 0
        for raw in x963 { total += try P256.Signing.PublicKey(x963Representation: raw).x963Representation.count }
        return total
      },
      nullCrypto: nil,
      tampered: nil,
      expectedWork: 650,
      digest: fnv(wire)
    )
  }

  /// 6. A CWT shaped like RFC 8392 Appendix A.3: ES256 COSE_Sign1 over a claims set with iss, sub, aud, exp, nbf, iat and cti, and a kid in the unprotected header.
  static func cwt() -> Case {
    var rng = SplitMix64(state: 0xC7_0003)
    let key = p256Key(seed: 6)
    var claims = CWTClaims()
    try! claims.set(.text("coap://as.example.com"), for: 1)
    try! claims.set(.text("erikw"), for: 2)
    try! claims.set(.text("coap://light.example.com"), for: 3)
    try! claims.set(.unsigned(1_444_064_944), for: 4)
    try! claims.set(.unsigned(1_443_944_944), for: 5)
    try! claims.set(.unsigned(1_443_944_944), for: 6)
    try! claims.set(.bytes(Data([0x0B, 0x71])), for: 7)
    let message = try! COSESign1.sign(
      payload: claims.encoded,
      unprotected: try! CBORMap([(.unsigned(4), .bytes(rng.bytes(32)))]),
      using: key
    )
    let wire = message.encoded()
    let publicKey = key.publicKey
    let structure = try! message.toBeSigned()
    let signature = message.signature
    let bad = flipLast(wire)
    let now = Date(timeIntervalSince1970: 1_444_000_000)
    let allowed = es256
    let expected = claims.map.count
    return Case(
      verify: {
        let token = try CWT(decoding: wire)
        let claims = try token.validatedClaims(
          using: .signature(publicKey),
          options: CWT.VerificationOptions(allowedAlgorithms: allowed),
          at: now
        )
        return claims.map.count
      },
      parse: {
        let token = try CWT(decoding: wire)
        return token.payload?.count ?? 0
      },
      decode: { try topLevelItems(wire) },
      bare: {
        guard let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
          publicKey.isValidSignature(parsed, for: structure)
        else { throw Refused() }
        return expected
      },
      nullCrypto: {
        let token = try CWT(decoding: wire)
        let claims = try token.validatedClaims(
          using: .signature(NullVerifier()),
          options: CWT.VerificationOptions(allowedAlgorithms: allowed),
          at: now
        )
        return claims.map.count
      },
      tampered: {
        let token = try CWT(decoding: bad)
        _ = try token.validatedClaims(using: .signature(publicKey), options: CWT.VerificationOptions(allowedAlgorithms: allowed), at: now)
        return 0
      },
      expectedWork: expected,
      digest: fnv(wire.prefix(wire.count - 64))
    )
  }
}
