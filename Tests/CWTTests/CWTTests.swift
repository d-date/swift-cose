import CBOR
import COSE
import Crypto
import Foundation
import Testing

@testable import CWT

private func hex(_ string: String) -> Data {
  var data = Data()
  var index = string.startIndex
  while index < string.endIndex {
    let next = string.index(index, offsetBy: 2)
    data.append(UInt8(string[index..<next], radix: 16)!)
    index = next
  }
  return data
}

private let vectors: [String: String] = {
  let file = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "Vectors/rfc8392.json")
  return try! JSONDecoder().decode([String: String].self, from: Data(contentsOf: file))
}()

private func vector(_ name: String) -> Data { hex(vectors[name]!) }

private let signingKey = try! COSEKey(decoding: vector("ecdsaP256Key"))
/// The RFC 8392 MAC examples use HMAC 256/64, which only a key bound to it accepts by default.
/// The A.2.2 key's bytes say alg 10 (AES-CCM-16-64-128) where its diagnostic says 4 (RFC 8392 erratum 8655), so it is rewrapped.
private let macKey = try! COSEKey.symmetric(COSEKey(decoding: vector("symmetric256Key")).symmetricKey(), algorithm: .hmacSHA256Truncated64).authenticator()

/// Inside the validity window of the RFC examples (nbf 1443944944, exp 1444064944).
private let validNow = Date(timeIntervalSince1970: 1_444_000_000)

@Suite struct ClaimsSetTests {
  @Test func exampleClaimsSetA1() throws {
    let claims = try CWTClaims(decoding: vector("claimsSet"))
    #expect(claims.issuer == "coap://as.example.com")
    #expect(claims.subject == "erikw")
    #expect(claims.audience == ["coap://light.example.com"])
    #expect(claims.expirationTime == .integer(1_444_064_944))
    #expect(claims.notBefore == .integer(1_443_944_944))
    #expect(claims.issuedAt == .integer(1_443_944_944))
    #expect(claims.cwtID == hex("0b71"))
    #expect(claims.encoded == vector("claimsSet"))
  }

  @Test func builderWritesTheExampleBytes() {
    var claims = CWTClaims()
    claims.issuer = "coap://as.example.com"
    claims.subject = "erikw"
    claims.audience = ["coap://light.example.com"]
    claims.expirationTime = .integer(1_444_064_944)
    claims.notBefore = .integer(1_443_944_944)
    claims.issuedAt = .integer(1_443_944_944)
    claims.cwtID = hex("0b71")
    #expect(claims.encoded == vector("claimsSet"))
  }

  @Test func settingAClaimAgainKeepsItsPlaceAndNilRemovesIt() throws {
    var claims = try CWTClaims(decoding: vector("claimsSet"))
    claims.subject = "other"
    #expect(claims.map.keys == [1, 2, 3, 4, 5, 6, 7])
    #expect(claims.subject == "other")
    claims.subject = nil
    #expect(claims.map.keys == [1, 3, 4, 5, 6, 7])
  }

  @Test func audienceIsAStringOrAnArrayOfStrings() throws {
    var claims = CWTClaims()
    claims.audience = ["a"]
    #expect(claims.map[3] == "a")
    claims.audience = ["a", "b"]
    #expect(claims.map[3] == ["a", "b"])
    #expect(claims.audience == ["a", "b"])
    #expect(throws: CWTError.self) { try CWTClaims(.map([3: [1]])) }
  }

  @Test func anEmptyAudienceIsNoAudience() throws {
    var claims = CWTClaims()
    claims.audience = ["a"]
    claims.audience = []
    #expect(claims == CWTClaims())
    #expect(claims.audience == nil)
    let error = #expect(throws: CWTError.self) { try CWTClaims(decoding: hex("A10380")) }
    guard case .invalidFormat? = error else {
      Issue.record("an empty aud array should be invalidFormat, not \(String(describing: error))")
      return
    }
  }

  @Test func numericDatesAreIntegersOrFiniteFloats() throws {
    #expect(try CWTClaims(.map([4: .float(1.5)])).expirationTime == .fractional(1.5))
    #expect(try CWTClaims(.map([4: .double(-1)])).expirationTime == .fractional(-1))
    #expect(try CWTClaims(.map([4: -5])).expirationTime == .integer(-5))
    for bad: CBORValue in [.double(.nan), .double(.infinity), "x", .tagged(1, 1), .unsigned(UInt64.max)] {
      #expect(throws: CWTError.self) { try CWTClaims(.map([4: bad])) }
    }
    #expect(CWTNumericDate(Date(timeIntervalSince1970: 7)) == .integer(7))
    #expect(CWTNumericDate(Date(timeIntervalSince1970: 7.5)) == .fractional(7.5))
    var claims = CWTClaims()
    for label: COSELabel in [4, 5, 6] {
      #expect(throws: CWTError.self) { try claims.set(.double(.infinity), for: label) }
    }
  }

  // Exit tests are not available on iOS, tvOS, watchOS, visionOS, WASI and Android.
  #if os(macOS) || os(Linux) || os(FreeBSD) || os(OpenBSD) || os(Windows)
    @Test(arguments: [Double.nan, .infinity, -.infinity])
    func typedDateSettersStopTheProgramOnANonFiniteDate(seconds: Double) async {
      // Swift Testing 6.4.0 sends captured values to the child process as JSON, which cannot
      // encode NaN or an infinity, so the date crosses as its bit pattern.
      await #expect(processExitsWith: .failure) { [bits = seconds.bitPattern as UInt64] in
        var claims = CWTClaims()
        claims.expirationTime = .fractional(Double(bitPattern: bits))
        _ = claims.encoded
      }
      await #expect(processExitsWith: .failure) { [bits = seconds.bitPattern as UInt64] in
        var claims = CWTClaims()
        claims.notBefore = .fractional(Double(bitPattern: bits))
        _ = claims.encoded
      }
      await #expect(processExitsWith: .failure) { [bits = seconds.bitPattern as UInt64] in
        var claims = CWTClaims()
        claims.issuedAt = .fractional(Double(bitPattern: bits))
        _ = claims.encoded
      }
    }
  #endif

  @Test func registeredClaimsHaveTheirTypes() {
    for (key, bad): (CBORValue, CBORValue) in [(1, 1), (2, .bytes(Data())), (3, 1), (7, "x"), (7, 1)] {
      #expect(throws: CWTError.self) { try CWTClaims(.map([key: bad])) }
    }
  }

  @Test func unregisteredClaimsSurviveARoundTrip() throws {
    let bytes = CBORValue.map([1: "iss", 100: [1, 2], "custom": .map(["a": .bytes(hex("00"))]), -70: .null]).encoded
    var claims = try CWTClaims(decoding: bytes)
    #expect(claims[100] == [1, 2])
    #expect(claims["custom"]?["a"] == .bytes(hex("00")))
    #expect(try CWTClaims(decoding: claims.encoded) == claims)
    try claims.set(true, for: "flag")
    #expect(claims["flag"] == true)
    try claims.set(nil, for: 100)
    #expect(claims[100] == nil)
    #expect(throws: CWTError.self) { try claims.set(.text("x"), for: 4) }
  }

  @Test func claimKeysAreIntegersOrText() {
    #expect(throws: CWTError.self) { try CWTClaims(.map([.bytes(Data()): 1])) }
    #expect(throws: CWTError.self) { try CWTClaims(decoding: hex("A1F501")) }
  }

  @Test func nonMapPayloadIsRefused() {
    for bytes in ["80", "01", "6161", "40", "F6"] {
      #expect(throws: CWTError.self) { try CWTClaims(decoding: hex(bytes)) }
      #expect(throws: CWTError.self) { try CWTContent(plaintext: hex(bytes)) }
    }
  }

  @Test func floatingPointNumericDateA7() throws {
    let cwt = try CWT(decoding: vector("macedFloat"))
    guard case .claims(let claims) = try cwt.verifiedContent(using: .authentication(macKey)) else {
      Issue.record("not claims")
      return
    }
    #expect(claims.issuedAt == .fractional(1_443_944_944.5))
    #expect(claims.issuedAt?.date == Date(timeIntervalSince1970: 1_443_944_944.5))
    #expect(claims.encoded == hex("a106fb41d584367c200000"))
  }
}

@Suite struct TimeTests {
  private func claims(exp: CWTNumericDate? = nil, nbf: CWTNumericDate? = nil) -> CWTClaims {
    var claims = CWTClaims()
    claims.expirationTime = exp
    claims.notBefore = nbf
    return claims
  }

  private func at(_ seconds: Double) -> Date { Date(timeIntervalSince1970: seconds) }

  @Test func expiryBoundary() throws {
    let claims = claims(exp: .integer(1000))
    try claims.validateTime(at: at(999.5))
    #expect(throws: CWTError.expired) { try claims.validateTime(at: at(1000)) }
    #expect(throws: CWTError.expired) { try claims.validateTime(at: at(1001)) }
  }

  @Test func expiryLeeway() throws {
    let claims = claims(exp: .integer(1000))
    try claims.validateTime(at: at(1009.9), leeway: 10)
    #expect(throws: CWTError.expired) { try claims.validateTime(at: at(1010), leeway: 10) }
  }

  @Test func invalidTimeAndLeewayFailClosed() {
    let claims = claims(exp: .integer(1000), nbf: .integer(500))
    for now in [Double.nan, .infinity, -.infinity] {
      #expect(throws: CWTError.self) { try claims.validateTime(at: at(now)) }
      #expect(throws: CWTError.self) { try CWTClaims().validateTime(at: at(now)) }
    }
    for leeway in [-10, -0.5, Double.nan, .infinity, -.infinity] {
      #expect(throws: CWTError.self) { try claims.validateTime(at: at(700), leeway: leeway) }
      #expect(throws: CWTError.self) { try CWTClaims().validateTime(at: at(700), leeway: leeway) }
    }
    #expect(throws: Never.self) { try claims.validateTime(at: at(700), leeway: 0) }
  }

  @Test func issuedAtIsNotComparedWithNow() throws {
    var future = CWTClaims()
    future.issuedAt = .integer(2000)
    try future.validateTime(at: at(700))
  }

  @Test func notBeforeBoundary() throws {
    let claims = claims(nbf: .integer(1000))
    #expect(throws: CWTError.notYetValid) { try claims.validateTime(at: at(999.9)) }
    try claims.validateTime(at: at(1000))
    try claims.validateTime(at: at(1500))
  }

  @Test func notBeforeLeeway() throws {
    let claims = claims(nbf: .integer(1000))
    try claims.validateTime(at: at(990), leeway: 10)
    #expect(throws: CWTError.notYetValid) { try claims.validateTime(at: at(989.9), leeway: 10) }
  }

  @Test func fractionalDatesAndAbsentClaims() throws {
    try CWTClaims().validateTime(at: at(0))
    let claims = claims(exp: .fractional(1000.5), nbf: .fractional(500.5))
    try claims.validateTime(at: at(500.5))
    try claims.validateTime(at: at(1000.4))
    #expect(throws: CWTError.expired) { try claims.validateTime(at: at(1000.5)) }
  }
}

@Suite struct RFC8392Tests {
  @Test func signedA3() throws {
    let cwt = try CWT(decoding: vector("signed"))
    guard case .sign1(let message) = cwt else {
      Issue.record("not Sign1")
      return
    }
    #expect(message.headers.keyID == Data("AsymmetricECDSA256".utf8))
    #expect(cwt.encoded() == vector("signed"))

    let verifier = try signingKey.p256PublicKey()
    let claims = try cwt.validatedClaims(using: .signature(verifier), at: validNow)
    #expect(claims.encoded == vector("claimsSet"))
    #expect(claims.issuer == "coap://as.example.com")
  }

  @Test func signedA3RejectsTamperingAndWrongKey() throws {
    var bytes = vector("signed")
    bytes[bytes.count - 1] ^= 1
    let verifier = try signingKey.p256PublicKey()
    #expect(throws: CWTError.cose(.verificationFailed)) {
      try CWT(decoding: bytes).verifiedContent(using: .signature(verifier))
    }
    let other = P256.Signing.PrivateKey().publicKey
    #expect(throws: CWTError.cose(.verificationFailed)) {
      try CWT(decoding: vector("signed")).verifiedContent(using: .signature(other))
    }
  }

  @Test func allowedAlgorithmsReachTheCOSECheck() throws {
    let signed = try CWT(decoding: vector("signed"))
    let verifier = Verifier.signature(try signingKey.p256PublicKey())
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(.es256))) {
      try signed.verifiedContent(using: verifier, options: .init(allowedAlgorithms: [.esp256]))
    }
    _ = try signed.verifiedContent(using: verifier, options: .init(allowedAlgorithms: [.es256]))

    let maced = try CWT(decoding: vector("maced"))
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(.hmacSHA256Truncated64))) {
      try maced.verifiedContent(using: .authentication(macKey), options: .init(allowedAlgorithms: [.hmacSHA256]))
    }
  }

  @Test func signedA3TimeWindow() throws {
    let cwt = try CWT(decoding: vector("signed"))
    let verifier = Verifier.signature(try signingKey.p256PublicKey())
    #expect(throws: CWTError.expired) { try cwt.validatedClaims(using: verifier, at: Date(timeIntervalSince1970: 1_444_064_944)) }
    try cwt.validatedClaims(using: verifier, at: Date(timeIntervalSince1970: 1_444_064_944), leeway: 1)
    #expect(throws: CWTError.notYetValid) { try cwt.validatedClaims(using: verifier, at: Date(timeIntervalSince1970: 1_443_944_943)) }
    try cwt.validatedClaims(using: verifier, at: Date(timeIntervalSince1970: 1_443_944_944))
  }

  @Test func macedA4WithCWTTag() throws {
    let cwt = try CWT(decoding: vector("maced"))
    guard case .mac0 = cwt else {
      Issue.record("not Mac0")
      return
    }
    #expect(cwt.encoded(cwtTagged: true) == vector("maced"))
    #expect(cwt.encoded() == vector("maced").dropFirst(2))
    let claims = try cwt.validatedClaims(using: .authentication(macKey), at: validNow)
    #expect(claims.encoded == vector("claimsSet"))
    #expect(throws: CWTError.cose(.verificationFailed)) {
      try cwt.verifiedContent(using: .authentication(SymmetricKey(data: Data(repeating: 1, count: 32))), options: .init(allowedAlgorithms: [.hmacSHA256Truncated64]))
    }
  }

  @Test func encryptedA5IsReadAsItsStructure() throws {
    let cwt = try CWT(decoding: vector("encrypted"))
    guard case .encrypt0(let message) = cwt else {
      Issue.record("not Encrypt0")
      return
    }
    #expect(try message.headers.algorithm() == COSEAlgorithm(10))
    #expect(message.headers.iv == hex("99a0d7846e762c49ffe8a63e0b"))
    #expect(message.ciphertext?.count == 0x58)
    #expect(cwt.encoded() == vector("encrypted"))
    #expect(cwt.payload == nil)
    #expect(throws: CWTError.self) { try cwt.verifiedContent(using: .authentication(macKey)) }
  }

  /// A.5 and A.6 are AES-CCM-16-64-128, which this package does not decrypt, so their plaintext
  /// is not checked here. `decrypt` refuses alg 10 before the key is used, so a COSE_Key and a
  /// bare key fail alike.
  @Test func encryptedA5AndNestedA6AreRefusedAsAESCCM() throws {
    let key = try COSEKey(decoding: vector("symmetric128Key"))
    for name in ["encrypted", "nested"] {
      let cwt = try CWT(decoding: vector(name))
      #expect(throws: CWTError.cose(.unsupportedAlgorithm(10))) { try cwt.verifiedContent(using: .decryption(key.contentKey())) }
      #expect(throws: CWTError.cose(.unsupportedAlgorithm(10))) { try cwt.verifiedContent(using: .decryption(key.symmetricKey())) }
    }
  }

  /// A.5 is AES-CCM, which this package does not decrypt, so the A.1 claims go under A256GCM.
  @Test func anEncryptedCWTIsDecryptedByTheCOSEMessageItWraps() throws {
    let key = try COSEKey(decoding: vector("symmetric256Key")).symmetricKey()
    let sealed = try COSEEncrypt0.encrypt(plaintext: vector("claimsSet"), algorithm: .a256GCM, using: key)
    let cwt = try CWT(decoding: CWT.encrypt0(sealed).encoded(cwtTagged: true))
    guard case .encrypt0(let message) = cwt else {
      Issue.record("not Encrypt0")
      return
    }
    #expect(try CWTContent(plaintext: message.decrypt(using: key)) == .claims(CWTClaims(decoding: vector("claimsSet"))))
  }

  @Test func nestedA6() throws {
    let cwt = try CWT(decoding: vector("nested"))
    #expect(cwt.kind == .encrypt0)
    #expect(cwt.encoded() == vector("nested"))

    let content = try CWTContent(plaintext: vector("signed"))
    guard case .nested(let inner) = content else {
      Issue.record("not nested")
      return
    }
    #expect(inner.kind == .sign1)
    #expect(content.encoded == vector("signed"))
    let claims = try inner.validatedClaims(using: .signature(try signingKey.p256PublicKey()), at: validNow)
    #expect(claims.encoded == vector("claimsSet"))
  }
}

private typealias Verifier = CWT.Verifier

@Suite struct CWTMessageTests {
  private let claims: CWTClaims = {
    var claims = CWTClaims()
    claims.issuer = "me"
    claims.expirationTime = .integer(2000)
    return claims
  }()

  @Test func cwtTagIsAddedAndStripped() throws {
    let key = P256.Signing.PrivateKey()
    let cwt = try CWT.signed(.claims(claims), using: key)
    let plain = cwt.cborValue()
    let withTag = cwt.cborValue(cwtTagged: true)
    #expect(plain.taggedValue(18) != nil)
    #expect(withTag.taggedValue(61) == plain)
    #expect(try CWT(withTag) == cwt)
    #expect(try CWT(plain) == cwt)
    #expect(try CWT(decoding: cwt.encoded(cwtTagged: true)) == cwt)
  }

  @Test func cwtTagAlwaysCarriesTheCOSETag() throws {
    let cwt = try CWT.signed(.claims(claims), using: P256.Signing.PrivateKey())
    let encoded = cwt.encoded(cwtTagged: true, coseTagged: false)
    #expect(encoded == cwt.encoded(cwtTagged: true))
    #expect(try CWT(decoding: encoded) == cwt)
    #expect(cwt.cborValue(cwtTagged: true, coseTagged: false).taggedValue(61)?.taggedValue(18) != nil)
  }

  @Test func decodingOptionsReachTheCOSEMessage() throws {
    let strict = CBORDecodingOptions(allowsIndefiniteLength: false)
    let sign1 = hex("84" + "44BF0126FF" + "A0F640")
    let value = try CBORValue(decoding: sign1)
    _ = try CWT(value, kind: .sign1)
    #expect(throws: CWTError.self) { try CWT(value, kind: .sign1, options: strict) }
    #expect(throws: CWTError.self) { try CWT(decoding: sign1, kind: .sign1, options: strict) }
    let nested = Data(CBORValue.tagged(18, value).encoded)
    _ = try CWTContent(plaintext: nested)
    #expect(throws: CWTError.self) { try CWTContent(plaintext: nested, options: strict) }
  }

  @Test func decodingOptionsReachTheVerifiedPayload() throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    let indefiniteClaims = hex("BF01626D65FF")
    let cwt = CWT.mac0(try COSEMac0.authenticate(payload: indefiniteClaims, algorithm: .hmacSHA256, using: key))
    _ = try cwt.validatedClaims(using: .authentication(key), at: Date(timeIntervalSince1970: 0))
    let strict = CWT.VerificationOptions(decodingOptions: CBORDecodingOptions(allowsIndefiniteLength: false))
    #expect(throws: CWTError.self) { try cwt.verifiedContent(using: .authentication(key), options: strict) }
  }

  @Test func untaggedCOSENeedsAKind() throws {
    let cwt = try CWT.signed(.claims(claims), using: P256.Signing.PrivateKey())
    let bare = cwt.cborValue(coseTagged: false)
    #expect(throws: CWTError.self) { try CWT(bare) }
    #expect(try CWT(bare, kind: .sign1) == cwt)
    #expect(throws: CWTError.self) { try CWT(cwt.cborValue(), kind: .mac0) }
    #expect(throws: CWTError.self) { try CWT(.tagged(61, bare)) }
    #expect(throws: CWTError.self) { try CWT(.tagged(61, .tagged(61, cwt.cborValue()))) }
    #expect(throws: CWTError.self) { try CWT(.tagged(1, bare), kind: .sign1) }
  }

  @Test func signAndVerifyEveryMessageKind() throws {
    let key = P256.Signing.PrivateKey()
    let sign = try COSESign.sign(payload: claims.encoded, signers: [.init(key)])
    let content = try CWT.sign(sign).verifiedContent(using: .signature(key.publicKey))
    #expect(content == .claims(claims))
    #expect(throws: CWTError.self) {
      try CWT.sign(sign).verifiedContent(using: .signature(key.publicKey), options: .init(signatureIndex: 1))
    }

    let secret = SymmetricKey(size: .bits256)
    let recipient = COSERecipient(headers: try COSEHeaders(unprotected: [1: -6]), ciphertext: Data())
    let mac = try COSEMac.authenticate(payload: claims.encoded, algorithm: .hmacSHA256, recipients: [recipient], using: secret)
    #expect(try CWT.mac(mac).verifiedContent(using: .authentication(secret)) == .claims(claims))

    let mac0 = try CWT.authenticated(.claims(claims), algorithm: .hmacSHA256, using: secret)
    #expect(try mac0.verifiedContent(using: .authentication(secret)) == .claims(claims))
    #expect(throws: CWTError.cose(.verificationFailed)) { try mac0.verifiedContent(using: .authentication(SymmetricKey(size: .bits256))) }
  }

  @Test func aPrivateKeyWithOnlyDVerifiesWhatItSigned() throws {
    let key = try COSEKey(parameters: [1: 2, -1: 1, -4: .bytes(P256.Signing.PrivateKey().rawRepresentation)])
    let cwt = try CWT.signed(.claims(claims), using: key.signer())
    #expect(try cwt.verifiedContent(using: .signature(key.verifier())) == .claims(claims))
  }

  @Test func verifierMustFitTheMessage() throws {
    let key = P256.Signing.PrivateKey()
    let cwt = try CWT.signed(.claims(claims), using: key)
    #expect(throws: CWTError.self) { try cwt.verifiedContent(using: .authentication(SymmetricKey(size: .bits256))) }
  }

  @Test func detachedPayload() throws {
    let key = P256.Signing.PrivateKey()
    let cwt = try CWT.signed(.claims(claims), detach: true, using: key)
    #expect(cwt.payload == nil)
    #expect(throws: CWTError.self) { try cwt.verifiedContent(using: .signature(key.publicKey)) }
    let content = try cwt.verifiedContent(using: .signature(key.publicKey), options: .init(detachedPayload: claims.encoded))
    #expect(content == .claims(claims))
  }

  @Test func signedPayloadMustBeAClaimsSet() throws {
    let key = P256.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: CBORValue.array([1]).encoded, using: key)
    #expect(throws: CWTError.self) { try CWT.sign1(message).verifiedContent(using: .signature(key.publicKey)) }
  }

  @Test func nestedCWTs() throws {
    let innerKey = P256.Signing.PrivateKey()
    let outerKey = SymmetricKey(size: .bits256)
    let inner = try CWT.signed(.claims(claims), using: innerKey)
    let outer = try CWT.authenticated(.nested(inner), algorithm: .hmacSHA256, protected: [3: 61], using: outerKey)
    #expect(outer.declaresCWTContentType)
    #expect(!inner.declaresCWTContentType)

    let read = try CWT(decoding: outer.encoded(cwtTagged: true))
    guard case .nested(let found) = try read.verifiedContent(using: .authentication(outerKey)) else {
      Issue.record("not nested")
      return
    }
    #expect(found == inner)
    #expect(try found.validatedClaims(using: .signature(innerKey.publicKey), at: Date(timeIntervalSince1970: 1999)) == claims)
    #expect(throws: CWTError.self) { try read.validatedClaims(using: .authentication(outerKey), at: Date(timeIntervalSince1970: 0)) }

    let tagged = try CWTContent(plaintext: inner.encoded(cwtTagged: true))
    #expect(tagged == .nested(inner))
  }

  @Test func criticalHeadersAreChecked() throws {
    let key = P256.Signing.PrivateKey()
    let cwt = try CWT.signed(.claims(claims), protected: [2: [100], 100: 1], using: key)
    #expect(throws: CWTError.cose(.criticalHeaderNotUnderstood(100))) { try cwt.verifiedContent(using: .signature(key.publicKey)) }
    #expect(try cwt.verifiedContent(using: .signature(key.publicKey), options: .init(understoodCriticalLabels: [100])) == .claims(claims))
  }
}

@Suite struct IssuerAudienceTests {
  private let key = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let now = Date(timeIntervalSince1970: 1000)
  private let issuer = "coap://as.example.com"
  private let audience = "coap://light.example.com"

  /// A token MACed over `claims` as given, so a claim of the wrong type reaches the reader.
  private func token(_ claims: CBORMap) throws -> CWT {
    .mac0(try COSEMac0.authenticate(payload: CBORValue.map(claims).encoded, algorithm: .hmacSHA256, using: key))
  }

  private func validated(_ claims: CBORMap, issuer: String? = nil, audience: String? = nil) throws -> CWTClaims {
    try token(claims).validatedClaims(using: .authentication(key), at: now, issuer: issuer ?? self.issuer, audience: audience ?? self.audience)
  }

  @Test func issuerMustMatch() throws {
    let claims = try validated([1: .text(issuer), 3: .text(audience)])
    #expect(claims.issuer == issuer)
    for other in ["coap://other.example.com", "coap://AS.example.com", "COAP://as.example.com", ""] {
      #expect(throws: CWTError.issuerMismatch) { try validated([1: .text(other), 3: .text(audience)]) }
    }
    #expect(throws: CWTError.issuerMismatch) { try validated([1: .text(issuer), 3: .text(audience)], issuer: "coap://AS.example.com") }
    #expect(throws: CWTError.issuerMismatch) { try validated([3: .text(audience)]) }
    #expect(throws: CWTError.issuerMismatch) { try CWTClaims().validateIssuer(issuer) }
  }

  @Test func audienceIsTheStringOrAnElementOfTheArray() throws {
    _ = try validated([1: .text(issuer), 3: .text(audience)])
    _ = try validated([1: .text(issuer), 3: ["coap://a.example.com", .text(audience), "coap://b.example.com"]])
    _ = try validated([1: .text(issuer), 3: ["coap://a.example.com", .text(audience)]])
    _ = try validated([1: .text(issuer), 3: [.text(audience)]])
    for other: CBORValue in ["coap://other.example.com", "coap://Light.example.com", ["coap://a.example.com", "coap://LIGHT.example.com"], [.text(issuer)]] {
      #expect(throws: CWTError.audienceMismatch) { try validated([1: .text(issuer), 3: other]) }
    }
    #expect(throws: CWTError.audienceMismatch) { try validated([1: .text(issuer), 3: .text(audience)], audience: "coap://Light.example.com") }
    #expect(throws: CWTError.audienceMismatch) { try validated([1: .text(issuer)]) }
    #expect(throws: CWTError.audienceMismatch) { try CWTClaims().validateAudience(audience) }
  }

  @Test func valuesAreComparedByteForByte() throws {
    // Swift's == treats these as equal (canonical equivalence); RFC 7519 §2 allows no normalisation.
    #expect("\u{E9}" == "e\u{301}")
    #expect(throws: CWTError.issuerMismatch) { try validated([1: "\u{E9}", 3: .text(audience)], issuer: "e\u{301}") }
    #expect(throws: CWTError.audienceMismatch) { try validated([1: .text(issuer), 3: ["\u{E9}"]], audience: "e\u{301}") }
    let variants = ["coap://light.example.com/", "coap://light.example.com:5683", "coap://light.example.co%6D", "coap://light.example.com ", "coap://light.example.com."]
    for variant in variants {
      #expect(throws: CWTError.audienceMismatch) { try validated([1: .text(issuer), 3: .text(variant)]) }
      #expect(throws: CWTError.issuerMismatch) { try validated([1: .text(variant), 3: .text(audience)], issuer: audience) }
    }
  }

  @Test func aClaimOfTheWrongTypeNeverMatches() throws {
    let text = CBORValue.text(audience)
    let wrong: [CBORValue] = [.bytes(Data(audience.utf8)), .tagged(32, text), [text, 1], [[text]], [], .map([text: text]), 1, .null]
    for bad in wrong {
      // Each check would pass if `bad` were read as the text it wraps.
      let cases: [(claims: CBORMap, expected: String)] = [([1: .text(issuer), 3: bad], issuer), ([1: bad, 3: text], audience)]
      for (claims, expected) in cases {
        let error = #expect(throws: CWTError.self) { try validated(claims, issuer: expected) }
        guard case .invalidFormat? = error else {
          Issue.record("\(bad) should be refused as invalidFormat, not \(String(describing: error))")
          continue
        }
      }
      #expect(throws: CWTError.self) { try CWTClaims(.map([3: bad])) }
      var claims = CWTClaims()
      #expect(throws: CWTError.self) { try claims.set(bad, for: 3) }
      #expect(throws: CWTError.self) { try claims.set(bad, for: 1) }
    }
    // A raw item writes the text's bytes but is not text, so a Claims Set is never built around one.
    let raw = CBORValue.raw(try CBORRawItem(text.encoded))
    for bad: CBORValue in [raw, [raw]] {
      #expect(throws: CWTError.self) { try CWTClaims(.map([1: .text(issuer), 3: bad])) }
      var claims = CWTClaims()
      #expect(throws: CWTError.self) { try claims.set(bad, for: 3) }
    }
  }

  @Test func rfc8392AppendixA() throws {
    let claimsSet = try CWTClaims(decoding: vector("claimsSet"))
    try claimsSet.validateIssuer(issuer)
    try claimsSet.validateAudience(audience)

    let signed = try CWT(decoding: vector("signed"))
    let signature = Verifier.signature(try signingKey.p256PublicKey())
    #expect(try signed.validatedClaims(using: signature, at: validNow, issuer: issuer, audience: audience).encoded == vector("claimsSet"))
    let maced = try CWT(decoding: vector("maced"))
    #expect(try maced.validatedClaims(using: .authentication(macKey), at: validNow, issuer: issuer, audience: audience).encoded == vector("claimsSet"))

    #expect(throws: CWTError.issuerMismatch) { try signed.validatedClaims(using: signature, at: validNow, issuer: "coap://as.example.org", audience: audience) }
    #expect(throws: CWTError.issuerMismatch) { try signed.validatedClaims(using: signature, at: validNow, issuer: audience, audience: issuer) }
    #expect(throws: CWTError.audienceMismatch) { try signed.validatedClaims(using: signature, at: validNow, issuer: issuer, audience: "coap://light.example.org") }
    #expect(throws: CWTError.audienceMismatch) { try maced.validatedClaims(using: .authentication(macKey), at: validNow, issuer: issuer, audience: issuer) }

    // A.7 carries only iat.
    let float = try CWT(decoding: vector("macedFloat"))
    #expect(throws: CWTError.issuerMismatch) { try float.validatedClaims(using: .authentication(macKey), at: validNow, issuer: issuer, audience: audience) }
    #expect(throws: CWTError.audienceMismatch) { try float.validatedClaims(using: .authentication(macKey), at: validNow).validateAudience(audience) }
  }

  @Test func timeIsCheckedFirstThenIssuerThenAudience() throws {
    let signed = try CWT(decoding: vector("signed"))
    let signature = Verifier.signature(try signingKey.p256PublicKey())
    let exp = Date(timeIntervalSince1970: 1_444_064_944)
    let beforeNbf = Date(timeIntervalSince1970: 1_443_944_943)
    let wrong = "coap://other.example.com"
    #expect(throws: CWTError.expired) { try signed.validatedClaims(using: signature, at: exp, issuer: issuer, audience: audience) }
    #expect(throws: CWTError.expired) { try signed.validatedClaims(using: signature, at: exp, issuer: wrong, audience: wrong) }
    _ = try signed.validatedClaims(using: signature, at: exp, leeway: 1, issuer: issuer, audience: audience)
    #expect(throws: CWTError.issuerMismatch) { try signed.validatedClaims(using: signature, at: exp, leeway: 1, issuer: wrong, audience: audience) }
    #expect(throws: CWTError.notYetValid) { try signed.validatedClaims(using: signature, at: beforeNbf, issuer: issuer, audience: wrong) }
    #expect(throws: CWTError.audienceMismatch) { try signed.validatedClaims(using: signature, at: beforeNbf, leeway: 1, issuer: issuer, audience: wrong) }
    #expect(throws: CWTError.issuerMismatch) { try signed.validatedClaims(using: signature, at: validNow, issuer: wrong, audience: wrong) }
    let error = #expect(throws: CWTError.self) { try signed.validatedClaims(using: signature, at: validNow, leeway: -1, issuer: wrong, audience: wrong) }
    guard case .invalidFormat? = error else {
      Issue.record("a negative leeway should be invalidFormat, not \(String(describing: error))")
      return
    }
  }

  @Test func claimsAreCheckedOnlyAfterTheSignatureOrMAC() throws {
    let signature = Verifier.signature(try signingKey.p256PublicKey())
    var tampered = vector("signed")
    tampered[tampered.count - 1] ^= 1
    let wrong = "coap://other.example.com"
    #expect(throws: CWTError.cose(.verificationFailed)) { try CWT(decoding: tampered).validatedClaims(using: signature, at: validNow, issuer: issuer, audience: audience) }
    #expect(throws: CWTError.cose(.verificationFailed)) { try CWT(decoding: tampered).validatedClaims(using: signature, at: validNow, issuer: wrong, audience: wrong) }
    let other = Verifier.signature(try P256.Signing.PrivateKey(rawRepresentation: Data(repeating: 1, count: 32)).publicKey)
    #expect(throws: CWTError.cose(.verificationFailed)) { try CWT(decoding: vector("signed")).validatedClaims(using: other, at: validNow, issuer: issuer, audience: audience) }
    let otherKey = SymmetricKey(data: Data(repeating: 8, count: 32))
    #expect(throws: CWTError.cose(.verificationFailed)) { try token([1: .text(issuer), 3: .text(audience)]).validatedClaims(using: .authentication(otherKey), at: now, issuer: issuer, audience: audience) }
    #expect(throws: CWTError.cose(.verificationFailed)) { try token([1: .text(wrong), 3: .text(wrong)]).validatedClaims(using: .authentication(otherKey), at: now, issuer: issuer, audience: audience) }
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(.es256))) {
      try CWT(decoding: vector("signed")).validatedClaims(using: signature, options: .init(allowedAlgorithms: [.esp256]), at: validNow, issuer: issuer, audience: audience)
    }
    let outer = try CWT.authenticated(.nested(CWT(decoding: vector("signed"))), algorithm: .hmacSHA256, using: key)
    let error = #expect(throws: CWTError.self) { try outer.validatedClaims(using: .authentication(key), at: validNow, issuer: issuer, audience: audience) }
    guard case .invalidFormat? = error else {
      Issue.record("a nested CWT should be invalidFormat, not \(String(describing: error))")
      return
    }
  }
}

/// Encrypted CWTs (RFC 8392 §7), checked with `Verifier.decryption` and, nested, `Verifier.layers`.
@Suite struct EncryptedCWTTests {
  /// The `k` of the A.2.1 key. Its COSE_Key names AES-CCM-16-64-128, which this package does not
  /// decrypt, so the A.1 claims go under A128GCM with the same bytes.
  private let key = try! COSEKey(decoding: vector("symmetric128Key")).symmetricKey()
  private let otherKey = SymmetricKey(data: Data(repeating: 1, count: 16))
  /// The first 12 bytes of the A.5 IV.
  private let iv = hex("99a0d7846e762c49ffe8a63e")
  private let claims = try! CWTClaims(decoding: vector("claimsSet"))
  private let signed = try! CWT(decoding: vector("signed"))
  private let signature = Verifier.signature(try! signingKey.p256PublicKey())
  private let issuer = "coap://as.example.com"
  private let audience = "coap://light.example.com"

  /// Expects `body` to throw `expected`. Messages are not API, so only the case of an
  /// `invalidFormat` or `invalidKey` is compared.
  private func expect(_ body: () throws -> Any, throws expected: CWTError, sourceLocation: SourceLocation = #_sourceLocation) {
    func withoutMessage(_ error: CWTError) -> CWTError {
      switch error {
      case .invalidFormat: .invalidFormat("")
      case .cose(.invalidFormat): .cose(.invalidFormat(""))
      case .cose(.invalidKey): .cose(.invalidKey(""))
      default: error
      }
    }
    let error = #expect(throws: CWTError.self, sourceLocation: sourceLocation) { _ = try body() }
    #expect(error.map(withoutMessage) == withoutMessage(expected), sourceLocation: sourceLocation)
  }

  private func encrypt0(_ content: CWTContent, using key: SymmetricKey? = nil) throws -> CWT {
    try CWT.encrypted(content, algorithm: .a128GCM, nonce: .iv(iv), using: key ?? self.key)
  }

  /// `content` under A128GCM from each builder, so a check covers COSE_Encrypt0 and COSE_Encrypt.
  private func bothKinds(_ content: CWTContent, protected: CBORMap = CBORMap()) throws -> [CWT] {
    [
      try CWT.encrypted(content, algorithm: .a128GCM, protected: protected, using: key),
      try CWT.encrypted(content, algorithm: .a128GCM, protected: protected, recipientKeyID: nil, using: key),
    ]
  }

  // The expected bytes of both builders come from AES-GCM written over single-block
  // `openssl enc -aes-128-ecb` calls, not from swift-crypto.
  @Test func encrypt0IsTheA1ClaimsUnderA128GCM() throws {
    let token = try encrypt0(.claims(claims))
    let expected = hex(
      "d08343a10101a1054c99a0d7846e762c49ffe8a63e5860"
        + "31081d4580a9cb4a99645b60af7140fe4d19b181ec6c7f234f7177ba7cffefb28aeeae4a332c37d05945f929c23e31142ed44555112526fda033ccf126582d440ec520c230bcb035b6017d4e822581"
        + "b7ee463f9806a35b62780c54dc42a6b974"
    )
    #expect(token.encoded() == expected)
    let read = try CWT(decoding: token.encoded(cwtTagged: true))
    #expect(read == token)
    #expect(try read.verifiedContent(using: .decryption(key)) == .claims(claims))
    #expect(try read.validatedClaims(using: .decryption(key), at: validNow, issuer: issuer, audience: audience) == claims)
  }

  @Test func encryptHasOneDirectRecipient() throws {
    let token = try CWT.encrypted(.claims(claims), algorithm: .a128GCM, recipientKeyID: Data("Symmetric128".utf8), nonce: .iv(iv), using: key)
    let expected = hex(
      "d8608443a10101a1054c99a0d7846e762c49ffe8a63e5860"
        + "31081d4580a9cb4a99645b60af7140fe4d19b181ec6c7f234f7177ba7cffefb28aeeae4a332c37d05945f929c23e31142ed44555112526fda033ccf126582d440ec520c230bcb035b6017d4e822581"
        + "b7db9c600327910673a1d8def797986da0"
        + "818340a20125044c53796d6d6574726963313238" + "40"
    )
    #expect(token.encoded() == expected)
    let read = try CWT(decoding: token.encoded(cwtTagged: true))
    #expect(try read.validatedClaims(using: .decryption(key), at: validNow, issuer: issuer, audience: audience) == claims)

    // Without a key ID the recipient is [h'', {1: -6}, h''].
    let bare = try CWT.encrypted(.claims(claims), algorithm: .a128GCM, recipientKeyID: nil, using: key)
    #expect(bare.encoded().suffix(7) == hex("818340a1012540"))
    #expect(try bare.verifiedContent(using: .decryption(key)) == .claims(claims))
  }

  @Test func everyAEADAlgorithmRoundTrips() throws {
    let cases: [(COSEAlgorithm, Int)] = [(.a128GCM, 16), (.a192GCM, 24), (.a256GCM, 32), (.chaCha20Poly1305, 32)]
    for (algorithm, size) in cases {
      let key = SymmetricKey(data: Data(repeating: 9, count: size))
      let tokens = [
        try CWT.encrypted(.claims(claims), algorithm: algorithm, using: key),
        try CWT.encrypted(.claims(claims), algorithm: algorithm, recipientKeyID: nil, using: key),
      ]
      for token in tokens {
        let read = try CWT(decoding: token.encoded(cwtTagged: true))
        #expect(try read.headers.algorithm() == algorithm)
        #expect(try read.verifiedContent(using: .decryption(key)) == .claims(claims))
      }
    }
  }

  @Test func aCOSEKeyHoldsTheContentKeyToItsAlgAndKeyOps() throws {
    let token = try encrypt0(.claims(claims))
    let bound = try COSEKey.symmetric(key, algorithm: .a128GCM, keyOperations: [.decrypt]).contentKey()
    #expect(try token.verifiedContent(using: .decryption(bound)) == .claims(claims))
    expect({ try CWT.encrypted(.claims(claims), algorithm: .a128GCM, using: bound) }, throws: .cose(.invalidKey("")))
    let otherAlgorithm = try COSEKey.symmetric(key, algorithm: .a192GCM).contentKey()
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(.a128GCM))) { try token.verifiedContent(using: .decryption(otherAlgorithm)) }
    let encryptOnly = try COSEKey.symmetric(key, keyOperations: [.encrypt]).contentKey()
    expect({ try token.verifiedContent(using: .decryption(encryptOnly)) }, throws: .cose(.invalidKey("")))
  }

  @Test func aWrongKeyOrATamperedTokenDoesNotDecrypt() throws {
    let token = try encrypt0(.claims(claims))
    #expect(throws: CWTError.cose(.decryptionFailed)) { try token.verifiedContent(using: .decryption(otherKey)) }
    expect({ try token.verifiedContent(using: .decryption(SymmetricKey(data: Data(repeating: 1, count: 32)))) }, throws: .cose(.invalidKey("")))
    #expect(throws: CWTError.cose(.decryptionFailed)) { try token.verifiedContent(using: .decryption(key), options: .init(externalAAD: Data([0]))) }

    let bytes = token.encoded()
    // A byte of the IV, of the ciphertext and of the tag.
    for index in [9, 23, bytes.count - 17, bytes.count - 1] {
      var tampered = bytes
      tampered[index] ^= 1
      #expect(throws: CWTError.cose(.decryptionFailed)) { try CWT(decoding: tampered).verifiedContent(using: .decryption(key)) }
    }
    guard case .encrypt0(let message) = token else {
      Issue.record("not Encrypt0")
      return
    }
    // A protected header the sender did not write.
    let added = CWT.encrypt0(COSEEncrypt0(headers: try COSEHeaders(protected: [1: 1, 3: 61], unprotected: [5: .bytes(iv)]), ciphertext: message.ciphertext))
    #expect(throws: CWTError.cose(.decryptionFailed)) { try added.verifiedContent(using: .decryption(key)) }
  }

  @Test func onlyAnAEADAlgorithmThatIsAllowedDecrypts() throws {
    for token in try bothKinds(.claims(claims)) {
      #expect(throws: CWTError.cose(.unsupportedAlgorithm(.a128GCM))) { try token.verifiedContent(using: .decryption(key), options: .init(allowedAlgorithms: [.a256GCM])) }
      #expect(try token.verifiedContent(using: .decryption(key), options: .init(allowedAlgorithms: [.a128GCM])) == .claims(claims))
    }
    guard case .encrypt0(let message) = try encrypt0(.claims(claims)) else {
      Issue.record("not Encrypt0")
      return
    }
    // HMAC 256/256, A128CTR (RFC 9459), direct and AES-CCM-16-64-128 are not AEAD content algorithms here.
    for algorithm: COSEAlgorithm in [.hmacSHA256, -65534, .direct, 10] {
      let headers = try COSEHeaders(protected: [1: algorithm.cborValue], unprotected: [5: .bytes(iv)])
      let forged = CWT.encrypt0(COSEEncrypt0(headers: headers, ciphertext: message.ciphertext))
      #expect(throws: CWTError.cose(.unsupportedAlgorithm(algorithm))) { try forged.verifiedContent(using: .decryption(key)) }
      #expect(throws: CWTError.cose(.unsupportedAlgorithm(algorithm))) { try CWT.encrypted(.claims(claims), algorithm: algorithm, using: key) }
    }
    // A recipient that is not direct, here A128KW.
    let wrapped = try COSERecipient(headers: COSEHeaders(unprotected: [1: -3]), ciphertext: Data(count: 24))
    let enveloped = CWT.encrypt(try COSEEncrypt(headers: message.headers, ciphertext: message.ciphertext, recipients: [wrapped]))
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(-3))) { try enveloped.verifiedContent(using: .decryption(key)) }
  }

  @Test func theBuildersWriteTheHeadersAndCoverTheExternalAAD() throws {
    let kid = Data("Symmetric128".utf8)
    let aad = Data("context".utf8)
    let tokens = [
      try CWT.encrypted(.nested(signed), algorithm: .a128GCM, protected: [3: 61], unprotected: [4: .bytes(kid)], externalAAD: aad, using: key),
      try CWT.encrypted(.nested(signed), algorithm: .a128GCM, protected: [3: 61], unprotected: [4: .bytes(kid)], recipientKeyID: nil, externalAAD: aad, using: key),
    ]
    for token in tokens {
      #expect(token.declaresCWTContentType)
      #expect(token.headers.keyID == kid)
      #expect(try token.verifiedContent(using: .decryption(key), options: .init(externalAAD: aad)) == .nested(signed))
      #expect(throws: CWTError.cose(.decryptionFailed)) { try token.verifiedContent(using: .decryption(key)) }
    }
    // Both builders keep alg protected, so one in the unprotected header is refused.
    expect({ try CWT.encrypted(.claims(claims), algorithm: .a128GCM, unprotected: [1: 1], using: key) }, throws: .cose(.invalidFormat("")))
    expect({ try CWT.encrypted(.claims(claims), algorithm: .a128GCM, unprotected: [1: 1], recipientKeyID: nil, using: key) }, throws: .cose(.invalidFormat("")))
  }

  @Test func theOptionsReachTheDecryption() throws {
    let unprotected = [
      CWT.encrypt0(try COSEEncrypt0.encrypt(plaintext: claims.encoded, algorithm: .a128GCM, unprotected: [1: 1], requireProtectedAlgorithm: false, using: key)),
      CWT.encrypt(try COSEEncrypt.encrypt(plaintext: claims.encoded, algorithm: .a128GCM, unprotected: [1: 1], requireProtectedAlgorithm: false, using: key)),
    ]
    for token in unprotected {
      expect({ try token.verifiedContent(using: .decryption(key)) }, throws: .cose(.invalidFormat("")))
      #expect(try token.verifiedContent(using: .decryption(key), options: .init(requireProtectedAlgorithm: false)) == .claims(claims))
    }

    for critical in try bothKinds(.claims(claims), protected: [2: [100], 100: 1]) {
      #expect(throws: CWTError.cose(.criticalHeaderNotUnderstood(100))) { try critical.verifiedContent(using: .decryption(key)) }
      #expect(try critical.verifiedContent(using: .decryption(key), options: .init(understoodCriticalLabels: [100])) == .claims(claims))
    }

    let indefinite = CWT.encrypt0(try COSEEncrypt0.encrypt(plaintext: hex("BF01626D65FF"), algorithm: .a128GCM, using: key))
    #expect(try indefinite.verifiedContent(using: .decryption(key)) == .claims(CWTClaims(.map([1: "me"]))))
    let strict = CWT.VerificationOptions(decodingOptions: CBORDecodingOptions(allowsIndefiniteLength: false))
    expect({ try indefinite.verifiedContent(using: .decryption(key), options: strict) }, throws: .invalidFormat(""))
  }

  @Test func theVerifierMustFitTheMessage() throws {
    let token = try encrypt0(.claims(claims))
    expect({ try token.verifiedContent(using: signature) }, throws: .cose(.invalidFormat("")))
    expect({ try token.verifiedContent(using: .authentication(key)) }, throws: .cose(.invalidFormat("")))
    expect({ try signed.verifiedContent(using: .decryption(key)) }, throws: .cose(.invalidFormat("")))
    expect({ try CWT(decoding: vector("maced")).verifiedContent(using: .decryption(key)) }, throws: .cose(.invalidFormat("")))
  }

  @Test func timeIssuerAndAudienceAreCheckedOnceTheTokenDecrypts() throws {
    let token = try encrypt0(.claims(claims))
    let decryption = Verifier.decryption(key)
    let exp = Date(timeIntervalSince1970: 1_444_064_944)
    let beforeNbf = Date(timeIntervalSince1970: 1_443_944_943)
    let wrong = "coap://other.example.com"
    #expect(throws: CWTError.expired) { try token.validatedClaims(using: decryption, at: exp) }
    #expect(try token.validatedClaims(using: decryption, at: exp, leeway: 1) == claims)
    #expect(throws: CWTError.notYetValid) { try token.validatedClaims(using: decryption, at: beforeNbf, issuer: issuer, audience: audience) }
    #expect(throws: CWTError.issuerMismatch) { try token.validatedClaims(using: decryption, at: validNow, issuer: wrong, audience: audience) }
    #expect(throws: CWTError.audienceMismatch) { try token.validatedClaims(using: decryption, at: validNow, issuer: issuer, audience: wrong) }
    #expect(throws: CWTError.cose(.decryptionFailed)) { try token.validatedClaims(using: .decryption(otherKey), at: exp, issuer: wrong, audience: wrong) }
  }

  /// A plaintext that is not a Claims Set or a CWT is refused without a word of what it holds.
  @Test func aBadPlaintextLeavesNothingOfItInTheError() throws {
    let plaintexts: [CBORValue] = [[1], [4: "secret"], .tagged(1234, 1), .tagged(18, [1])]
    for plaintext in plaintexts {
      let token = CWT.encrypt0(try COSEEncrypt0.encrypt(plaintext: plaintext.encoded, algorithm: .a128GCM, nonce: .iv(iv), using: key))
      #expect(throws: CWTError.invalidFormat("The plaintext is not a Claims Set or a CWT")) { try token.verifiedContent(using: .decryption(key)) }
    }
  }

  @Test func aDetachedCiphertextIsTheDetachedPayload() throws {
    for token in try bothKinds(.claims(claims)) {
      let detached: CWT
      let ciphertext: Data?
      switch token {
      case .encrypt0(let message):
        (detached, ciphertext) = (.encrypt0(COSEEncrypt0(headers: message.headers, ciphertext: nil)), message.ciphertext)
      case .encrypt(let message):
        (detached, ciphertext) = (.encrypt(try COSEEncrypt(headers: message.headers, ciphertext: nil, recipients: message.recipients)), message.ciphertext)
      default:
        Issue.record("not encrypted")
        continue
      }
      #expect(try detached.verifiedContent(using: .decryption(key), options: .init(detachedPayload: ciphertext)) == .claims(claims))
      expect({ try detached.verifiedContent(using: .decryption(key)) }, throws: .cose(.invalidFormat("")))
    }
  }

  /// A.6 with A128GCM in place of AES-CCM: the A.3 CWT encrypted under the A.2.1 key's bytes.
  @Test func signedThenEncryptedLikeA6() throws {
    let token = try CWT(decoding: try encrypt0(.nested(signed)).encoded())
    guard case .encrypt0(let message) = token else {
      Issue.record("not Encrypt0")
      return
    }
    #expect(try message.decrypt(using: key) == vector("signed"))
    guard case .nested(let inner) = try token.verifiedContent(using: .decryption(key)) else {
      Issue.record("not nested")
      return
    }
    #expect(inner == signed)
    #expect(try inner.validatedClaims(using: signature, at: validNow, issuer: issuer, audience: audience) == claims)
    expect({ try token.validatedClaims(using: .decryption(key), at: validNow) }, throws: .invalidFormat(""))
  }

  /// `layers` is the bound: the token must have exactly one layer for each verifier.
  @Test func layersTakeOneVerifierForEachLayer() throws {
    #expect(try encrypt0(.nested(signed)).validatedClaims(using: .layers([.decryption(key), signature]), at: validNow, issuer: issuer, audience: audience) == claims)
    var forged = vector("signed")
    forged[forged.count - 1] ^= 1
    let wrapped = try encrypt0(.nested(CWT(decoding: forged)))
    #expect(throws: CWTError.cose(.verificationFailed)) { try wrapped.validatedClaims(using: .layers([.decryption(key), signature]), at: validNow) }

    let outerKey = SymmetricKey(data: Data(repeating: 5, count: 32))
    let middle = try encrypt0(.nested(signed))
    let outer = try CWT.encrypted(.nested(middle), algorithm: .a256GCM, nonce: .iv(iv), using: outerKey)
    let three: [Verifier] = [.decryption(outerKey), .decryption(key), signature]

    // At the bound.
    #expect(try outer.validatedClaims(using: .layers(three), at: validNow, issuer: issuer, audience: audience) == claims)
    #expect(try outer.verifiedContent(using: .layers([.layers([.decryption(outerKey), .decryption(key)]), signature])) == .claims(claims))
    // One layer past it: the CWT left over comes back nested, and validatedClaims refuses it.
    #expect(try outer.verifiedContent(using: .layers(Array(three.prefix(2)))) == .nested(signed))
    expect({ try outer.validatedClaims(using: .layers(Array(three.prefix(2))), at: validNow) }, throws: .invalidFormat(""))
    // A verifier past the last layer, and a layer the verifiers expect but the token lacks.
    expect({ try middle.verifiedContent(using: .layers([.decryption(key), signature, signature])) }, throws: .invalidFormat(""))
    expect({ try encrypt0(.claims(claims)).validatedClaims(using: .layers([.decryption(key), signature]), at: validNow) }, throws: .invalidFormat(""))
    expect({ try outer.verifiedContent(using: .layers([])) }, throws: .invalidFormat(""))
    // Each layer is checked with its own verifier.
    #expect(throws: CWTError.cose(.decryptionFailed)) { try outer.verifiedContent(using: .layers([.decryption(outerKey), .decryption(otherKey), signature])) }
    expect({ try outer.verifiedContent(using: .layers([.decryption(key), .decryption(outerKey), signature])) }, throws: .cose(.invalidKey("")))
    expect({ try outer.verifiedContent(using: .layers([.decryption(outerKey), signature, .decryption(key)])) }, throws: .cose(.invalidFormat("")))
  }

  @Test func layersCheckEveryLayerWithTheSameOptions() throws {
    let layers = Verifier.layers([.decryption(key), signature])
    let token = try encrypt0(.nested(signed))
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(.es256))) { try token.verifiedContent(using: layers, options: .init(allowedAlgorithms: [.a128GCM])) }
    #expect(try token.verifiedContent(using: layers, options: .init(allowedAlgorithms: [.a128GCM, .es256])) == .claims(claims))

    // External AAD on the outer layer alone reaches the Sign1 inside too, so take one layer at a time.
    let aad = Data("context".utf8)
    let covered = try CWT.encrypted(.nested(signed), algorithm: .a128GCM, externalAAD: aad, using: key)
    #expect(throws: CWTError.cose(.verificationFailed)) { try covered.verifiedContent(using: layers, options: .init(externalAAD: aad)) }
    guard case .nested(let inner) = try covered.verifiedContent(using: .decryption(key), options: .init(externalAAD: aad)) else {
      Issue.record("not nested")
      return
    }
    #expect(try inner.verifiedContent(using: signature) == .claims(claims))
  }

  @Test func layersTakeADetachedCiphertextForTheOutermostLayerOnly() throws {
    guard case .encrypt0(let outer) = try encrypt0(.nested(signed)) else {
      Issue.record("not Encrypt0")
      return
    }
    // The signed CWT inside carries its own payload, so the detached bytes must not reach it.
    let detached = CWT.encrypt0(COSEEncrypt0(headers: outer.headers, ciphertext: nil))
    let options = CWT.VerificationOptions(detachedPayload: outer.ciphertext)
    #expect(try detached.validatedClaims(using: .layers([.decryption(key), signature]), options: options, at: validNow) == claims)
  }
}
