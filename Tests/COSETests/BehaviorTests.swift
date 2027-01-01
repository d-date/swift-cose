import CBOR
import Crypto
import Foundation
import Testing

@testable import COSE

@Suite struct HeaderTests {
  @Test func emptyProtectedIsZeroLengthAndEmptyMapIsAccepted() throws {
    let built = try COSEHeaders()
    #expect(built.protectedBytes.isEmpty)
    let read = try COSEHeaders(protectedBytes: hex("A0"), unprotected: CBORMap())
    #expect(read.protectedBytes == hex("A0") && read.protected.isEmpty)
    #expect(read.signedProtectedBytes.isEmpty)
  }

  @Test func smallIntegerProtectedMapsReadLikeAnyOther() throws {
    for text in ["A10126", "A20126", "A2012603 05".replacingOccurrences(of: " ", with: ""), "A2011805 0126", "A1011826", "A1011818", "A1013818", "A1"] {
      let bytes = hex(text)
      let viaPackage = Result { try COSEHeaders(protectedBytes: bytes, unprotected: CBORMap()).protected }
      let viaDecoder = Result { try CBORValue(decoding: bytes).mapValue }
      switch (viaPackage, viaDecoder) {
      case (.success(let a), .success(let b?)): #expect(a == b && a.entries == b.entries, "\(text)")
      case (.failure, .success(nil)), (.failure, .failure): break
      default: Issue.record("\(text) read differently")
      }
    }
    #expect(throws: COSEError.self) { try COSEHeaders(protectedBytes: hex("A201260126"), unprotected: CBORMap()) }
    #expect(throws: COSEError.self) { try COSEHeaders(protectedBytes: hex("A10126FF"), unprotected: CBORMap()) }
    #expect(throws: COSEError.self) {
      try COSEHeaders(protectedBytes: hex("A10126"), unprotected: CBORMap(), options: CBORDecodingOptions(maxDepth: 1))
    }
  }

  @Test func protectedBytesAreKeptAsReceived() throws {
    let bytes = hex("A101 FB3FF0000000000000".replacingOccurrences(of: " ", with: ""))
    let headers = try COSEHeaders(protectedBytes: bytes, unprotected: CBORMap())
    #expect(headers.protectedBytes == bytes)
    #expect(headers.signedProtectedBytes == bytes)
  }

  @Test func labelInBothBucketsIsRefused() {
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [1: -7], unprotected: [1: -7]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [1: -7], unprotected: [1: "ES256"]) }
  }

  @Test func ivAndPartialIVTogetherAreRefused() throws {
    #expect(throws: COSEError.self) { try COSEHeaders(unprotected: [5: .bytes(Data(count: 12)), 6: .bytes(Data([1]))]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [5: .bytes(Data(count: 12)), 6: .bytes(Data([1]))]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [5: .bytes(Data(count: 12))], unprotected: [6: .bytes(Data([1]))]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [6: .bytes(Data([1]))], unprotected: [5: .bytes(Data(count: 12))]) }
    _ = try COSEHeaders(unprotected: [5: .bytes(Data(count: 12))])
    _ = try COSEHeaders(unprotected: [6: .bytes(Data([1]))])
  }

  @Test func labelsAreIntegersOrText() {
    #expect(throws: COSEError.self) { try COSEHeaders(unprotected: [.bytes(Data()): 1]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protectedBytes: hex("A1410101"), unprotected: CBORMap()) }
    #expect(throws: COSEError.self) { try COSEHeaders(protectedBytes: hex("80"), unprotected: CBORMap()) }
  }

  @Test func criticalRules() throws {
    #expect(throws: COSEError.self) { try COSEHeaders(unprotected: [2: [100]]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [2: []]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [2: [100]]) }
    #expect(throws: COSEError.self) { try COSEHeaders(protected: [2: 100, 100: 1]) }
    let headers = try COSEHeaders(protected: [2: [100, "x"], 100: 1, "x": 2])
    #expect(headers.criticalLabels == [100, "x"])
    #expect(throws: COSEError.criticalHeaderNotUnderstood("x")) { try headers.requireUnderstood([100]) }
    try headers.requireUnderstood([100, "x"])
  }

  @Test func algorithmMustBeProtectedByDefault() throws {
    let headers = try COSEHeaders(protectedBytes: hex("A0"), unprotected: [1: -7])
    #expect(throws: COSEError.self) { try headers.algorithm() }
    #expect(try headers.algorithm(requireProtected: false) == .es256)
  }
}

/// RFC 9052 §3.1, Table 3: `content type` is a text string or an unsigned integer, and `kid`,
/// `IV` and `Partial IV` are byte strings.
@Suite struct HeaderParameterTypeTests {
  static let wrongTypes: [(CBORMap, String)] = [
    ([4: "11"], "kid must be a byte string"),
    ([5: 1], "IV must be a byte string"),
    ([6: 1], "Partial IV must be a byte string"),
    ([3: .bytes(Data([1]))], "content type must be a text string or an unsigned integer"),
    ([3: -1], "content type must be a text string or an unsigned integer"),
  ]

  private let payload = Data([1])
  private let signer = P256.Signing.PrivateKey()
  private let mac = SymmetricKey(data: Data(repeating: 7, count: 32))

  /// `[protected, unprotected]` at the head of a COSE array.
  private func layer(_ protected: CBORMap, _ unprotected: CBORMap) -> [CBORValue] {
    [.bytes(protected.isEmpty ? Data() : CBORValue.map(protected).encoded), .map(unprotected)]
  }

  @Test(arguments: wrongTypes)
  func everyReaderRefusesThemInEitherBucket(header: CBORMap, message: String) {
    let error = COSEError.invalidFormat(message)
    let bytes = CBORValue.bytes(Data([1]))
    let good = layer([:], [:])
    for bad in [layer(header, [:]), layer([:], header)] {
      #expect(throws: error) { try COSEHeaders(protectedBytes: bad[0].bytesValue!, unprotected: bad[1].mapValue!) }
      #expect(throws: error) { try COSESign1(.array(bad + [bytes, bytes])) }
      #expect(throws: error) { try COSESign(.array(bad + [bytes, .array([.array(good + [bytes])])])) }
      #expect(throws: error) { try COSESign(.array(good + [bytes, .array([.array(bad + [bytes])])])) }
      #expect(throws: error) { try COSEMac0(.array(bad + [bytes, bytes])) }
      #expect(throws: error) { try COSEMac(.array(bad + [bytes, bytes, .array([.array(good + [bytes])])])) }
      #expect(throws: error) { try COSEMac(.array(good + [bytes, bytes, .array([.array(bad + [bytes])])])) }
      #expect(throws: error) { try COSEEncrypt0(.array(bad + [bytes])) }
      #expect(throws: error) { try COSEEncrypt(.array(bad + [bytes, .array([.array(good + [bytes])])])) }
      #expect(throws: error) { try COSEEncrypt(.array(good + [bytes, .array([.array(bad + [bytes])])])) }
    }
  }

  @Test(arguments: wrongTypes)
  func everyBuilderRefusesThemInEitherBucket(header: CBORMap, message: String) {
    let error = COSEError.invalidFormat(message)
    let recipient = COSERecipient(headers: try! COSEHeaders(), ciphertext: Data())
    #expect(throws: error) { try COSEHeaders(protected: header) }
    #expect(throws: error) { try COSEHeaders(unprotected: header) }
    #expect(throws: error) { try COSESign1.sign(payload: payload, protected: header, using: signer) }
    #expect(throws: error) { try COSESign1.sign(payload: payload, unprotected: header, using: signer) }
    #expect(throws: error) { try COSESign.sign(payload: payload, protected: header, signers: [.init(signer)]) }
    #expect(throws: error) { try COSESign.sign(payload: payload, unprotected: header, signers: [.init(signer)]) }
    #expect(throws: error) { try COSESign.sign(payload: payload, signers: [.init(signer, protected: header)]) }
    #expect(throws: error) { try COSESign.sign(payload: payload, signers: [.init(signer, unprotected: header)]) }
    #expect(throws: error) { try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, protected: header, using: mac) }
    #expect(throws: error) { try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, unprotected: header, using: mac) }
    #expect(throws: error) { try COSEMac.authenticate(payload: payload, algorithm: .hmacSHA256, protected: header, recipients: [recipient], using: mac) }
    #expect(throws: error) { try COSEMac.authenticate(payload: payload, algorithm: .hmacSHA256, unprotected: header, recipients: [recipient], using: mac) }
  }

  @Test func theTypesRFC9052GivesAreAccepted() throws {
    let kid: CBORMap = [4: .bytes(Data("11".utf8))]
    for header: CBORMap in [kid, [5: .bytes(Data(count: 12))], [6: .bytes(Data([1]))], [3: "application/cwt"], [3: 61], [3: .unsigned(.max)]] {
      _ = try COSEHeaders(protected: header)
      _ = try COSEHeaders(unprotected: header)
      _ = try COSEHeaders(protectedBytes: CBORValue.map(header).encoded, unprotected: CBORMap())
    }
    let signed = try COSESign1(decoding: COSESign1.sign(payload: payload, unprotected: kid, using: signer).encoded())
    #expect(signed.headers.keyID == Data("11".utf8))
    try signed.verify(using: signer.publicKey)
    let maced = try COSEMac0(decoding: COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, protected: kid, using: mac).encoded())
    #expect(maced.headers.keyID == Data("11".utf8))
    try maced.verify(using: mac)
  }

  @Test func countersignaturesStayOrdinaryHeaderValues() throws {
    let countersignature = CBORValue.array([.bytes(Data()), .map(CBORMap()), .bytes(Data(count: 64))])
    let unprotected: CBORMap = [7: countersignature, 9: .bytes(Data(count: 64)), 11: countersignature, 12: .bytes(Data(count: 64))]
    let message = try COSESign1(decoding: COSESign1.sign(payload: payload, unprotected: unprotected, using: signer).encoded())
    #expect(message.headers.unprotected == unprotected)
    try message.verify(using: signer.publicKey)
  }
}

@Suite struct StructureTests {
  @Test(arguments: [0, 1, 23, 24, 255, 256, 65535, 65536, 70000])
  func directWriterMatchesTheCBORTree(size: Int) {
    let payload = Data(repeating: 0xAB, count: size)
    let protected = hex("A10126")
    let aad = Data(repeating: 1, count: size % 300)
    let tree = { (items: [CBORValue]) in CBORValue.array(items).encoded }
    #expect(COSEStructure.signature1(protectedBytes: protected, externalAAD: aad, payload: payload) == tree(["Signature1", .bytes(protected), .bytes(aad), .bytes(payload)]))
    #expect(COSEStructure.signature(bodyProtectedBytes: protected, signProtectedBytes: payload, externalAAD: aad, payload: payload) == tree(["Signature", .bytes(protected), .bytes(payload), .bytes(aad), .bytes(payload)]))
    #expect(COSEStructure.mac0(protectedBytes: protected, externalAAD: aad, payload: payload) == tree(["MAC0", .bytes(protected), .bytes(aad), .bytes(payload)]))
    #expect(COSEStructure.mac(protectedBytes: protected, externalAAD: aad, payload: payload) == tree(["MAC", .bytes(protected), .bytes(aad), .bytes(payload)]))
    #expect(COSEStructure.encryption(context: .macRecipient, protectedBytes: protected, externalAAD: aad) == tree(["Mac_Recipient", .bytes(protected), .bytes(aad)]))
  }
}

@Suite struct AlgorithmTests {
  @Test func identifiersAreOpen() throws {
    let brainpool: COSEAlgorithm = -261
    #expect(brainpool.int64Value == -261 && brainpool.description == "-261")
    #expect(COSEAlgorithm("ES256-custom").textValue == "ES256-custom")
    #expect(COSEAlgorithm(cbor: .bytes(Data())) == nil)
    #expect(COSEAlgorithm(cbor: .unsigned(UInt64.max)) == nil)
    #expect(COSEAlgorithm.es256.description == "ES256")
  }
}

/// A verifier and signer written outside the package, as a caller would for Brainpool and Ed448.
private struct OutsideKey: COSESigner, COSEVerifier {
  static let esb256: COSEAlgorithm = -261
  let secret: Data
  var algorithm: COSEAlgorithm { Self.esb256 }

  func signature(over message: Data) throws(COSEError) -> Data {
    Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: secret)))
  }

  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    guard algorithm == Self.esb256 else { throw .unsupportedAlgorithm(algorithm) }
    return try self.signature(over: message) == signature
  }
}

@Suite struct SigningTests {
  private let payload = Data("This is the content.".utf8)

  @Test func sign1RoundTripsForEveryAlgorithm() throws {
    let p256 = P256.Signing.PrivateKey()
    let p384 = P384.Signing.PrivateKey()
    let p521 = P521.Signing.PrivateKey()
    let ed = Curve25519.Signing.PrivateKey()
    try check(p256, p256.publicKey, .es256)
    try check(p384, p384.publicKey, .es384)
    try check(p521, p521.publicKey, .es512)
    try check(ed, ed.publicKey, .eddsa)
    try check(p256.declaring(.esp256), p256.publicKey, .esp256)
    try check(p384.declaring(.esp384), p384.publicKey, .esp384)
    try check(p521.declaring(.esp512), p521.publicKey, .esp512)
    try check(ed.declaring(.ed25519), ed.publicKey, .ed25519)
  }

  private func check(_ signer: some COSESigner, _ verifier: some COSEVerifier, _ algorithm: COSEAlgorithm) throws {
    let message = try COSESign1.sign(payload: payload, externalAAD: Data([9]), using: signer)
    #expect(try message.headers.algorithm() == algorithm)
    let again = try COSESign1(decoding: message.encoded())
    try again.verify(using: verifier, externalAAD: Data([9]))
    #expect(throws: COSEError.verificationFailed) { try again.verify(using: verifier, externalAAD: Data([8])) }
  }

  @Test func curvePairingIsEnforced() throws {
    let p256 = P256.Signing.PrivateKey()
    let p384 = P384.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: payload, using: p256)
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try message.verify(using: p384.publicKey) }
    let wrongAlgorithm = try COSESign1.sign(payload: payload, using: p256.declaring(.es384))
    #expect(throws: COSEError.unsupportedAlgorithm(.es384)) { try wrongAlgorithm.verify(using: p256.publicKey) }
    let fullySpecified = try COSESign1.sign(payload: payload, using: p384.declaring(.esp256))
    #expect(throws: COSEError.unsupportedAlgorithm(.esp256)) { try fullySpecified.verify(using: p384.publicKey) }
    let edUnderEcdsa = try COSESign1.sign(payload: payload, using: Curve25519.Signing.PrivateKey().declaring(.es256))
    #expect(throws: COSEError.verificationFailed) { try edUnderEcdsa.verify(using: p256.publicKey) }
  }

  @Test func wrongSignatureLengthIsInvalidNotACrash() throws {
    let key = P256.Signing.PrivateKey()
    let good = try COSESign1.sign(payload: payload, using: key)
    let short = COSESign1(headers: good.headers, payload: good.payload, signature: good.signature.dropLast())
    #expect(throws: COSEError.verificationFailed) { try short.verify(using: key.publicKey) }
  }

  @Test func algInBothBucketsIsRefusedWhenReading() throws {
    let protected = hex("A10126")
    let value = CBORValue.array([.bytes(protected), [1: "ES256"], .bytes(payload), .bytes(Data(count: 64))])
    #expect(throws: COSEError.self) { try COSESign1(value) }
  }

  @Test func tags() throws {
    let key = P256.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: payload, using: key)
    #expect(try COSESign1(decoding: message.encoded(tagged: false)) == message)
    #expect(message.encoded().first == 0xD2)
    #expect(throws: COSEError.self) { try COSEMac0(decoding: message.encoded()) }
    #expect(throws: COSEError.self) { try COSESign1(.tagged(98, message.cborValue(tagged: false))) }
    #expect(throws: COSEError.self) { try COSESign(.array([.bytes(Data()), CBORValue.map(CBORMap()), .null, .array([])])) }
  }

  @Test func detachedPayload() throws {
    let key = P256.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: payload, detach: true, using: key)
    #expect(message.payload == nil)
    #expect(throws: COSEError.self) { try message.verify(using: key.publicKey) }
    try message.verify(using: key.publicKey, detachedPayload: payload)
    #expect(throws: COSEError.verificationFailed) { try message.verify(using: key.publicKey, detachedPayload: Data()) }
    let attached = try COSESign1.sign(payload: payload, using: key)
    #expect(throws: COSEError.self) { try attached.verify(using: key.publicKey, detachedPayload: payload) }
  }

  @Test func criticalHeadersMustBeUnderstood() throws {
    let key = P256.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: payload, protected: [2: [100], 100: true], using: key)
    #expect(throws: COSEError.criticalHeaderNotUnderstood(100)) { try message.verify(using: key.publicKey) }
    try message.verify(using: key.publicKey, understoodCriticalLabels: [100])
    let selfListed = try COSESign1.sign(payload: payload, protected: [2: [2]], using: key)
    try selfListed.verify(using: key.publicKey)
    try COSEHeaders(protected: [1: -7, 2: [1, 2]]).requireUnderstood([])
  }

  @Test func signWithSeveralSigners() throws {
    let a = P256.Signing.PrivateKey()
    let b = Curve25519.Signing.PrivateKey()
    let message = try COSESign.sign(payload: payload, signers: [.init(a, unprotected: [4: .bytes(Data([1]))]), .init(b)])
    let again = try COSESign(decoding: message.encoded())
    #expect(again == message)
    try again.verifySignature(at: 0, using: a.publicKey)
    try again.verifySignature(at: 1, using: b.publicKey)
    #expect(throws: COSEError.unsupportedAlgorithm(.eddsa)) { try again.verifySignature(at: 1, using: a.publicKey) }
    #expect(throws: COSEError.self) { try again.verifySignature(at: 2, using: a.publicKey) }
  }

  @Test func aVerifierFromAnotherPackagePlugsIn() throws {
    let key = OutsideKey(secret: Data(repeating: 7, count: 32))
    let message = try COSESign1.sign(payload: payload, using: key)
    #expect(try message.headers.algorithm() == -261)
    try message.verify(using: key)
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try COSESign1.sign(payload: payload, using: P256.Signing.PrivateKey()).verify(using: key) }
  }

  @Test func aSignerCannotContradictItsHeader() {
    #expect(throws: COSEError.self) { try COSESign1.sign(payload: payload, protected: [1: -35], using: P256.Signing.PrivateKey()) }
  }
}

@Suite struct MACTests {
  private let payload = Data("This is the content.".utf8)
  private let key = SymmetricKey(data: Data(repeating: 3, count: 64))

  @Test(arguments: [COSEAlgorithm.hmacSHA256Truncated64, .hmacSHA256, .hmacSHA384, .hmacSHA512])
  func mac0RoundTrip(algorithm: COSEAlgorithm) throws {
    let key = try COSEKey.symmetric(self.key, algorithm: algorithm).authenticator()
    let message = try COSEMac0.authenticate(payload: payload, algorithm: algorithm, using: key)
    let again = try COSEMac0(decoding: message.encoded())
    try again.verify(using: key)
    let expected = [COSEAlgorithm.hmacSHA256Truncated64: 8, .hmacSHA256: 32, .hmacSHA384: 48, .hmacSHA512: 64][algorithm]
    #expect(message.authenticationTag.count == expected)
    var flipped = message.authenticationTag
    flipped[0] ^= 1
    let bad = COSEMac0(headers: message.headers, payload: payload, authenticationTag: flipped)
    #expect(throws: COSEError.verificationFailed) { try bad.verify(using: key) }
    let truncated = COSEMac0(headers: message.headers, payload: payload, authenticationTag: message.authenticationTag.dropLast())
    #expect(throws: COSEError.verificationFailed) { try truncated.verify(using: key) }
  }

  @Test(arguments: [(COSEAlgorithm.hmacSHA256Truncated64, 32), (.hmacSHA256, 32), (.hmacSHA384, 48), (.hmacSHA512, 64)])
  func keysShorterThanTheHashOutputAreRefused(algorithm: COSEAlgorithm, minimum: Int) throws {
    let short = SymmetricKey(data: Data(repeating: 3, count: minimum - 1))
    let exact = SymmetricKey(data: Data(repeating: 3, count: minimum))
    #expect(throws: COSEError.self) { try COSEMac0.authenticate(payload: payload, algorithm: algorithm, using: short) }
    let message = try COSEMac0.authenticate(payload: payload, algorithm: algorithm, using: exact)
    try message.verify(using: exact, allowedAlgorithms: [algorithm])
    #expect(throws: COSEError.self) { try message.verify(using: short, allowedAlgorithms: [algorithm]) }
    #expect(throws: COSEError.self) { try short.isValidAuthenticationCode(message.authenticationTag, for: payload, algorithm: algorithm) }
  }

  @Test func macWithRecipients() throws {
    let recipient = COSERecipient(headers: try COSEHeaders(unprotected: [1: -6, 4: .bytes(Data("k".utf8))]), ciphertext: Data())
    let message = try COSEMac.authenticate(payload: payload, algorithm: .hmacSHA256, recipients: [recipient], using: key)
    let again = try COSEMac(decoding: message.encoded())
    #expect(again == message)
    try again.verify(using: key)
    var flipped = message.authenticationTag
    flipped[0] ^= 1
    let bad = try COSEMac(headers: message.headers, payload: payload, authenticationTag: flipped, recipients: message.recipients)
    #expect(throws: COSEError.verificationFailed) { try bad.verify(using: key) }
    #expect(throws: COSEError.self) { try COSEMac.authenticate(payload: payload, algorithm: .hmacSHA256, recipients: [], using: key) }
  }

  @Test func unknownAlgorithmIsUnsupported() throws {
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try COSEMac0.authenticate(payload: payload, algorithm: .es256, using: key) }
  }

  @Test func encryptStructuresRoundTripWithDetachedCiphertext() throws {
    let headers = try COSEHeaders(protected: [1: 1], unprotected: [5: .bytes(Data(count: 12))])
    let encrypt0 = COSEEncrypt0(headers: headers, ciphertext: nil)
    #expect(try COSEEncrypt0(decoding: encrypt0.encoded()) == encrypt0)
    let nested = COSERecipient(headers: headers, ciphertext: nil, recipients: [COSERecipient(headers: headers, ciphertext: Data([1]))])
    let encrypt = try COSEEncrypt(headers: headers, ciphertext: Data([2]), recipients: [nested])
    #expect(try COSEEncrypt(decoding: encrypt.encoded(tagged: false)) == encrypt)
  }

  @Test func listsThatMustNotBeEmptyAreRefusedWhenBuilt() throws {
    let headers = try COSEHeaders(protected: [1: 1])
    #expect(throws: COSEError.self) { try COSESign(headers: headers, payload: payload, signatures: []) }
    #expect(throws: COSEError.self) { try COSEMac(headers: headers, payload: payload, authenticationTag: Data([1]), recipients: []) }
    #expect(throws: COSEError.self) { try COSEEncrypt(headers: headers, ciphertext: nil, recipients: []) }
    let leaf = COSERecipient(headers: headers, ciphertext: Data([1]), recipients: [])
    #expect(leaf.recipients == nil)
    let encrypt = try COSEEncrypt(headers: headers, ciphertext: nil, recipients: [leaf])
    #expect(try COSEEncrypt(decoding: encrypt.encoded()) == encrypt)
  }
}

@Suite struct KeyTests {
  @Test func keyParameterLabelsMustBeIntegersThatFitOrText() throws {
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, .unsigned(.max): 0])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, .negative(.max): 0])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, .bytes(Data()): 0])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([2: .bytes(Data())])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, 2: 7])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, 3: .bytes(Data())])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, 4: .array([])])) }
    #expect(throws: COSEError.self) { try COSEKey(.map([1: 2, 5: 7])) }
    #expect(try COSEKey(.map([1: 2, .unsigned(UInt64(Int64.max)): 0, .negative(UInt64(Int64.max)): 0, "x": 0])).keyType == .ec2)
  }

  @Test func ecKeysRoundTrip() throws {
    let p256 = P256.Signing.PrivateKey()
    let p384 = P384.Signing.PrivateKey()
    let p521 = P521.Signing.PrivateKey()
    #expect(try COSEKey(decoding: COSEKey(p256, keyID: Data([1])).encoded).p256PrivateKey().rawRepresentation == p256.rawRepresentation)
    #expect(try COSEKey(decoding: COSEKey(p384).encoded).p384PrivateKey().rawRepresentation == p384.rawRepresentation)
    #expect(try COSEKey(decoding: COSEKey(p521).encoded).p521PrivateKey().rawRepresentation == p521.rawRepresentation)
    #expect(try COSEKey(p256.publicKey).p256PublicKey().rawRepresentation == p256.publicKey.rawRepresentation)
    #expect(try COSEKey(p384.publicKey).p384PublicKey().rawRepresentation == p384.publicKey.rawRepresentation)
    #expect(try COSEKey(p521.publicKey).p521PublicKey().rawRepresentation == p521.publicKey.rawRepresentation)
    #expect(try COSEKey(p256).keyID == nil && COSEKey(p256, keyID: Data([1])).keyID == Data([1]))
  }

  private func privateParameters(curve: COSECurve, x: Data?, y: CBORValue?, d: Data) throws -> COSEKey {
    var map = CBORMap()
    try map.add(1, 2)
    try map.add(-1, curve.cborValue)
    if let x { try map.add(-2, .bytes(x)) }
    if let y { try map.add(-3, y) }
    try map.add(-4, .bytes(d))
    return try COSEKey(parameters: map)
  }

  @Test func ec2PrivateKeysAcceptAnySubsetOfMatchingCoordinates() throws {
    func check(
      curve: COSECurve,
      size: Int,
      d: Data,
      raw: Data,
      load: (COSEKey) throws -> Data
    ) throws {
      let x = Data(raw.prefix(size))
      let y = Data(raw.suffix(size))
      let odd = (y.last ?? 0) & 1 == 1
      let accepted: [(Data?, CBORValue?)] = [(nil, nil), (x, nil), (nil, .bytes(y)), (nil, .bool(odd)), (x, .bytes(y)), (x, .bool(odd))]
      for (x, y) in accepted {
        #expect(try load(privateParameters(curve: curve, x: x, y: y, d: d)) == d)
      }
      var wrongX = x
      wrongX[0] ^= 1
      var wrongY = y
      wrongY[wrongY.count - 1] ^= 1
      let refused: [(Data?, CBORValue?)] = [
        (wrongX, nil), (nil, .bytes(wrongY)), (nil, .bool(!odd)), (x, .bytes(wrongY)), (x, .bool(!odd)), (wrongX, .bytes(y)), (nil, .bytes(Data(count: size - 1))), (nil, 1),
        (x + [0], nil), (nil, .bytes(Data([0]) + y)), (nil, .bytes(Data(y.dropFirst()))),
      ]
      for (x, y) in refused {
        #expect(throws: COSEError.self) { try load(privateParameters(curve: curve, x: x, y: y, d: d)) }
      }
    }
    let p256 = P256.Signing.PrivateKey()
    try check(curve: .p256, size: 32, d: p256.rawRepresentation, raw: p256.publicKey.rawRepresentation) { try $0.p256PrivateKey().rawRepresentation }
    let p384 = P384.Signing.PrivateKey()
    try check(curve: .p384, size: 48, d: p384.rawRepresentation, raw: p384.publicKey.rawRepresentation) { try $0.p384PrivateKey().rawRepresentation }
    let p521 = P521.Signing.PrivateKey()
    try check(curve: .p521, size: 66, d: p521.rawRepresentation, raw: p521.publicKey.rawRepresentation) { try $0.p521PrivateKey().rawRepresentation }
  }

  @Test func compressedPointsAreRead() throws {
    for _ in 0..<8 {
      let p256 = P256.Signing.PrivateKey().publicKey
      let key = try COSEKey(p256, compressed: true)
      if case .bool? = key[COSEKey.yLabel] {} else { Issue.record("y is not a boolean") }
      #expect(try key.p256PublicKey().rawRepresentation == p256.rawRepresentation)
      let p521 = P521.Signing.PrivateKey().publicKey
      #expect(try COSEKey(p521, compressed: true).p521PublicKey().rawRepresentation == p521.rawRepresentation)
      let p384 = P384.Signing.PrivateKey().publicKey
      #expect(try COSEKey(p384, compressed: true).p384PublicKey().rawRepresentation == p384.rawRepresentation)
    }
    // x = 0 is on P-256 with either sign bit, so an x of 31 zero bytes that was padded rather than refused would read.
    for odd in [false, true] {
      let shortX = try COSEKey.ec2(curve: .p256, x: Data(count: 31), y: .isOdd(odd))
      #expect(throws: COSEError.self) { try shortX.p256PublicKey() }
    }
  }

  @Test func okpAndSymmetric() throws {
    let ed = Curve25519.Signing.PrivateKey()
    let key = try COSEKey(decoding: COSEKey(ed, algorithm: .eddsa).encoded)
    #expect(key.algorithm == .eddsa && key.keyType == .okp && key.curve == .ed25519)
    #expect(try key.ed25519PrivateKey().rawRepresentation == ed.rawRepresentation)
    #expect(try key.ed25519PublicKey().rawRepresentation == ed.publicKey.rawRepresentation)
    let symmetric = SymmetricKey(data: Data(repeating: 5, count: 16))
    let sym = try COSEKey.symmetric(symmetric, keyOperations: [.macCreate, .macVerify], baseIV: Data([1, 2]))
    #expect(try COSEKey(decoding: sym.encoded).symmetricKey() == symmetric)
    #expect(sym.keyOperations == [.macCreate, .macVerify] && sym.baseIV == Data([1, 2]))
  }

  @Test func unknownParametersAreKept() throws {
    var map = CBORMap()
    try map.add(1, 4)
    try map.add(-1, .bytes(Data(repeating: 1, count: 16)))
    try map.add(-70000, "extra")
    try map.add("custom", [1, 2])
    let key = try COSEKey(parameters: map)
    let again = try COSEKey(decoding: key.encoded)
    #expect(again[-70000] == "extra" && again["custom"] == [1, 2])
    #expect(again.encoded == key.encoded)
  }

  @Test func malformedKeysAreRefused() throws {
    #expect(throws: COSEError.self) { try COSEKey(parameters: CBORMap()) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, 2: "text"]) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, 4: []]) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, 5: 1]) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, .bytes(Data()): 1]) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: .bytes(Data([2]))]) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, 4: 1]) }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, 4: [.bytes(Data([1]))]]) }
    let short = try COSEKey.ec2(curve: .p256, x: Data(count: 31), y: .coordinate(Data(count: 32)))
    #expect(throws: COSEError.self) { try short.p256PublicKey() }
    let offCurve = try COSEKey.ec2(curve: .p256, x: Data(count: 32), y: .coordinate(Data(count: 32)))
    #expect(throws: COSEError.self) { try offCurve.p256PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey(P256.Signing.PrivateKey().publicKey).p384PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey.okp(curve: .ed25519, x: Data(count: 32)).p256PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey.ec2(curve: .p256, x: Data(count: 32), y: .coordinate(Data(count: 31))).p256PublicKey() }
    let raw = P256.Signing.PrivateKey().publicKey.rawRepresentation
    let (x, y) = (Data(raw.prefix(32)), Data(raw.suffix(32)))
    for (x, y) in [(x + [0], y), (x, y + [0])] {
      #expect(throws: COSEError.self) { try COSEKey.ec2(curve: .p256, x: x, y: .coordinate(y)).p256PublicKey() }
    }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, -1: 1, -2: .bytes(Data(count: 32)), -3: 1]).p256PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey(parameters: [1: 2, -1: 1, -3: .bool(true)]).p256PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey(P256.Signing.PrivateKey().publicKey).p256PrivateKey() }
  }

  /// Each conversion checks `kty` and `crv`, even for a key whose values would fit it.
  @Test func conversionsRefuseAnotherKeyTypeOrCurve() throws {
    let p256 = P256.Signing.PrivateKey()
    let raw = p256.publicKey.rawRepresentation
    // OKP on P-256, then EC2 on P-384.
    for (kty, crv): (CBORValue, CBORValue) in [(1, 1), (2, 2)] {
      let key = try COSEKey(parameters: [1: kty, -1: crv, -2: .bytes(Data(raw.prefix(32))), -3: .bytes(Data(raw.suffix(32))), -4: .bytes(p256.rawRepresentation)])
      #expect(throws: COSEError.self) { try key.p256PublicKey() }
      #expect(throws: COSEError.self) { try key.p256PrivateKey() }
    }
    let ed = Curve25519.Signing.PrivateKey()
    // EC2 on Ed25519, then OKP on X25519.
    for (kty, crv): (CBORValue, CBORValue) in [(2, 6), (1, 4)] {
      let key = try COSEKey(parameters: [1: kty, -1: crv, -2: .bytes(ed.publicKey.rawRepresentation), -4: .bytes(ed.rawRepresentation)])
      #expect(throws: COSEError.self) { try key.ed25519PublicKey() }
      #expect(throws: COSEError.self) { try key.ed25519PrivateKey() }
    }
  }

  @Test func keyAsSignerAndVerifier() throws {
    let key = P384.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: Data([1]), using: COSEKey(key).signer())
    try message.verify(using: COSEKey(key.publicKey).verifier())
  }

  @Test func keySet() throws {
    let a = try COSEKey(P256.Signing.PrivateKey().publicKey, keyID: Data([1]))
    let b = try COSEKey(Curve25519.Signing.PrivateKey().publicKey, keyID: Data([2]))
    let set = COSEKeySet(keys: [a, b])
    let again = try COSEKeySet(decoding: set.encoded)
    #expect(again == set && again.keys(withID: Data([2])) == [b])
    #expect(throws: COSEError.self) { try COSEKeySet(decoding: a.encoded) }
  }
}

@Suite struct DecodingOptionsTests {
  private let strict = CBORDecodingOptions(allowsIndefiniteLength: false)
  private let indefiniteProtected = "44BF0126FF"

  @Test func optionsReachTheProtectedHeader() throws {
    let sign1 = hex("84" + indefiniteProtected + "A0F640")
    let mac0 = hex("84" + indefiniteProtected + "A0F640")
    let encrypt0 = hex("83" + indefiniteProtected + "A0F6")
    let sign = hex("84" + "40A0F6" + "81" + "83" + indefiniteProtected + "A040")
    let mac = hex("85" + "40A0F640" + "81" + "83" + indefiniteProtected + "A0F6")
    let encrypt = hex("84" + "40A0F6" + "81" + "83" + indefiniteProtected + "A0F6")
    _ = try COSESign1(decoding: sign1)
    #expect(throws: COSEError.self) { try COSESign1(decoding: sign1, options: strict) }
    #expect(throws: COSEError.self) { try COSEMac0(decoding: mac0, options: strict) }
    #expect(throws: COSEError.self) { try COSEEncrypt0(decoding: encrypt0, options: strict) }
    #expect(throws: COSEError.self) { try COSESign(decoding: sign, options: strict) }
    #expect(throws: COSEError.self) { try COSEMac(decoding: mac, options: strict) }
    #expect(throws: COSEError.self) { try COSEEncrypt(decoding: encrypt, options: strict) }
    _ = try COSESign(decoding: sign)
    _ = try COSEMac(decoding: mac)
    _ = try COSEEncrypt(decoding: encrypt)
  }
}

@Suite struct UnprotectedAlgorithmTests {
  private let payload = Data([1])
  private let key = P256.Signing.PrivateKey()
  private let mac = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let unprotectedAlgorithm: CBORMap = [1: -7]

  @Test func signHelpersRefuseAnUnprotectedAlgorithmByDefault() throws {
    #expect(throws: COSEError.self) { try COSESign1.sign(payload: payload, unprotected: unprotectedAlgorithm, using: key) }
    #expect(throws: COSEError.self) {
      try COSESign.sign(payload: payload, signers: [.init(key, unprotected: unprotectedAlgorithm)])
    }
    #expect(throws: COSEError.self) {
      try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, unprotected: [1: 5], using: mac)
    }
    #expect(throws: COSEError.self) {
      try COSEMac.authenticate(payload: payload, algorithm: .hmacSHA256, unprotected: [1: 5], recipients: [recipient], using: mac)
    }
  }

  @Test func theCallerCanOptOut() throws {
    let message = try COSESign1.sign(payload: payload, unprotected: unprotectedAlgorithm, requireProtectedAlgorithm: false, using: key)
    try message.verify(using: key.publicKey, requireProtectedAlgorithm: false)
    _ = try COSESign.sign(payload: payload, requireProtectedAlgorithm: false, signers: [.init(key, unprotected: unprotectedAlgorithm)])
    _ = try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, unprotected: [1: 5], requireProtectedAlgorithm: false, using: mac)
    _ = try COSEMac.authenticate(
      payload: payload,
      algorithm: .hmacSHA256,
      unprotected: [1: 5],
      recipients: [recipient],
      requireProtectedAlgorithm: false,
      using: mac
    )
  }

  private var recipient: COSERecipient {
    COSERecipient(headers: try! COSEHeaders(), ciphertext: Data())
  }
}

@Suite struct PrivateKeyConsistencyTests {
  private func ec2(_ curve: COSECurve, publicKey: Data, d: Data) throws -> COSEKey {
    let size = publicKey.count / 2
    return try .ec2(curve: curve, x: Data(publicKey.prefix(size)), y: .coordinate(Data(publicKey.suffix(size))), d: d)
  }

  @Test func privateKeysMustMatchTheirPublicCoordinates() throws {
    let p256 = P256.Signing.PrivateKey()
    let mismatched256 = try ec2(.p256, publicKey: P256.Signing.PrivateKey().publicKey.rawRepresentation, d: p256.rawRepresentation)
    #expect(throws: COSEError.self) { try mismatched256.p256PrivateKey() }
    #expect(throws: COSEError.self) { try mismatched256.signer() }

    let p384 = P384.Signing.PrivateKey()
    let mismatched384 = try ec2(.p384, publicKey: P384.Signing.PrivateKey().publicKey.rawRepresentation, d: p384.rawRepresentation)
    #expect(throws: COSEError.self) { try mismatched384.p384PrivateKey() }

    let p521 = P521.Signing.PrivateKey()
    let mismatched521 = try ec2(.p521, publicKey: P521.Signing.PrivateKey().publicKey.rawRepresentation, d: p521.rawRepresentation)
    #expect(throws: COSEError.self) { try mismatched521.p521PrivateKey() }

    let ed = Curve25519.Signing.PrivateKey()
    let mismatchedEd = try COSEKey.okp(curve: .ed25519, x: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation, d: ed.rawRepresentation)
    #expect(throws: COSEError.self) { try mismatchedEd.ed25519PrivateKey() }
    #expect(throws: COSEError.self) { try mismatchedEd.signer() }
    let edXNotBytes = try COSEKey(parameters: [1: 1, -1: 6, -2: 1, -4: .bytes(ed.rawRepresentation)])
    #expect(throws: COSEError.self) { try edXNotBytes.ed25519PrivateKey() }
  }

  @Test func matchingKeysStillWork() throws {
    let p256 = P256.Signing.PrivateKey()
    #expect(try COSEKey(p256).p256PrivateKey().rawRepresentation == p256.rawRepresentation)
    let compressed = try COSEKey.ec2(
      curve: .p256,
      x: Data(p256.publicKey.rawRepresentation.prefix(32)),
      y: .isOdd(p256.publicKey.rawRepresentation.last! & 1 == 1),
      d: p256.rawRepresentation
    )
    #expect(try compressed.p256PrivateKey().rawRepresentation == p256.rawRepresentation)
    let ed = Curve25519.Signing.PrivateKey()
    #expect(try COSEKey(ed).ed25519PrivateKey().rawRepresentation == ed.rawRepresentation)
  }
}

/// A private EC2 or OKP key needs only `crv` and `d` (RFC 9053 §7.1.1 and §7.2), so the public
/// key comes from `d` when `x` or `y` is absent.
@Suite struct PublicKeyFromDTests {
  private let payload = Data([1, 2, 3])

  /// A private key with `kty`, `crv`, `d`, the coordinates named and `extra`.
  struct Row: Sendable, CustomTestStringConvertible {
    let testDescription: String
    let curve: COSECurve
    var x = false
    var y = false
    var ySignBit = false
    var extra: CBORMap = [:]
    let signs: COSEAlgorithm
    var verifierError: COSEError?
  }

  /// Each key signs with `signs` and has the public key of `d`, and its verifier checks what it
  /// signed unless `verifierError` is set.
  static let rows: [Row] = [
    Row(testDescription: "EC2 P-256: crv, d", curve: .p256, signs: .es256),
    Row(testDescription: "EC2 P-384: crv, d", curve: .p384, signs: .es384),
    Row(testDescription: "EC2 P-521: crv, d", curve: .p521, signs: .es512),
    Row(testDescription: "OKP Ed25519: crv, d", curve: .ed25519, signs: .eddsa),
    Row(testDescription: "EC2 P-256: crv, x, d", curve: .p256, x: true, signs: .es256),
    Row(testDescription: "EC2 P-256: crv, y, d", curve: .p256, y: true, signs: .es256),
    Row(testDescription: "EC2 P-256: crv, y sign bit, d", curve: .p256, ySignBit: true, signs: .es256),
    Row(testDescription: "EC2 P-384: crv, y sign bit, d", curve: .p384, ySignBit: true, signs: .es384),
    Row(testDescription: "EC2 P-521: crv, y sign bit, d", curve: .p521, ySignBit: true, signs: .es512),
    Row(testDescription: "EC2 P-256: crv, d, alg ES256", curve: .p256, extra: [3: -7], signs: .es256),
    Row(
      testDescription: "EC2 P-256: crv, d, key_ops [sign]",
      curve: .p256,
      extra: [4: [1]],
      signs: .es256,
      verifierError: .invalidKey("key_ops does not allow 2")
    ),
  ]

  /// A fresh `d` on `curve` and the raw public key that matches it.
  private static func keyPair(on curve: COSECurve) -> (d: Data, publicKey: Data) {
    switch curve {
    case .p256:
      let key = P256.Signing.PrivateKey()
      return (key.rawRepresentation, key.publicKey.rawRepresentation)
    case .p384:
      let key = P384.Signing.PrivateKey()
      return (key.rawRepresentation, key.publicKey.rawRepresentation)
    case .p521:
      let key = P521.Signing.PrivateKey()
      return (key.rawRepresentation, key.publicKey.rawRepresentation)
    default:
      let key = Curve25519.Signing.PrivateKey()
      return (key.rawRepresentation, key.publicKey.rawRepresentation)
    }
  }

  /// The raw public key from the accessor for the key's curve.
  private static func publicKey(of key: COSEKey) throws -> Data {
    switch key.curve {
    case .p256?: try key.p256PublicKey().rawRepresentation
    case .p384?: try key.p384PublicKey().rawRepresentation
    case .p521?: try key.p521PublicKey().rawRepresentation
    default: try key.ed25519PublicKey().rawRepresentation
    }
  }

  /// Expects `body` to throw `invalidKey`, whatever its message.
  private func expectInvalidKey(_ body: () throws -> Any, sourceLocation: SourceLocation = #_sourceLocation) {
    guard let error = #expect(throws: COSEError.self, sourceLocation: sourceLocation, performing: { _ = try body() }) else { return }
    guard case .invalidKey = error else {
      Issue.record("\(error) is not invalidKey", sourceLocation: sourceLocation)
      return
    }
  }

  @Test(arguments: rows)
  func theVerifierComesFromD(_ row: Row) throws {
    let (d, publicKey) = Self.keyPair(on: row.curve)
    let size = publicKey.count / 2
    var map = CBORMap()
    try map.add(1, row.curve == .ed25519 ? 1 : 2)
    try map.add(-1, row.curve.cborValue)
    if row.x { try map.add(-2, .bytes(Data(publicKey.prefix(size)))) }
    if row.y { try map.add(-3, .bytes(Data(publicKey.suffix(size)))) }
    if row.ySignBit { try map.add(-3, .bool((publicKey.last ?? 0) & 1 == 1)) }
    try map.add(-4, .bytes(d))
    for entry in row.extra { try map.add(entry.key, entry.value) }
    let built = try COSEKey(parameters: map)
    let keys = [built, try COSEKey(decoding: built.encoded), try COSEKeySet(decoding: COSEKeySet(keys: [built]).encoded).keys[0]]
    for key in keys {
      let signer = try key.signer()
      #expect(signer.algorithm == row.signs)
      let message = try COSESign1.sign(payload: payload, using: signer)
      if let error = row.verifierError {
        #expect(throws: error) { try key.verifier() }
      } else {
        try message.verify(using: key.verifier())
      }
      #expect(try Self.publicKey(of: key) == publicKey)
    }
  }

  @Test func aScalarThatIsNotValidIsStillRefused() throws {
    for (curve, size) in [(COSECurve.p256, 32), (.p384, 48), (.p521, 66)] {
      for byte: UInt8 in [0x00, 0xFF] {
        let key = try COSEKey(parameters: [1: 2, -1: curve.cborValue, -4: .bytes(Data(repeating: byte, count: size))])
        expectInvalidKey { try Self.publicKey(of: key) }
        expectInvalidKey { try key.verifier() }
      }
    }
  }

  /// A `d` that is not bytes of the curve's size is refused on every curve, Ed25519 included,
  /// rather than cut or padded into a key.
  @Test func aDOfTheWrongSizeOrTypeIsRefused() throws {
    for (curve, size) in [(COSECurve.p256, 32), (.p384, 48), (.p521, 66), (.ed25519, 32)] {
      for d: CBORValue in [.bytes(Data(repeating: 1, count: size - 1)), .bytes(Data(repeating: 1, count: size + 1)), "d"] {
        let key = try COSEKey(parameters: [1: curve == .ed25519 ? 1 : 2, -1: curve.cborValue, -4: d])
        expectInvalidKey { try Self.publicKey(of: key) }
        expectInvalidKey { try key.verifier() }
      }
    }
  }

  @Test func aCoordinateThatDoesNotMatchDIsRefused() throws {
    for curve in [COSECurve.p256, .p384, .p521] {
      let (d, publicKey) = Self.keyPair(on: curve)
      let size = publicKey.count / 2
      var x = Data(publicKey.prefix(size))
      x[0] ^= 1
      var y = Data(publicKey.suffix(size))
      let odd = y[size - 1] & 1 == 1
      y[size - 1] ^= 1
      for (label, value): (CBORValue, CBORValue) in [(-2, .bytes(x)), (-3, .bytes(y)), (-3, .bool(!odd)), (-2, 1)] {
        let key = try COSEKey(parameters: [1: 2, -1: curve.cborValue, label: value, -4: .bytes(d)])
        expectInvalidKey { try Self.publicKey(of: key) }
        expectInvalidKey { try key.verifier() }
      }
    }
  }

  /// A key with both coordinates, `y` as bytes or as a sign bit, still verifies with them on every
  /// curve, even when its `d` is another key's.
  @Test func aKeyWithItsCoordinatesKeepsThem() throws {
    for curve in [COSECurve.p256, .p384, .p521, .ed25519] {
      let kty: CBORValue = curve == .ed25519 ? 1 : 2
      let (d, publicKey) = Self.keyPair(on: curve)
      let otherD = Self.keyPair(on: curve).d
      let signer = try COSEKey(parameters: [1: kty, -1: curve.cborValue, -4: .bytes(d)]).signer()
      let message = try COSESign1.sign(payload: payload, using: signer)
      let size = curve == .ed25519 ? publicKey.count : publicKey.count / 2
      let ys: [CBORValue?] =
        curve == .ed25519 ? [nil] : [.bytes(Data(publicKey.suffix(size))), .bool((publicKey.last ?? 0) & 1 == 1)]
      for y in ys {
        var map: CBORMap = [1: kty, -1: curve.cborValue, -2: .bytes(Data(publicKey.prefix(size)))]
        if let y { try map.add(-3, y) }
        try map.add(-4, .bytes(otherD))
        let key = try COSEKey(parameters: map)
        try message.verify(using: key.verifier())
        #expect(try Self.publicKey(of: key) == publicKey)
      }
    }
  }

  @Test func keyOperationsAreCheckedBeforeD() throws {
    let key = try COSEKey(parameters: [1: 2, -1: 1, 4: [1], -4: .bytes(Data(count: 32))])
    #expect(throws: COSEError.invalidKey("key_ops does not allow 2")) { try key.verifier() }
  }

  @Test func aKeyAlgorithmStillLimitsTheVerifier() throws {
    let key = P256.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: payload, using: key)
    let onlyD = try COSEKey(parameters: [1: 2, -1: 1, 3: -9, -4: .bytes(key.rawRepresentation)])
    for key in [onlyD, try COSEKey(key, algorithm: .esp256)] {
      let verifier = try key.verifier()
      #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try message.verify(using: verifier) }
    }
  }
}

@Suite struct AllowedAlgorithmsTests {
  private let payload = Data([1, 2, 3])
  private let mac = SymmetricKey(data: Data(repeating: 7, count: 32))

  private struct AcceptsAnything: COSEVerifier, COSEAuthenticator {
    func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool { true }
    func authenticationCode(for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Data { Data() }
    func isValidAuthenticationCode(_ tag: Data, for message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool { true }
  }

  @Test func signatureAlgorithmOutsideTheSetIsRefusedBeforeAnyCrypto() throws {
    let key = P256.Signing.PrivateKey()
    let sign1 = try COSESign1.sign(payload: payload, using: key)
    try sign1.verify(using: key.publicKey, allowedAlgorithms: [.es256, .es384])
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try sign1.verify(using: AcceptsAnything(), allowedAlgorithms: [.es384]) }
    let sign = try COSESign.sign(payload: payload, signers: [.init(key)])
    try sign.verifySignature(at: 0, using: key.publicKey, allowedAlgorithms: [.es256])
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) {
      try sign.verifySignature(at: 0, using: AcceptsAnything(), allowedAlgorithms: [.es384])
    }
  }

  @Test func macDowngradeIsRefused() throws {
    let short = try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256Truncated64, using: mac)
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try short.verify(using: mac) }
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) {
      try short.verify(using: mac, allowedAlgorithms: [.hmacSHA256])
    }
    let full = try COSEMac.authenticate(
      payload: payload,
      algorithm: .hmacSHA256,
      recipients: [COSERecipient(headers: try COSEHeaders(), ciphertext: Data())],
      using: mac
    )
    try full.verify(using: mac, allowedAlgorithms: [.hmacSHA256])
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256)) { try full.verify(using: AcceptsAnything(), allowedAlgorithms: [.hmacSHA512]) }
    let mac0 = try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, using: mac)
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256)) { try mac0.verify(using: AcceptsAnything(), allowedAlgorithms: []) }
  }
}

@Suite struct KeyRestrictionTests {
  private let payload = Data([1, 2, 3])
  private let key = P256.Signing.PrivateKey()
  private let p384 = P384.Signing.PrivateKey()
  private let p521 = P521.Signing.PrivateKey()
  private let ed25519 = Curve25519.Signing.PrivateKey()

  /// The public and the private `COSEKey` of the suite's key on `curve` (P-256, P-384, P-521 or Ed25519).
  private func keys(on curve: COSECurve, algorithm: COSEAlgorithm?) throws -> (public: COSEKey, private: COSEKey) {
    switch curve {
    case .p256: (try COSEKey(key.publicKey, algorithm: algorithm), try COSEKey(key, algorithm: algorithm))
    case .p384: (try COSEKey(p384.publicKey, algorithm: algorithm), try COSEKey(p384, algorithm: algorithm))
    case .p521: (try COSEKey(p521.publicKey, algorithm: algorithm), try COSEKey(p521, algorithm: algorithm))
    default: (try COSEKey(ed25519.publicKey, algorithm: algorithm), try COSEKey(ed25519, algorithm: algorithm))
    }
  }

  @Test func aKeyAlgorithmLimitsTheVerifier() throws {
    let message = try COSESign1.sign(payload: payload, using: key)
    try message.verify(using: COSEKey(key.publicKey, algorithm: .es256).verifier())
    #expect(throws: COSEError.invalidKey("alg \(COSEAlgorithm.esp384) does not fit this key")) {
      try COSEKey(key.publicKey, algorithm: .esp384).verifier()
    }
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) {
      try message.verify(using: COSEKey(key.publicKey, algorithm: .esp256).verifier())
    }
  }

  /// An EC2 or OKP `alg` that does not fit the key is refused when the verifier is made, with the
  /// signer's error, whether the key is public or private.
  @Test(arguments: [(COSECurve.p256, COSEAlgorithm.es384), (.p256, .es512), (.p256, .eddsa), (.p256, .hmacSHA256), (.p384, .es256), (.p521, .esp384), (.ed25519, .es256), (.ed25519, .esp256)])
  func theVerifierRefusesAnAlgThatDoesNotFitTheKey(curve: COSECurve, algorithm: COSEAlgorithm) throws {
    let (publicKey, privateKey) = try keys(on: curve, algorithm: algorithm)
    let error = COSEError.invalidKey("alg \(algorithm) does not fit this key")
    #expect(throws: error) { try privateKey.signer() }
    #expect(throws: error) { try privateKey.verifier() }
    #expect(throws: error) { try publicKey.verifier() }
  }

  /// An `alg` that fits is held to its exact value, so none accepts both the curve's algorithm
  /// and the fully-specified one; a key without `alg` accepts both.
  @Test(arguments: [(COSECurve.p256, [COSEAlgorithm.es256, .esp256]), (.p384, [.es384, .esp384]), (.p521, [.es512, .esp512]), (.ed25519, [.eddsa, .ed25519])])
  func anAlgThatFitsTheKeyAcceptsOnlyItself(curve: COSECurve, algorithms: [COSEAlgorithm]) throws {
    let messages = try algorithms.map { try COSESign1.sign(payload: payload, using: keys(on: curve, algorithm: $0).private.signer()) }
    for (index, algorithm) in algorithms.enumerated() {
      let verifier = try keys(on: curve, algorithm: algorithm).public.verifier()
      try messages[index].verify(using: verifier)
      let other = messages[1 - index]
      #expect(throws: COSEError.unsupportedAlgorithm(algorithms[1 - index])) { try other.verify(using: verifier) }
    }
    let unrestricted = try keys(on: curve, algorithm: nil).public.verifier()
    for message in messages { try message.verify(using: unrestricted) }
  }

  @Test func aKeyAlgorithmLimitsTheSigner() throws {
    let plain = try COSESign1.sign(payload: payload, using: COSEKey(key, algorithm: .es256).signer())
    #expect(try plain.headers.algorithm() == .es256)
    let fullySpecified = try COSESign1.sign(payload: payload, using: COSEKey(key, algorithm: .esp256).signer())
    #expect(try fullySpecified.headers.algorithm() == .esp256)
    try fullySpecified.verify(using: COSEKey(key.publicKey, algorithm: .esp256).verifier())
    #expect(throws: COSEError.self) { try COSEKey(key, algorithm: .es384).signer() }
  }

  @Test func keyOperationsLimitVerifierAndSigner() throws {
    let signOnly = try COSEKey.ec2(
      curve: .p256,
      x: Data(key.publicKey.rawRepresentation.prefix(32)),
      y: .coordinate(Data(key.publicKey.rawRepresentation.suffix(32))),
      d: key.rawRepresentation,
      keyOperations: [.sign]
    )
    #expect(throws: COSEError.self) { try signOnly.verifier() }
    _ = try signOnly.signer()
    let verifyOnly = try COSEKey.ec2(
      curve: .p256,
      x: Data(key.publicKey.rawRepresentation.prefix(32)),
      y: .coordinate(Data(key.publicKey.rawRepresentation.suffix(32))),
      d: key.rawRepresentation,
      keyOperations: [.verify]
    )
    #expect(throws: COSEError.self) { try verifyOnly.signer() }
    _ = try verifyOnly.verifier()
    // As in signer(), key_ops is checked first and the key is converted next, so alg names the error
    // only for a key with neither defect.
    let eddsa = { (operations: [COSEKeyOperation]?, xSize: Int) in
      try COSEKey.ec2(
        curve: .p256,
        x: Data(key.publicKey.rawRepresentation.prefix(xSize)),
        y: .coordinate(Data(key.publicKey.rawRepresentation.suffix(32))),
        d: key.rawRepresentation,
        algorithm: .eddsa,
        keyOperations: operations
      )
    }
    #expect(throws: COSEError.invalidKey("key_ops does not allow \(COSEKeyOperation.verify)")) { try eddsa([.sign], 31).verifier() }
    #expect(throws: COSEError.invalidKey("key_ops does not allow \(COSEKeyOperation.sign)")) { try eddsa([.verify], 32).signer() }
    #expect(throws: COSEError.invalidKey("Not an EC2 key on \(COSECurve.p256) with a 32-byte x")) { try eddsa(nil, 31).verifier() }
    let ed = try COSEKey(Curve25519.Signing.PrivateKey(), algorithm: .eddsa)
    _ = try ed.signer()
  }

  @Test func keyOperationsAndAlgorithmLimitTheAuthenticator() throws {
    let raw = SymmetricKey(data: Data(repeating: 9, count: 32))
    let message = try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, using: raw)
    let short = try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256Truncated64, using: raw)

    let both = try COSEKey.symmetric(raw, algorithm: .hmacSHA256, keyOperations: [.macCreate, .macVerify])
    try message.verify(using: both.authenticator())
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try short.verify(using: both.authenticator()) }
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA512)) {
      try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA512, using: both.authenticator())
    }

    let createOnly = try COSEKey.symmetric(raw, keyOperations: [.macCreate])
    _ = try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, using: createOnly.authenticator())
    #expect(throws: COSEError.self) { try message.verify(using: createOnly.authenticator()) }

    let verifyOnly = try COSEKey.symmetric(raw, keyOperations: [.macVerify])
    try message.verify(using: verifyOnly.authenticator())
    #expect(throws: COSEError.self) { try COSEMac0.authenticate(payload: payload, algorithm: .hmacSHA256, using: verifyOnly.authenticator()) }

    let unrestricted = try COSEKey.symmetric(raw)
    try short.verify(using: unrestricted.authenticator(), allowedAlgorithms: [.hmacSHA256Truncated64])
    #expect(throws: COSEError.self) { try COSEKey(key.publicKey).authenticator() }
  }
}

@Suite struct DescriptionTests {
  @Test func aValueThatIsNeitherIntegerNorTextPrintsItself() {
    let value = CBORValue.bytes(Data([1, 2]))
    let identifier = COSEAlgorithm(uncheckedCBORValue: value)
    #expect(identifier.description == "\(value)")
    #expect(identifier.description != "0")
  }

  @Test func mlDSANamesAreKnown() {
    #expect(COSEAlgorithm.mldsa44.description == "ML-DSA-44")
    #expect(COSEAlgorithm.mldsa65.description == "ML-DSA-65")
    #expect(COSEAlgorithm.mldsa87.description == "ML-DSA-87")
  }
}
