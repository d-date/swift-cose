import CBOR
import Crypto
import Foundation
import Testing

@testable import COSE

/// A content key that "encrypts" to the nonce followed by the additional authenticated data, so a test sees exactly what `encrypt` hands a key, and opens anything.
private struct EchoKey: COSEContentKey {
  var baseIV: Data?

  func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    nonce + additionalAuthenticatedData
  }

  func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    ciphertext
  }
}

/// AEAD content encryption for COSE_Encrypt0, and for COSE_Encrypt with direct recipients.
@Suite struct EncryptionTests {
  private let plaintext = Data("This is the content.".utf8)
  private let key = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let iv = hex("02D1F7E6F26C43D4868D87CE")

  private func encrypt0(_ algorithm: COSEAlgorithm = .a256GCM, externalAAD: Data = Data()) throws -> COSEEncrypt0 {
    try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: algorithm, externalAAD: externalAAD, nonce: .iv(iv), using: key)
  }

  /// `message` with its headers replaced and its ciphertext kept.
  private func rebuilt(_ message: COSEEncrypt0, protected: CBORMap, unprotected: CBORMap) throws -> COSEEncrypt0 {
    COSEEncrypt0(headers: try COSEHeaders(protected: protected, unprotected: unprotected), ciphertext: message.ciphertext)
  }

  @Test(arguments: [(COSEAlgorithm.a128GCM, 16), (.a192GCM, 24), (.a256GCM, 32), (.chaCha20Poly1305, 32)])
  func eachAlgorithmTakesItsKeySizeAndARandomIV(algorithm: COSEAlgorithm, size: Int) throws {
    let key = SymmetricKey(data: Data(repeating: 1, count: size))
    let message = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: algorithm, using: key)
    #expect(message.headers.protected == [1: algorithm.cborValue])
    #expect(message.headers.unprotected.count == 1 && message.headers.iv?.count == 12)
    #expect(message.ciphertext?.count == plaintext.count + 16 && message.ciphertext?.startIndex == 0)
    #expect(try COSEEncrypt0(decoding: message.encoded()).decrypt(using: key) == plaintext)

    let enveloped = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: algorithm, using: key)
    #expect(enveloped.headers.protected == [1: algorithm.cborValue] && enveloped.headers.iv?.count == 12)
    #expect(try COSEEncrypt(decoding: enveloped.encoded()).decrypt(using: key) == plaintext)
  }

  /// RFC 9053 §4.1.1: the default nonce is drawn for every message, so a key never seals two messages under one nonce. Two draws of 96 bits collide with probability 2^-96.
  @Test func theDefaultNonceIsNewForEveryMessage() throws {
    let first = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    let second = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    #expect(first.headers.iv != second.headers.iv && first.ciphertext != second.ciphertext)

    let firstEnveloped = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    let secondEnveloped = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    #expect(firstEnveloped.headers.iv != secondEnveloped.headers.iv && firstEnveloped.ciphertext != secondEnveloped.ciphertext)
  }

  @Test(arguments: [
    (COSEAlgorithm.a128GCM, 32, "A128GCM needs a key of 16 bytes"),
    (.a192GCM, 16, "A192GCM needs a key of 24 bytes"),
    (.a256GCM, 24, "A256GCM needs a key of 32 bytes"),
    (.chaCha20Poly1305, 16, "ChaCha20/Poly1305 needs a key of 32 bytes"),
  ])
  func aKeyOfAnotherSizeIsInvalid(algorithm: COSEAlgorithm, size: Int, message: String) throws {
    let wrong = SymmetricKey(data: Data(repeating: 1, count: size))
    let right = SymmetricKey(data: Data(repeating: 1, count: algorithm.contentKeyLength!))
    #expect(throws: COSEError.invalidKey(message)) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: algorithm, using: wrong) }
    let sealed = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: algorithm, using: right)
    #expect(throws: COSEError.invalidKey(message)) { try sealed.decrypt(using: wrong) }
  }

  /// HMAC, direct, AES-CCM, and the AES-CTR and AES-CBC of RFC 9459 are refused even when `allowedAlgorithms` names them and the key would open anything (RFC 9053 erratum 8061).
  @Test(arguments: [COSEAlgorithm.hmacSHA256, .direct, 10, -65534, -65531, .es256, "A128GCM"])
  func onlyTheAEADAlgorithmsAreTaken(algorithm: COSEAlgorithm) throws {
    #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: algorithm, using: EchoKey()) }
    let message = try rebuilt(encrypt0(), protected: [1: algorithm.cborValue], unprotected: [5: .bytes(iv)])
    #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try message.decrypt(using: EchoKey(), allowedAlgorithms: [algorithm]) }
    #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try message.decrypt(using: key) }
  }

  @Test func allowedAlgorithmsIsCheckedBeforeTheKey() throws {
    let headers = try COSEHeaders(protected: [1: COSEAlgorithm.a128GCM.cborValue], unprotected: [5: .bytes(iv)])
    let sealed = COSEEncrypt0(headers: headers, ciphertext: Data(count: 36))
    #expect(throws: COSEError.unsupportedAlgorithm(.a128GCM)) { try sealed.decrypt(using: key, allowedAlgorithms: [.a256GCM]) }
    #expect(throws: COSEError.invalidKey("A128GCM needs a key of 16 bytes")) { try sealed.decrypt(using: key, allowedAlgorithms: [.a128GCM]) }
  }

  @Test func theAlgorithmMustBeProtectedByDefault() throws {
    let unprotected: CBORMap = [1: COSEAlgorithm.a256GCM.cborValue]
    #expect(throws: COSEError.invalidFormat("alg must be in the protected header")) {
      try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, unprotected: unprotected, using: key)
    }
    let message = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, unprotected: unprotected, nonce: .iv(iv), requireProtectedAlgorithm: false, using: key)
    #expect(message.headers.protectedBytes.isEmpty && message.headers.unprotected == [1: COSEAlgorithm.a256GCM.cborValue, 5: .bytes(iv)])
    #expect(throws: COSEError.invalidFormat("Missing alg in the protected header")) { try message.decrypt(using: key) }
    #expect(try message.decrypt(using: key, requireProtectedAlgorithm: false) == plaintext)
  }

  /// A tag that does not verify gives `decryptionFailed` and nothing more, whatever was wrong.
  @Test func everyFailedTagIsTheSameError() throws {
    let message = try encrypt0(externalAAD: Data([1]))
    let ciphertext = message.ciphertext!
    var flippedTag = ciphertext
    flippedTag[flippedTag.count - 1] ^= 1
    var flippedBody = ciphertext
    flippedBody[0] ^= 1
    let otherIV = Data(iv.dropLast()) + Data([iv.last! ^ 1])
    let failures: [COSEEncrypt0] = [
      COSEEncrypt0(headers: message.headers, ciphertext: flippedTag),
      COSEEncrypt0(headers: message.headers, ciphertext: flippedBody),
      COSEEncrypt0(headers: message.headers, ciphertext: ciphertext.prefix(15)),
      COSEEncrypt0(headers: message.headers, ciphertext: Data()),
      try rebuilt(message, protected: [1: COSEAlgorithm.a256GCM.cborValue, 3: 0], unprotected: message.headers.unprotected),
      try rebuilt(message, protected: message.headers.protected, unprotected: [5: .bytes(otherIV)]),
    ]
    for failure in failures {
      #expect(throws: COSEError.decryptionFailed) { try failure.decrypt(using: key, externalAAD: Data([1])) }
    }
    #expect(throws: COSEError.decryptionFailed) { try message.decrypt(using: key) }
    #expect(throws: COSEError.decryptionFailed) { try message.decrypt(using: SymmetricKey(data: Data(repeating: 8, count: 32)), externalAAD: Data([1])) }
    #expect(try message.decrypt(using: key, externalAAD: Data([1])) == plaintext)
  }

  @Test func theIVMustBeTwelveBytes() throws {
    let message = try encrypt0()
    let protected = message.headers.protected
    #expect(throws: COSEError.invalidFormat("The IV must be 12 bytes")) { try rebuilt(message, protected: protected, unprotected: [5: .bytes(Data(count: 11))]).decrypt(using: key) }
    #expect(throws: COSEError.invalidFormat("The IV must be 12 bytes")) { try rebuilt(message, protected: protected, unprotected: [5: .bytes(Data(count: 13))]).decrypt(using: key) }
    #expect(throws: COSEError.invalidFormat("Missing IV or Partial IV")) { try rebuilt(message, protected: protected, unprotected: [:]).decrypt(using: key) }
    #expect(throws: COSEError.invalidFormat("The IV must be 12 bytes")) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .iv(Data(count: 11)), using: key) }
    for header: CBORMap in [[5: .bytes(iv)], [6: .bytes(Data([1]))]] {
      let error = COSEError.invalidFormat("encrypt writes the IV or Partial IV that its nonce argument gives")
      #expect(throws: error) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, unprotected: header, using: key) }
      #expect(throws: error) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, protected: header, using: key) }
    }
  }

  /// RFC 9052 §3.1: the Partial IV, left-padded with zeros, XORed with the Base IV.
  @Test func aPartialIVIsXORedIntoTheBaseIV() throws {
    let baseIV = hex("89F52F65A1C5809300000000")
    let withBase = try COSEKey.symmetric(key, baseIV: baseIV).contentKey()
    let partial = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .partialIV(hex("61A7")), using: withBase)
    let full = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .iv(hex("89F52F65A1C58093000061A7")), using: key)
    #expect(partial.headers.unprotected == [6: .bytes(hex("61A7"))])
    #expect(partial.ciphertext == full.ciphertext)
    #expect(try partial.decrypt(using: withBase) == plaintext)

    let echoed = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .partialIV(Data(repeating: 0xFF, count: 12)), using: EchoKey(baseIV: baseIV))
    #expect(echoed.ciphertext?.prefix(12) == hex("760AD09A5E3A7F6CFFFFFFFF"))
  }

  /// RFC 9052 §3.1 and §7.1: the Base IV is combined with a Partial IV only, so under a key that has one a full IV is still the nonce as it is.
  @Test func aFullIVIsNotXORedIntoTheBaseIV() throws {
    let withBase = try COSEKey.symmetric(key, baseIV: hex("89F52F65A1C5809300000000")).contentKey()
    let plain = try encrypt0()
    #expect(try plain.decrypt(using: withBase) == plaintext)
    let sealed = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .iv(iv), using: withBase)
    #expect(sealed.headers.unprotected == [5: .bytes(iv)] && sealed.ciphertext == plain.ciphertext)
    #expect(try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: withBase).decrypt(using: key) == plaintext)
  }

  @Test func aPartialIVNeedsATwelveByteBaseIVAndAtMostTwelveBytes() throws {
    let partial = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .partialIV(Data([1])), using: EchoKey(baseIV: Data(count: 12)))
    let error = COSEError.invalidKey("A Partial IV needs a key with a Base IV of 12 bytes")
    #expect(throws: error) { try partial.decrypt(using: key) }
    #expect(throws: error) { try partial.decrypt(using: COSEKey.symmetric(key, baseIV: Data(count: 8)).contentKey()) }
    #expect(throws: error) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .partialIV(Data([1])), using: key) }

    let long = try rebuilt(partial, protected: partial.headers.protected, unprotected: [6: .bytes(Data(count: 13))])
    #expect(throws: COSEError.invalidFormat("The Partial IV is longer than 12 bytes")) { try long.decrypt(using: EchoKey(baseIV: Data(count: 12))) }
    #expect(throws: COSEError.invalidFormat("The Partial IV is longer than 12 bytes")) {
      try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .partialIV(Data(count: 13)), using: EchoKey(baseIV: Data(count: 12)))
    }
  }

  /// The key gets the nonce and the Enc_structure with the right context and external AAD.
  @Test func theKeyGetsTheNonceAndTheEncStructure() throws {
    let aad = Data([9, 9])
    let message = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a128GCM, externalAAD: aad, nonce: .iv(iv), using: EchoKey())
    #expect(message.ciphertext == iv + COSEStructure.encryption(context: .encrypt0, protectedBytes: hex("A10101"), externalAAD: aad))
    let enveloped = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a128GCM, externalAAD: aad, nonce: .iv(iv), using: EchoKey())
    #expect(enveloped.ciphertext == iv + COSEStructure.encryption(context: .encrypt, protectedBytes: hex("A10101"), externalAAD: aad))
  }

  @Test func aDetachedCiphertextIsPassedBack() throws {
    let message = try encrypt0()
    let detached = COSEEncrypt0(headers: message.headers, ciphertext: nil)
    #expect(try COSEEncrypt0(decoding: detached.encoded()).decrypt(using: key, detachedCiphertext: message.ciphertext) == plaintext)
    #expect(throws: COSEError.invalidFormat("The ciphertext is detached and none was given")) { try detached.decrypt(using: key) }
    #expect(throws: COSEError.invalidFormat("A detached ciphertext was given for a message that carries one")) {
      try message.decrypt(using: key, detachedCiphertext: message.ciphertext)
    }

    let enveloped = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    let apart = try COSEEncrypt(headers: enveloped.headers, ciphertext: nil, recipients: enveloped.recipients)
    #expect(try apart.decrypt(using: key, detachedCiphertext: enveloped.ciphertext) == plaintext)
    #expect(throws: COSEError.invalidFormat("The ciphertext is detached and none was given")) { try apart.decrypt(using: key) }
  }

  @Test func ivAndPartialIVAreUnderstoodInCrit() throws {
    let protected: CBORMap = [1: COSEAlgorithm.a256GCM.cborValue, 2: .array([5]), 5: .bytes(iv)]
    let headers = try COSEHeaders(protected: protected)
    let aad = COSEStructure.encryption(context: .encrypt0, protectedBytes: headers.protectedBytes)
    let message = COSEEncrypt0(headers: headers, ciphertext: try key.encryptContent(plaintext, algorithm: .a256GCM, nonce: iv, additionalAuthenticatedData: aad))
    #expect(try message.decrypt(using: key) == plaintext)

    let kid: CBORMap = [2: .array([4]), 4: .bytes(Data([1]))]
    let critical = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, protected: kid, using: key)
    #expect(throws: COSEError.criticalHeaderNotUnderstood(.keyID)) { try critical.decrypt(using: key) }
    #expect(try critical.decrypt(using: key, understoodCriticalLabels: [.keyID]) == plaintext)
  }

  @Test func contentKeyHonoursAlgKeyOpsAndKeyType() throws {
    let bound = try COSEKey.symmetric(key, algorithm: .a256GCM).contentKey()
    let chaCha = try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .chaCha20Poly1305, using: key)
    #expect(throws: COSEError.unsupportedAlgorithm(.chaCha20Poly1305)) { try chaCha.decrypt(using: bound) }
    #expect(throws: COSEError.unsupportedAlgorithm(.chaCha20Poly1305)) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .chaCha20Poly1305, using: bound) }
    #expect(try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: bound).decrypt(using: bound) == plaintext)

    let decryptOnly = try COSEKey.symmetric(key, keyOperations: [.decrypt]).contentKey()
    let encryptOnly = try COSEKey.symmetric(key, algorithm: .a128GCM, keyOperations: [.encrypt]).contentKey()
    #expect(throws: COSEError.invalidKey("key_ops does not allow encrypt")) { try COSEEncrypt0.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: decryptOnly) }
    #expect(try chaCha.decrypt(using: decryptOnly) == plaintext)
    #expect(throws: COSEError.invalidKey("key_ops does not allow decrypt")) { try chaCha.decrypt(using: encryptOnly) }

    #expect(throws: COSEError.invalidKey("Not a symmetric COSE_Key with a k")) { try COSEKey(P256.Signing.PrivateKey()).contentKey() }
  }

  @Test func coseEncryptWritesOneDirectRecipient() throws {
    let kid = Data("our-secret".utf8)
    let message = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, keyID: kid, nonce: .iv(iv), using: key)
    #expect(message.recipients.map(\.cborValue.encoded) == [hex("8340A20125044A6F75722D73656372657440")])
    let bare = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .iv(iv), using: key)
    #expect(bare.recipients.map(\.cborValue.encoded) == [hex("8340A1012540")])
    #expect(bare.ciphertext == message.ciphertext)
    // The content of a COSE_Encrypt is sealed under the context "Encrypt", not "Encrypt0".
    #expect(bare.ciphertext != (try encrypt0().ciphertext))
  }

  /// RFC 9052 §8.5.1 and RFC 9053 §6.1.1: `alg` -6, an empty protected header, an empty ciphertext, no recipients, and no other mode on the message.
  @Test func everyRecipientMustBeDirect() throws {
    let message = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .iv(iv), using: key)
    func with(_ recipients: [COSERecipient]) throws -> COSEEncrypt {
      try COSEEncrypt(headers: message.headers, ciphertext: message.ciphertext, recipients: recipients)
    }
    let direct = message.recipients[0]
    let keyWrap = COSERecipient(headers: try COSEHeaders(unprotected: [1: -3]), ciphertext: Data(count: 40))
    let shape = COSEError.invalidFormat("A direct recipient has an empty protected header, an empty ciphertext and no recipients")
    let directHeaders = try COSEHeaders(unprotected: [1: COSEAlgorithm.direct.cborValue])
    #expect(throws: COSEError.unsupportedAlgorithm(-3)) { try with([keyWrap]).decrypt(using: key) }
    #expect(throws: COSEError.unsupportedAlgorithm(-3)) { try with([direct, keyWrap]).decrypt(using: key) }
    #expect(throws: COSEError.unsupportedAlgorithm(-3)) { try with([keyWrap]).decrypt(using: SymmetricKey(data: Data(count: 16))) }
    #expect(throws: COSEError.invalidFormat("Missing alg")) { try with([COSERecipient(headers: COSEHeaders(unprotected: [4: .bytes(Data([1]))]), ciphertext: Data())]).decrypt(using: key) }
    #expect(throws: shape) { try with([COSERecipient(headers: COSEHeaders(protected: [1: COSEAlgorithm.direct.cborValue]), ciphertext: Data())]).decrypt(using: key) }
    #expect(throws: shape) {
      try with([COSERecipient(headers: COSEHeaders(protectedBytes: hex("A0"), unprotected: [1: COSEAlgorithm.direct.cborValue]), ciphertext: Data())]).decrypt(using: key)
    }
    #expect(throws: shape) { try with([COSERecipient(headers: directHeaders, ciphertext: Data([0]))]).decrypt(using: key) }
    #expect(throws: shape) { try with([COSERecipient(headers: directHeaders, ciphertext: nil)]).decrypt(using: key) }
    #expect(throws: shape) { try with([COSERecipient(headers: directHeaders, ciphertext: Data(), recipients: [direct])]).decrypt(using: key) }

    let other = COSERecipient(headers: try COSEHeaders(unprotected: [1: COSEAlgorithm.direct.cborValue, 4: .bytes(Data([2]))]), ciphertext: Data())
    #expect(try with([direct, other]).decrypt(using: key) == plaintext)
  }

  /// `decrypt(using:)` runs its checks in the order its documentation gives: each message here fails its own check and every later one, and reports its own.
  @Test func decryptReportsTheFirstCheckThatFails() throws {
    let wrongKey = SymmetricKey(data: Data(count: 16))
    let keyWrap = COSERecipient(headers: try COSEHeaders(unprotected: [1: -3]), ciphertext: Data(count: 40))
    let direct = COSERecipient(headers: try COSEHeaders(unprotected: [1: COSEAlgorithm.direct.cborValue]), ciphertext: Data())
    let shortIV: CBORMap = [5: .bytes(Data(count: 11))]
    let a256GCM: CBORMap = [1: COSEAlgorithm.a256GCM.cborValue]
    let rows: [(protected: CBORMap, unprotected: CBORMap, recipient: COSERecipient, ciphertext: Data?, error: COSEError)] = [
      ([2: .array([4]), 4: .bytes(Data([1]))], [1: COSEAlgorithm.hmacSHA256.cborValue, 5: .bytes(Data(count: 11))], keyWrap, nil, .criticalHeaderNotUnderstood(.keyID)),
      ([:], [1: COSEAlgorithm.hmacSHA256.cborValue, 5: .bytes(Data(count: 11))], keyWrap, nil, .invalidFormat("Missing alg in the protected header")),
      ([1: COSEAlgorithm.hmacSHA256.cborValue], shortIV, keyWrap, nil, .unsupportedAlgorithm(.hmacSHA256)),
      (a256GCM, shortIV, keyWrap, nil, .unsupportedAlgorithm(-3)),
      (a256GCM, shortIV, direct, nil, .invalidFormat("The IV must be 12 bytes")),
      (a256GCM, [6: .bytes(Data([1]))], direct, nil, .invalidKey("A Partial IV needs a key with a Base IV of 12 bytes")),
      (a256GCM, [5: .bytes(iv)], direct, nil, .invalidFormat("The ciphertext is detached and none was given")),
      (a256GCM, [5: .bytes(iv)], direct, Data(count: 36), .invalidKey("A256GCM needs a key of 32 bytes")),
    ]
    for row in rows {
      let headers = try COSEHeaders(protected: row.protected, unprotected: row.unprotected)
      #expect(throws: row.error) { try COSEEncrypt(headers: headers, ciphertext: row.ciphertext, recipients: [row.recipient]).decrypt(using: wrongKey) }
      // COSE_Encrypt0 has no recipients, so the recipient row is left out for it.
      if row.error != .unsupportedAlgorithm(-3) {
        #expect(throws: row.error) { try COSEEncrypt0(headers: headers, ciphertext: row.ciphertext).decrypt(using: wrongKey) }
      }
    }
    let headers = try COSEHeaders(protected: a256GCM, unprotected: [5: .bytes(iv)])
    #expect(throws: COSEError.decryptionFailed) { try COSEEncrypt(headers: headers, ciphertext: Data(count: 36), recipients: [direct]).decrypt(using: key) }
    #expect(throws: COSEError.decryptionFailed) { try COSEEncrypt0(headers: headers, ciphertext: Data(count: 36)).decrypt(using: key) }
  }

  @Test func theNewAlgorithmsHaveTheirRegistryNames() {
    #expect(COSEAlgorithm.a128GCM.description == "A128GCM" && COSEAlgorithm.a128GCM.int64Value == 1)
    #expect(COSEAlgorithm.a192GCM.description == "A192GCM" && COSEAlgorithm.a192GCM.int64Value == 2)
    #expect(COSEAlgorithm.a256GCM.description == "A256GCM" && COSEAlgorithm.a256GCM.int64Value == 3)
    #expect(COSEAlgorithm.chaCha20Poly1305.description == "ChaCha20/Poly1305" && COSEAlgorithm.chaCha20Poly1305.int64Value == 24)
    #expect(COSEAlgorithm.direct.description == "direct" && COSEAlgorithm.direct.int64Value == -6)
  }
}
