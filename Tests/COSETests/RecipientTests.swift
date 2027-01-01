import CBOR
import Crypto
import Foundation
import Testing

@testable import COSE

/// The key distribution identifiers of RFC 9053 §5 and §6.
@Suite struct RecipientIdentifierTests {
  /// Value and name as the IANA "COSE Algorithms" registry lists them
  /// (https://www.iana.org/assignments/cose/cose.xhtml, algorithms.csv read on 2027-01-01).
  @Test func algorithmsHaveTheirRegistryValuesAndNames() {
    let registry: [(COSEAlgorithm, Int64, String)] = [
      (.a128KW, -3, "A128KW"),
      (.a192KW, -4, "A192KW"),
      (.a256KW, -5, "A256KW"),
      (.directHKDFSHA256, -10, "direct+HKDF-SHA-256"),
      (.directHKDFSHA512, -11, "direct+HKDF-SHA-512"),
      (.ecdhESHKDF256, -25, "ECDH-ES + HKDF-256"),
      (.ecdhESHKDF512, -26, "ECDH-ES + HKDF-512"),
      (.ecdhSSHKDF256, -27, "ECDH-SS + HKDF-256"),
      (.ecdhSSHKDF512, -28, "ECDH-SS + HKDF-512"),
      (.ecdhESA128KW, -29, "ECDH-ES + A128KW"),
      (.ecdhESA192KW, -30, "ECDH-ES + A192KW"),
      (.ecdhESA256KW, -31, "ECDH-ES + A256KW"),
      (.ecdhSSA128KW, -32, "ECDH-SS + A128KW"),
      (.ecdhSSA192KW, -33, "ECDH-SS + A192KW"),
      (.ecdhSSA256KW, -34, "ECDH-SS + A256KW"),
    ]
    for (algorithm, value, name) in registry {
      #expect(algorithm.int64Value == value, "\(name)")
      #expect(algorithm.description == name)
    }
  }

  /// Labels as the IANA "COSE Header Algorithm Parameters" registry lists them
  /// (https://www.iana.org/assignments/cose/cose.xhtml, header-algorithm-parameters.csv read on
  /// 2027-01-01).
  @Test func labelsHaveTheirRegistryValues() {
    let registry: [(COSELabel, Int64, String)] = [
      (.ephemeralKey, -1, "ephemeral key"),
      (.staticKey, -2, "static key"),
      (.staticKeyID, -3, "static key id"),
      (.salt, -20, "salt"),
      (.partyUIdentity, -21, "PartyU identity"),
      (.partyUNonce, -22, "PartyU nonce"),
      (.partyUOther, -23, "PartyU other"),
      (.partyVIdentity, -24, "PartyV identity"),
      (.partyVNonce, -25, "PartyV nonce"),
      (.partyVOther, -26, "PartyV other"),
    ]
    for (label, value, name) in registry {
      #expect(label.int64Value == value, "\(name)")
    }
  }
}

/// The helpers that read the cose-wg/Examples vectors.
@Suite struct VectorSupportTests {
  @Test(arguments: [("Ed25519", COSECurve.ed25519), ("Ed448", .ed448), ("X25519", .x25519)])
  func aJWKKeepsItsOKPCurve(name: String, curve: COSECurve) throws {
    let key = try coseKey(fromJWK: ["kty": "OKP", "crv": name, "x_hex": "7FFE91F5F932DAE92BE603F55FAC0F4C4C9328906EE550EDCB7F6F7626EBC07E"])
    #expect(key.curve == curve)
  }
}

/// What `SymmetricKey` and the ``COSEKey/recipientKey()`` of a symmetric key hand over (design §1.1, §7).
@Suite struct RecipientKeyTests {
  private let bytes = Data(repeating: 7, count: 32)

  private func secret(_ key: any COSERecipientKey, _ algorithm: COSEAlgorithm, _ operation: COSEKeyOperation) throws(COSEError) -> Data {
    try key.symmetricSecret(for: algorithm, operation: operation).withUnsafeBytes { Data($0) }
  }

  @Test func aSymmetricKeyHandsOverItselfAndDoesNoKeyAgreement() throws {
    let key = SymmetricKey(data: bytes)
    #expect(try secret(key, .a256KW, .unwrapKey) == bytes)
    #expect(try secret(key, .a128GCM, .decrypt) == bytes)
    let peer = try COSEKey(P256.Signing.PrivateKey().publicKey)
    #expect(throws: COSEError.unsupportedAlgorithm(.ecdhESHKDF256)) { try key.sharedSecret(with: peer, algorithm: .ecdhESHKDF256) }
  }

  /// RFC 9053 §6 and RFC 9864 §7: one key, one algorithm. An `alg` a symmetric recipient key
  /// cannot serve, and a key-wrap `alg` whose `k` has another length, are refused when the key is
  /// made; another algorithm is refused when the key is used.
  @Test func recipientKeyHoldsTheKeyToItsAlg() throws {
    for algorithm: COSEAlgorithm in [.a128GCM, .chaCha20Poly1305, .hmacSHA256Truncated64, .hmacSHA512, .directHKDFSHA256, .directHKDFSHA512, .a256KW] {
      let key = try COSEKey.symmetric(SymmetricKey(data: bytes), algorithm: algorithm).recipientKey()
      #expect(try secret(key, algorithm, .decrypt) == bytes, "\(algorithm)")
      #expect(throws: COSEError.unsupportedAlgorithm(.a192KW)) { try secret(key, .a192KW, .decrypt) }
    }
    for algorithm: COSEAlgorithm in [.direct, .ecdhESHKDF256, .ecdhSSA128KW, .es256, 10, -12] {
      #expect(throws: COSEError.invalidKey("alg \(algorithm) does not fit this key")) { try COSEKey.symmetric(SymmetricKey(data: bytes), algorithm: algorithm).recipientKey() }
    }
    #expect(throws: COSEError.invalidKey("A128KW needs a key of 16 bytes")) { try COSEKey.symmetric(SymmetricKey(data: bytes), algorithm: .a128KW).recipientKey() }
    #expect(throws: COSEError.invalidKey("A192KW needs a key of 24 bytes")) { try COSEKey.symmetric(SymmetricKey(data: bytes), algorithm: .a192KW).recipientKey() }
    let unbound = try COSEKey.symmetric(SymmetricKey(data: bytes)).recipientKey()
    #expect(try secret(unbound, .a128KW, .unwrapKey) == bytes)
    #expect(throws: COSEError.unsupportedAlgorithm(.ecdhESHKDF256)) { try unbound.sharedSecret(with: COSEKey(P256.Signing.PrivateKey().publicKey), algorithm: .ecdhESHKDF256) }
  }

  /// RFC 9052 Table 5, with `derive bits` also for `derive key`, and `encrypt` and `decrypt` also
  /// for `wrap key` and `unwrap key` (design §7).
  @Test func recipientKeyHonoursKeyOps() throws {
    func key(_ operations: [COSEKeyOperation]) throws -> any COSERecipientKey {
      try COSEKey.symmetric(SymmetricKey(data: bytes), keyOperations: operations).recipientKey()
    }
    #expect(try secret(key([.deriveBits]), .directHKDFSHA256, .deriveKey) == bytes)
    #expect(try secret(key([.deriveKey]), .directHKDFSHA256, .deriveKey) == bytes)
    #expect(throws: COSEError.invalidKey("key_ops does not allow 7")) { try secret(key([.sign]), .directHKDFSHA256, .deriveKey) }
    #expect(try secret(key([.decrypt]), .a256KW, .unwrapKey) == bytes)
    #expect(try secret(key([.unwrapKey]), .a256KW, .unwrapKey) == bytes)
    #expect(throws: COSEError.invalidKey("key_ops does not allow 6")) { try secret(key([.wrapKey]), .a256KW, .unwrapKey) }
    #expect(try secret(key([.encrypt]), .a256KW, .wrapKey) == bytes)
    #expect(throws: COSEError.invalidKey("key_ops does not allow 4")) { try secret(key([.unwrapKey]), .a256GCM, .decrypt) }
    #expect(throws: COSEError.invalidKey("key_ops does not allow 10")) { try secret(key([.macCreate]), .hmacSHA256, .macVerify) }
    #expect(try secret(key([.macVerify]), .hmacSHA256, .macVerify) == bytes)
  }

  @Test func recipientKeyNeedsASymmetricKeyWithK() throws {
    #expect(throws: COSEError.invalidKey("Not a symmetric COSE_Key with a k")) { try COSEKey(parameters: [1: 4]).recipientKey() }
    #expect(throws: COSEError.invalidKey("Not a symmetric COSE_Key with a k")) { try COSEKey(parameters: [1: 3, -1: .bytes(bytes)]).recipientKey() }
  }
}

/// The sender's description of one recipient (design §1.6).
@Suite struct KeyDistributionTests {
  @Test func aDirectDistributionCarriesItsKeyAndKeyID() throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: 16))
    let distribution = COSEKeyDistribution.direct(key, keyID: Data("our-secret".utf8))
    #expect(distribution.algorithm == .direct && distribution.keyID == Data("our-secret".utf8))
    #expect(distribution.protected.isEmpty && distribution.unprotected.isEmpty)
    guard case .direct(let carried) = distribution.method else {
      Issue.record("not a direct method")
      return
    }
    #expect(try carried.symmetricSecret(for: .a128GCM, operation: .encrypt) == key)
    #expect(COSEKeyDistribution.direct(key).keyID == nil)
  }
}

/// 1.1 behaviour that reading recipients keeps.
@Suite struct RecipientRegressionTests {
  /// At ca9849c, `decrypt(using:)` refused a recipient that is not direct with
  /// ``COSEError/unsupportedAlgorithm(_:)`` of its `alg`, after the content `alg` and before the
  /// nonce. It still does, with the same error, for the recipients that
  /// `decrypt(recipientAt:using:)` reads, whether or not the IV is well-formed.
  @Test func decryptUsingStillRefusesRecipientsThatAreNotDirect() throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    let sealed = try COSEEncrypt.encrypt(plaintext: Data("This is the content.".utf8), algorithm: .a256GCM, using: key)
    let ephemeral = try COSEKey(P256.Signing.PrivateKey().publicKey).cborValue
    let recipients: [(Int64, COSERecipient)] = [
      (-3, COSERecipient(headers: try COSEHeaders(unprotected: [1: -3]), ciphertext: Data(count: 40))),
      (-10, COSERecipient(headers: try COSEHeaders(protected: [1: -10], unprotected: [-20: .bytes(Data([1]))]), ciphertext: Data())),
      (-25, COSERecipient(headers: try COSEHeaders(protected: [1: -25], unprotected: [-1: ephemeral]), ciphertext: Data())),
      (-31, COSERecipient(headers: try COSEHeaders(protected: [1: -31], unprotected: [-1: ephemeral]), ciphertext: Data(count: 40))),
      (-32, COSERecipient(headers: try COSEHeaders(protected: [1: -32], unprotected: [-3: .bytes(Data([1]))]), ciphertext: Data(count: 24))),
    ]
    for (algorithm, recipient) in recipients {
      for iv in [sealed.headers.iv!, Data(count: 11)] {
        let headers = try COSEHeaders(protectedBytes: sealed.headers.protectedBytes, unprotected: [5: .bytes(iv)])
        let message = try COSEEncrypt(headers: headers, ciphertext: sealed.ciphertext, recipients: [recipient])
        #expect(throws: COSEError.unsupportedAlgorithm(COSEAlgorithm(algorithm))) { try message.decrypt(using: key) }
        #expect(throws: COSEError.unsupportedAlgorithm(COSEAlgorithm(algorithm))) { try message.decrypt(using: key, requireProtectedAlgorithm: false, allowedAlgorithms: [.a256GCM, COSEAlgorithm(algorithm)]) }
      }
    }
  }
}
