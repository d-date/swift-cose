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

  /// The public key of a JWK that has `d`, as `senderKey` and the recipient key of ECDH take it.
  @Test func aJWKReadsWithoutItsD() throws {
    let privateKey = P256.Signing.PrivateKey()
    func base64URL(_ data: Data) -> String {
      data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    let point = privateKey.publicKey.x963Representation.dropFirst()
    let jwk: JSON = ["kty": "EC", "crv": "P-256", "x": base64URL(point.prefix(32)), "y": base64URL(point.suffix(32)), "d": base64URL(privateKey.rawRepresentation)]
    #expect(try coseKey(fromJWK: jwk)[COSEKey.dLabel] == .bytes(privateKey.rawRepresentation))
    let publicKey = try coseKey(fromJWK: jwk, publicOnly: true)
    #expect(publicKey[COSEKey.dLabel] == nil)
    #expect(publicKey[COSEKey.xLabel] == .bytes(Data(point.prefix(32))))
  }
}

/// What `SymmetricKey` and the ``COSEKey/recipientKey()`` of a symmetric key hand over.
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
  /// for `wrap key` and `unwrap key`.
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
    #expect(try secret(key([.wrapKey]), .a256KW, .wrapKey) == bytes)
    for operations: [COSEKeyOperation] in [[.unwrapKey], [.decrypt], [.sign, .deriveKey]] {
      #expect(throws: COSEError.invalidKey("key_ops does not allow 5")) { try secret(key(operations), .a256KW, .wrapKey) }
    }
    for operations: [COSEKeyOperation] in [[.encrypt], [.wrapKey, .encrypt]] {
      #expect(throws: COSEError.invalidKey("key_ops does not allow 6")) { try secret(key(operations), .a256KW, .unwrapKey) }
    }
    #expect(throws: COSEError.invalidKey("key_ops does not allow 4")) { try secret(key([.unwrapKey]), .a256GCM, .decrypt) }
    #expect(throws: COSEError.invalidKey("key_ops does not allow 10")) { try secret(key([.macCreate]), .hmacSHA256, .macVerify) }
    #expect(try secret(key([.macVerify]), .hmacSHA256, .macVerify) == bytes)
  }

  @Test func recipientKeyNeedsASymmetricKeyWithK() throws {
    #expect(throws: COSEError.invalidKey("Not a symmetric COSE_Key with a k")) { try COSEKey(parameters: [1: 4]).recipientKey() }
    #expect(throws: COSEError.invalidKey("Not a symmetric COSE_Key with a k")) { try COSEKey(parameters: [1: 3, -1: .bytes(bytes)]).recipientKey() }
  }
}

/// The sender's description of one recipient.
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

/// `decrypt(recipientAt:)` and `verify(recipientAt:)`: every check that public data decides, in
/// their order, before the key is asked.
@Suite struct RecipientReadingTests {
  private let key = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let salt: CBORMap = [-20: .bytes(Data([1]))]
  private let ephemeral = try! COSEKey(P256.Signing.PrivateKey().publicKey).cborValue
  private let direct = try! recipient([1: -6])
  /// A key wrap recipient for the 32-byte key of A256GCM and of HMAC 256/256.
  private let keyWrap = try! recipient([1: -3], ciphertext: Data(count: 40))
  private static let ivError = COSEError.invalidFormat("The IV must be 12 bytes")
  private static let payloadError = COSEError.invalidFormat("The payload is detached and none was given")

  /// Both calls throw `error` without asking the key, on a COSE_Encrypt under A256GCM with an
  /// 11-byte IV and a COSE_Mac under HMAC 256/256 with a detached payload. With `error` `nil`,
  /// every recipient check passes and the calls stop at that IV and that payload.
  private func expect(
    _ error: COSEError?,
    _ recipients: [COSERecipient],
    at index: Int = 0,
    senderKey: COSEKey? = nil,
    kdfContext: COSEKDFContext = COSEKDFContext(),
    allowed: Set<COSEAlgorithm>? = nil,
    understood: Set<COSELabel> = [],
    sourceLocation: SourceLocation = #_sourceLocation
  ) throws {
    let spy = CountingRecipientKey(secret: key)
    let encryptHeaders = try COSEHeaders(protected: [1: COSEAlgorithm.a256GCM.cborValue], unprotected: [5: .bytes(Data(count: 11))])
    let encrypted = try COSEEncrypt(headers: encryptHeaders, ciphertext: Data(count: 36), recipients: recipients)
    #expect(throws: error ?? Self.ivError, sourceLocation: sourceLocation) {
      try encrypted.decrypt(
        recipientAt: index,
        using: spy,
        senderKey: senderKey,
        kdfContext: kdfContext,
        allowedAlgorithms: allowed?.union([.a256GCM]),
        understoodCriticalLabels: understood
      )
    }
    let macHeaders = try COSEHeaders(protected: [1: COSEAlgorithm.hmacSHA256.cborValue])
    let authenticated = try COSEMac(headers: macHeaders, payload: nil, authenticationTag: Data(count: 32), recipients: recipients)
    #expect(throws: error ?? Self.payloadError, sourceLocation: sourceLocation) {
      try authenticated.verify(
        recipientAt: index,
        using: spy,
        senderKey: senderKey,
        kdfContext: kdfContext,
        allowedAlgorithms: allowed?.union([.hmacSHA256]),
        understoodCriticalLabels: understood
      )
    }
    #expect(spy.calls.count == 0, sourceLocation: sourceLocation)
  }

  /// Steps 1 to 3 look at the content headers only, so a broken recipient is not reached: an
  /// AES-CCM or AES-MAC message is refused before any recipient is read (RFC 9053 erratum 8061).
  @Test func theContentHeadersComeFirst() throws {
    let spy = CountingRecipientKey(secret: key)
    let broken = try recipient([1: -3], ciphertext: nil)
    func encrypted(_ protected: CBORMap, _ unprotected: CBORMap = [5: .bytes(Data(count: 12))]) throws -> COSEEncrypt {
      try COSEEncrypt(headers: COSEHeaders(protected: protected, unprotected: unprotected), ciphertext: Data(count: 36), recipients: [broken])
    }
    func authenticated(_ protected: CBORMap, _ unprotected: CBORMap = [:]) throws -> COSEMac {
      try COSEMac(headers: COSEHeaders(protected: protected, unprotected: unprotected), payload: Data(), authenticationTag: Data(count: 32), recipients: [broken])
    }
    #expect(throws: COSEError.criticalHeaderNotUnderstood(99)) { try encrypted([1: 3, 2: [99], 99: 0]).decrypt(recipientAt: 5, using: spy) }
    #expect(throws: COSEError.criticalHeaderNotUnderstood(99)) { try authenticated([1: 5, 2: [99], 99: 0]).verify(recipientAt: 5, using: spy) }
    #expect(throws: COSEError.invalidFormat("Missing alg in the protected header")) { try encrypted([:], [1: 3, 5: .bytes(Data(count: 12))]).decrypt(recipientAt: 5, using: spy) }
    #expect(throws: COSEError.invalidFormat("Missing alg in the protected header")) { try authenticated([:], [1: 5]).verify(recipientAt: 5, using: spy) }
    #expect(throws: COSEError.unsupportedAlgorithm(10)) { try encrypted([1: 10]).decrypt(recipientAt: 5, using: spy, allowedAlgorithms: [10, .a128KW]) }
    #expect(throws: COSEError.unsupportedAlgorithm(14)) { try authenticated([1: 14]).verify(recipientAt: 5, using: spy, allowedAlgorithms: [14, .a128KW]) }
    #expect(throws: COSEError.unsupportedAlgorithm(.a256GCM)) { try encrypted([1: 3]).decrypt(recipientAt: 5, using: spy, allowedAlgorithms: [.a128GCM]) }
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256)) { try authenticated([1: 5]).verify(recipientAt: 5, using: spy, allowedAlgorithms: [.hmacSHA512]) }
    // HMAC 256/64 comes through a recipient only when named.
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try authenticated([1: 4]).verify(recipientAt: 5, using: spy) }
    #expect(throws: COSEError.invalidFormat("There is no recipient at index 5")) { try authenticated([1: 4]).verify(recipientAt: 5, using: spy, allowedAlgorithms: [.hmacSHA256Truncated64]) }
    #expect(spy.calls.count == 0)
  }

  @Test func theIndexMustNameARecipient() throws {
    try expect(nil, [keyWrap])
    try expect(.invalidFormat("There is no recipient at index 1"), [keyWrap], at: 1)
    try expect(.invalidFormat("There is no recipient at index -1"), [keyWrap], at: -1)
  }

  /// RFC 9052 §3.1 for the recipient's own `crit`: the labels its algorithm reads count as
  /// understood, and so do `understoodCriticalLabels`.
  @Test func theRecipientCritIsChecked() throws {
    try expect(.criticalHeaderNotUnderstood(99), [recipient(salt, protected: [1: -10, 2: [99], 99: 0])])
    try expect(nil, [recipient(salt, protected: [1: -10, 2: [99], 99: 0])], understood: [99])
    try expect(nil, [recipient([:], protected: [1: -10, 2: [-20], -20: .bytes(Data([1]))])])
    try expect(.criticalHeaderNotUnderstood(-1), [recipient(salt, protected: [1: -10, 2: [-1], -1: 0])])
    try expect(.criticalHeaderNotUnderstood(99), [recipient([:], protected: [1: -6, 2: [99], 99: 0])])
    // The static key and its id are the caller's to read, so the caller says it understands them.
    let sender = try COSEKey(P256.Signing.PrivateKey().publicKey)
    for (label, value) in [(COSELabel.staticKey, sender.cborValue), (.staticKeyID, .bytes(Data([1])))] {
      let ss = try recipient([:], protected: [1: -27, 2: [label.cborValue], label.cborValue: value])
      try expect(.criticalHeaderNotUnderstood(label), [ss])
      try expect(.invalidFormat("ECDH-SS + HKDF-256 needs a salt or a PartyU nonce"), [ss], understood: [label])
    }
    // A recipient does not inherit the content's IV and Partial IV.
    for label in [COSELabel.iv, .partialIV] {
      try expect(.criticalHeaderNotUnderstood(label), [recipient(salt, protected: [1: -10, 2: [label.cborValue], label.cborValue: .bytes(Data(count: 12))])])
    }
  }

  /// Direct and key wrap read no KDF or ECDH header, so their `crit` understands neither the salt
  /// nor the ephemeral key. The caller's `understoodCriticalLabels` still can, and the shape check
  /// then refuses the protected header that `crit` needs.
  @Test func directAndKeyWrapUnderstandNoKDFOrECDHLabel() throws {
    let families: [(CBORMap, Data, COSEError)] = [
      ([1: -6], Data(), .invalidFormat("A direct recipient has an empty protected header, an empty ciphertext and no recipients")),
      ([1: -3], Data(count: 40), .invalidFormat("A key wrap recipient has an empty protected header")),
    ]
    for (label, value) in [(COSELabel.salt, CBORValue.bytes(Data([1]))), (.ephemeralKey, ephemeral)] {
      for (unprotected, ciphertext, shape) in families {
        let critical = try recipient(unprotected, protected: [2: [label.cborValue], label.cborValue: value], ciphertext: ciphertext)
        try expect(.criticalHeaderNotUnderstood(label), [critical])
        try expect(shape, [critical], understood: [label])
      }
    }
  }

  /// Direct is then the only mode (RFC 9052 §8.5.1), and a direct recipient has an empty
  /// protected header, `h''` and not `h'A0'` (RFC 9053 §6.1.1), an empty ciphertext and no
  /// recipients of its own.
  @Test func aDirectRecipientIsTheOnlyModeAndBare() throws {
    let shape = COSEError.invalidFormat("A direct recipient has an empty protected header, an empty ciphertext and no recipients")
    try expect(nil, [direct])
    try expect(nil, [direct, recipient([1: -6, 4: .bytes(Data([1]))])], at: 1)
    try expect(.invalidFormat("Every recipient is direct when one is"), [direct, keyWrap])
    try expect(.invalidFormat("Every recipient is direct when one is"), [direct, recipient([4: .bytes(Data([1]))])])
    try expect(shape, [recipient([:], protected: [1: -6])])
    try expect(shape, [recipient([1: -6], protectedBytes: hex("A0"))])
    try expect(shape, [recipient([1: -6], ciphertext: Data([0]))])
    try expect(shape, [recipient([1: -6], ciphertext: nil)])
    try expect(shape, [recipient([1: -6], recipients: [direct])])
  }

  /// RFC 9052 §8.5.2 and RFC 9053 §6.2.1: an empty protected header, `h''` only, and the
  /// content or MAC key wrapped, 8 bytes longer. Its own recipients are ignored, and so is the
  /// mode of the others.
  @Test func aKeyWrapRecipientHasAnEmptyProtectedHeaderAndAWrappedKey() throws {
    let protected = COSEError.invalidFormat("A key wrap recipient has an empty protected header")
    let wrapped = COSEError.invalidFormat("A recipient of A128KW wraps a key of 32 bytes in 40")
    try expect(nil, [keyWrap])
    try expect(nil, [recipient([1: -5, 4: .bytes(Data([1]))], ciphertext: Data(count: 40), recipients: [direct])])
    try expect(nil, [keyWrap, direct, recipient([1: "nonsense", -20: "salt"])])
    try expect(protected, [recipient([:], protected: [1: -3], ciphertext: Data(count: 40))])
    try expect(protected, [recipient([1: -3], protectedBytes: hex("A0"), ciphertext: Data(count: 40))])
    for ciphertext in [nil, Data(), Data(count: 32), Data(count: 39), Data(count: 41), Data(count: 48)] {
      try expect(wrapped, [recipient([1: -3], ciphertext: ciphertext)])
    }
  }

  /// direct+HKDF and direct ECDH give the key directly: an empty ciphertext, no recipients of
  /// their own (RFC 9052 §8.5.1 for -10 and -11, and for -25 to -28 since no layer would take
  /// their key), and no other recipient (RFC 9052 §8.5.1, §8.5.4).
  @Test func aDirectKeyAgreementOrKDFRecipientIsAlone() throws {
    let allowed: Set<COSEAlgorithm> = [.directHKDFSHA256, .ecdhESHKDF256, .ecdhSSHKDF512, .a128KW]
    try expect(nil, [recipient(salt, protected: [1: -10])])
    try expect(nil, [recipient([1: -10, -20: .bytes(Data([1]))])])
    try expect(.invalidFormat("A recipient of direct+HKDF-SHA-256 is the only recipient"), [recipient(salt, protected: [1: -10]), recipient(salt, protected: [1: -10])])
    for algorithm: COSEAlgorithm in [.directHKDFSHA256, .directHKDFSHA512, .ecdhESHKDF256, .ecdhESHKDF512, .ecdhSSHKDF256, .ecdhSSHKDF512] {
      let headers: CBORMap = algorithm.recipientFamily!.isEphemeral ? [-1: ephemeral] : salt
      let alone = COSEError.invalidFormat("A recipient of \(algorithm) is the only recipient")
      try expect(alone, [recipient(headers, protected: [1: algorithm.cborValue]), keyWrap], allowed: [algorithm, .a128KW])
    }
    for (algorithm, unprotected) in [(COSEAlgorithm.directHKDFSHA256, salt), (.ecdhESHKDF256, [-1: ephemeral]), (.ecdhSSHKDF512, salt)] {
      let shape = COSEError.invalidFormat("A recipient of \(algorithm) has an empty ciphertext and no recipients")
      let protected: CBORMap = [1: algorithm.cborValue]
      try expect(shape, [recipient(unprotected, protected: protected, ciphertext: Data([0]))], allowed: allowed)
      try expect(shape, [recipient(unprotected, protected: protected, ciphertext: nil)], allowed: allowed)
      try expect(shape, [recipient(unprotected, protected: protected, recipients: [keyWrap])], allowed: allowed)
    }
  }

  /// RFC 9053 Tables 9 and 10: the salt and the PartyU and PartyV fields are byte strings, a
  /// nonce may also be an integer, and the ephemeral key is a COSE_Key. A field that both the
  /// header and `kdfContext` give must be equal.
  @Test func theKDFHeadersHaveTheirTypes() throws {
    let protected: CBORMap = [1: -10]
    try expect(.invalidFormat("Header -20 must be a byte string"), [recipient([-20: "salt"], protected: protected)])
    try expect(.invalidFormat("Header -21 must be a byte string"), [recipient([-20: .bytes(Data([1])), -21: 1], protected: protected)])
    try expect(.invalidFormat("Header -26 must be a byte string"), [recipient(salt, protected: [1: -10, -26: 1])])
    try expect(.invalidFormat("Header -22 must be a byte string or an integer"), [recipient([-22: "nonce"], protected: protected)])
    try expect(.invalidFormat("Header -25 must be a byte string or an integer"), [recipient([-20: .bytes(Data([1])), -25: []], protected: protected)])
    try expect(nil, [recipient([-20: .bytes(Data([1])), -25: -1, -21: .bytes(Data([1]))], protected: protected)])
    let nonceMap = COSEKDFContext(partyUNonce: [:])
    try expect(.invalidFormat("kdfContext.partyUNonce must be a byte string or an integer"), [recipient(salt, protected: protected)], kdfContext: nonceMap)
    let identity = COSEKDFContext(partyUIdentity: Data([2]))
    try expect(.invalidFormat("Header -21 does not match kdfContext"), [recipient([-20: .bytes(Data([1])), -21: .bytes(Data([1]))], protected: protected)], kdfContext: identity)
    try expect(nil, [recipient([-20: .bytes(Data([1])), -21: .bytes(Data([2]))], protected: protected)], kdfContext: identity)
    let nonce = COSEKDFContext(partyVNonce: 0)
    try expect(.invalidFormat("Header -25 does not match kdfContext"), [recipient([-20: .bytes(Data([1])), -25: 1], protected: protected)], kdfContext: nonce)
    try expect(nil, [recipient([-20: .bytes(Data([1])), -25: 0], protected: protected)], kdfContext: nonce)

    let allowed: Set<COSEAlgorithm> = [.ecdhESA128KW]
    let agreement: CBORMap = [1: -29]
    try expect(.invalidFormat("ECDH-ES + A128KW needs an ephemeral key"), [recipient([:], protected: agreement, ciphertext: Data(count: 40))], allowed: allowed)
    try expect(.invalidFormat("A COSE_Key is a map"), [recipient([-1: .bytes(Data([1]))], protected: agreement, ciphertext: Data(count: 40))], allowed: allowed)
    try expect(
      .invalidFormat("A COSE_Key needs a kty that is an integer or a text string"),
      [recipient([-1: [-1: 1]], protected: agreement, ciphertext: Data(count: 40))],
      allowed: allowed
    )
  }

  /// RFC 9053 §6.1.2 and §6.3.1: direct+HKDF and ECDH-SS + HKDF need a salt or a PartyU nonce, and
  /// an empty one counts as none. ECDH-SS + key wrap does not.
  @Test func aSaltOrANonceMakesTheKeyUnique() throws {
    for algorithm: COSEAlgorithm in [.directHKDFSHA256, .directHKDFSHA512, .ecdhSSHKDF256, .ecdhSSHKDF512] {
      let missing = COSEError.invalidFormat("\(algorithm) needs a salt or a PartyU nonce")
      // ECDH-SS then stops at the missing sender key, the first check after the headers.
      let passed: COSEError? = algorithm.recipientFamily == .keyDerivation ? nil : .invalidKey("\(algorithm) needs the sender's static key as senderKey")
      let allowed: Set<COSEAlgorithm> = [algorithm]
      let protected: CBORMap = [1: algorithm.cborValue]
      try expect(missing, [recipient([:], protected: protected)], allowed: allowed)
      try expect(missing, [recipient([-20: .bytes(Data())], protected: protected)], allowed: allowed)
      try expect(missing, [recipient([-22: .bytes(Data())], protected: protected)], allowed: allowed)
      try expect(missing, [recipient([-25: 0], protected: protected)], allowed: allowed)
      try expect(missing, [recipient([:], protected: protected)], kdfContext: COSEKDFContext(partyUNonce: .bytes(Data())), allowed: allowed)
      try expect(passed, [recipient([-20: .bytes(Data([0]))], protected: protected)], allowed: allowed)
      try expect(passed, [recipient([-22: 0], protected: protected)], allowed: allowed)
      try expect(passed, [recipient([-22: .bytes(Data([0]))], protected: protected)], allowed: allowed)
      try expect(passed, [recipient([:], protected: protected)], kdfContext: COSEKDFContext(partyUNonce: -1), allowed: allowed)
    }
    try expect(.invalidKey("ECDH-SS + A128KW needs the sender's static key as senderKey"), [recipient([:], protected: [1: -32], ciphertext: Data(count: 40))])
  }

  /// Recipient algorithms are direct and the 15 of RFC 9053 §6, in `allowedAlgorithms` when it is
  /// given, ECDH-SS when `senderKey` is given, and in a COSE_Mac not ECDH-ES unless named. `alg`
  /// may sit in either bucket whatever `requireProtectedAlgorithm` says.
  @Test func theRecipientAlgorithmIsChecked() throws {
    try expect(.invalidFormat("Missing alg"), [recipient([4: .bytes(Data([1]))])])
    for algorithm: COSEAlgorithm in [.a128GCM, .hmacSHA256, -12, -13, -7, "direct", -65536] {
      try expect(.unsupportedAlgorithm(algorithm), [recipient([1: algorithm.cborValue], ciphertext: Data(count: 40))])
    }
    try expect(.unsupportedAlgorithm(.a128KW), [keyWrap], allowed: [.a256KW])
    try expect(nil, [keyWrap], allowed: [.a128KW])
    try expect(.unsupportedAlgorithm(.direct), [direct], allowed: [])
    let sender = try COSEKey(P256.Signing.PrivateKey().publicKey)
    try expect(.unsupportedAlgorithm(.a128KW), [keyWrap], senderKey: sender)
    try expect(.unsupportedAlgorithm(.directHKDFSHA256), [recipient(salt, protected: [1: -10])], senderKey: sender)
    try expect(.unsupportedAlgorithm(.ecdhESA128KW), [recipient([:], protected: [1: -29], ciphertext: Data(count: 40))], senderKey: sender, allowed: [.ecdhESA128KW])
    try expect(.invalidFormat("ECDH-SS + HKDF-256 needs a salt or a PartyU nonce"), [recipient([:], protected: [1: -27])], senderKey: sender)

    // In a COSE_Mac, ECDH-ES is refused before its headers are read unless it is named.
    let spy = CountingRecipientKey(secret: key)
    let es = try recipient([:], protected: [1: -25])
    let authenticated = try COSEMac(headers: COSEHeaders(protected: [1: 5]), payload: nil, authenticationTag: Data(count: 32), recipients: [es])
    #expect(throws: COSEError.unsupportedAlgorithm(.ecdhESHKDF256)) { try authenticated.verify(recipientAt: 0, using: spy) }
    #expect(throws: COSEError.invalidFormat("ECDH-ES + HKDF-256 needs an ephemeral key")) {
      try authenticated.verify(recipientAt: 0, using: spy, allowedAlgorithms: [.hmacSHA256, .ecdhESHKDF256])
    }
    let encrypted = try COSEEncrypt(headers: COSEHeaders(protected: [1: 3], unprotected: [5: .bytes(Data(count: 12))]), ciphertext: Data(count: 36), recipients: [es])
    #expect(throws: COSEError.invalidFormat("ECDH-ES + HKDF-256 needs an ephemeral key")) { try encrypted.decrypt(recipientAt: 0, using: spy) }
    #expect(spy.calls.count == 0)
  }

  /// In a COSE_Mac every ECDH-ES algorithm is refused unless `allowedAlgorithms` names it, before
  /// its headers are read: the recipient here has no ephemeral key.
  @Test func everyEphemeralRecipientIsGatedInAMac() throws {
    let spy = CountingRecipientKey(secret: key)
    for algorithm: COSEAlgorithm in [.ecdhESHKDF256, .ecdhESHKDF512, .ecdhESA128KW, .ecdhESA192KW, .ecdhESA256KW] {
      let es = try recipient([:], protected: [1: algorithm.cborValue], ciphertext: algorithm.recipientFamily!.wrapsKey ? Data(count: 40) : Data())
      let authenticated = try COSEMac(headers: COSEHeaders(protected: [1: 5]), payload: Data(), authenticationTag: Data(count: 32), recipients: [es])
      #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try authenticated.verify(recipientAt: 0, using: spy) }
      #expect(throws: COSEError.invalidFormat("\(algorithm) needs an ephemeral key")) {
        try authenticated.verify(recipientAt: 0, using: spy, allowedAlgorithms: [.hmacSHA256, algorithm])
      }
    }
    #expect(spy.calls.count == 0)
  }

  /// The `static key` header is never the sender's key that ECDH-SS trusts: only `senderKey` is.
  @Test func theStaticKeyHeaderIsNotTrusted() throws {
    let attacker = try COSEKey(P256.Signing.PrivateKey().publicKey).cborValue
    try expect(.invalidKey("ECDH-SS + HKDF-256 needs the sender's static key as senderKey"), [recipient([-2: attacker, -20: .bytes(Data([1]))], protected: [1: -27])])
    try expect(.invalidKey("ECDH-SS + A128KW needs the sender's static key as senderKey"), [recipient([-2: attacker], protected: [1: -32], ciphertext: Data(count: 40))])
  }

  /// A key wrap recipient wraps a key as long as the content or MAC `alg` takes, 8 bytes longer.
  @Test func theWrappedKeyLengthFollowsTheBodyAlgorithm() throws {
    let spy = CountingRecipientKey(secret: key)
    let keyWrap = try recipient([1: -3], ciphertext: Data(count: 40))
    for (algorithm, length) in [(COSEAlgorithm.a128GCM, 16), (.a192GCM, 24)] {
      let headers = try COSEHeaders(protected: [1: algorithm.cborValue], unprotected: [5: .bytes(Data(count: 12))])
      let encrypted = try COSEEncrypt(headers: headers, ciphertext: Data(count: 36), recipients: [keyWrap])
      #expect(throws: COSEError.invalidFormat("A recipient of A128KW wraps a key of \(length) bytes in \(length + 8)")) { try encrypted.decrypt(recipientAt: 0, using: spy) }
    }
    for (algorithm, length) in [(COSEAlgorithm.hmacSHA384, 48), (.hmacSHA512, 64)] {
      let authenticated = try COSEMac(headers: COSEHeaders(protected: [1: algorithm.cborValue]), payload: Data(), authenticationTag: Data(count: length), recipients: [keyWrap])
      #expect(throws: COSEError.invalidFormat("A recipient of A128KW wraps a key of \(length) bytes in \(length + 8)")) { try authenticated.verify(recipientAt: 0, using: spy) }
    }
    #expect(spy.calls.count == 0)
  }

  /// The recipient is judged before the nonce, as in 1.1, so a well-formed key wrap
  /// recipient on a message with an 11-byte IV stops at the IV without asking the key, while
  /// `decrypt(using:)` still stops at the recipient.
  @Test func theRecipientStageKeepsItsPlaceBeforeTheNonce() throws {
    try expect(nil, [keyWrap])
    let headers = try COSEHeaders(protected: [1: 3], unprotected: [5: .bytes(Data(count: 11))])
    let message = try COSEEncrypt(headers: headers, ciphertext: Data(count: 36), recipients: [keyWrap])
    #expect(throws: COSEError.unsupportedAlgorithm(.a128KW)) { try message.decrypt(using: key) }
    // So is a detached ciphertext that is missing, or given for a message that carries its own.
    let spy = CountingRecipientKey(secret: key)
    let detached = try COSEEncrypt(headers: COSEHeaders(protected: [1: 3], unprotected: [5: .bytes(Data(count: 12))]), ciphertext: nil, recipients: [keyWrap])
    let carried = try COSEEncrypt(headers: detached.headers, ciphertext: Data(count: 36), recipients: [keyWrap])
    #expect(throws: COSEError.unsupportedAlgorithm(.a128KW)) { try detached.decrypt(using: key) }
    #expect(throws: COSEError.unsupportedAlgorithm(.a128KW)) { try carried.decrypt(using: key, detachedCiphertext: Data(count: 36)) }
    #expect(throws: COSEError.invalidFormat("There is no recipient at index 1")) { try detached.decrypt(recipientAt: 1, using: spy) }
    #expect(throws: COSEError.invalidFormat("There is no recipient at index 1")) { try carried.decrypt(recipientAt: 1, using: spy, detachedCiphertext: Data(count: 36)) }
    #expect(spy.calls.count == 0)
  }

  /// A direct+HKDF or key wrap recipient that passes every public check asks the key once, when the
  /// content is decrypted or the tag checked; the key here is not the sender's, so both fail.
  @Test func aRecipientThatPassesTheChecksAsksTheKeyOnce() throws {
    let sealed = try COSEEncrypt.encrypt(plaintext: Data("x".utf8), algorithm: .a256GCM, using: key)
    for recipient in [try recipient(salt, protected: [1: -10]), try recipient([1: -5], ciphertext: Data(count: 40))] {
      let spy = CountingRecipientKey(secret: key)
      let encrypted = try COSEEncrypt(headers: sealed.headers, ciphertext: sealed.ciphertext, recipients: [recipient])
      #expect(throws: COSEError.self) { try encrypted.decrypt(recipientAt: 0, using: spy) }
      let authenticated = try COSEMac(headers: COSEHeaders(protected: [1: 5]), payload: Data(), authenticationTag: Data(count: 32), recipients: [recipient])
      #expect(throws: COSEError.self) { try authenticated.verify(recipientAt: 0, using: spy) }
      #expect(spy.calls.count == 2)
    }
  }
}

/// The direct family through the public API.
@Suite struct DirectRecipientTests {
  private let plaintext = Data("This is the content.".utf8)
  private let key = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let direct = [try! recipient([1: -6])]

  @Test func aDirectRecipientGivesTheSharedKey() throws {
    let spy = CountingRecipientKey(secret: key)
    let encrypted = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, keyID: Data([1]), using: key)
    #expect(try encrypted.decrypt(recipientAt: 0, using: spy) == plaintext)
    #expect(spy.calls.count == 1)
    let longKey = SymmetricKey(data: Data(repeating: 7, count: 48))
    let authenticated = try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA384, recipients: direct, using: longKey)
    try authenticated.verify(recipientAt: 0, using: longKey)
    let detached = try COSEMac(headers: authenticated.headers, payload: nil, authenticationTag: authenticated.authenticationTag, recipients: direct)
    try detached.verify(recipientAt: 0, using: longKey, detachedPayload: plaintext)
  }

  /// `allowedAlgorithms` binds the recipient `alg` too, direct included.
  @Test func allowedAlgorithmsMustNameDirect() throws {
    let encrypted = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    #expect(try encrypted.decrypt(using: key, allowedAlgorithms: [.a256GCM]) == plaintext)
    #expect(throws: COSEError.unsupportedAlgorithm(.direct)) { try encrypted.decrypt(recipientAt: 0, using: key, allowedAlgorithms: [.a256GCM]) }
    #expect(try encrypted.decrypt(recipientAt: 0, using: key, allowedAlgorithms: [.a256GCM, .direct]) == plaintext)
    let authenticated = try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256, recipients: direct, using: key)
    #expect(throws: COSEError.unsupportedAlgorithm(.direct)) { try authenticated.verify(recipientAt: 0, using: key, allowedAlgorithms: [.hmacSHA256]) }
    try authenticated.verify(recipientAt: 0, using: key, allowedAlgorithms: [.hmacSHA256, .direct])
  }

  /// What the key and the content algorithm check still applies, and every failed tag is one
  /// error: ``COSEError/decryptionFailed`` or ``COSEError/verificationFailed``.
  @Test func theKeyIsCheckedAsForDecryptUsing() throws {
    let encrypted = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, using: key)
    #expect(throws: COSEError.invalidKey("A256GCM needs a key of 32 bytes")) { try encrypted.decrypt(recipientAt: 0, using: SymmetricKey(data: Data(count: 16))) }
    #expect(throws: COSEError.decryptionFailed) { try encrypted.decrypt(recipientAt: 0, using: SymmetricKey(data: Data(count: 32))) }
    let bound = try COSEKey.symmetric(key, algorithm: .chaCha20Poly1305).recipientKey()
    #expect(throws: COSEError.unsupportedAlgorithm(.a256GCM)) { try encrypted.decrypt(recipientAt: 0, using: bound) }
    let encryptOnly = try COSEKey.symmetric(key, keyOperations: [.encrypt]).recipientKey()
    #expect(throws: COSEError.invalidKey("key_ops does not allow 4")) { try encrypted.decrypt(recipientAt: 0, using: encryptOnly) }
    #expect(try encrypted.decrypt(recipientAt: 0, using: COSEKey.symmetric(key, algorithm: .a256GCM, keyOperations: [.decrypt]).recipientKey()) == plaintext)

    let authenticated = try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256, recipients: direct, using: key)
    #expect(throws: COSEError.invalidKey("HMAC 256/256 needs a key of at least 32 bytes")) { try authenticated.verify(recipientAt: 0, using: SymmetricKey(data: Data(count: 16))) }
    #expect(throws: COSEError.verificationFailed) { try authenticated.verify(recipientAt: 0, using: SymmetricKey(data: Data(count: 32))) }
    let createOnly = try COSEKey.symmetric(key, keyOperations: [.macCreate]).recipientKey()
    #expect(throws: COSEError.invalidKey("key_ops does not allow 10")) { try authenticated.verify(recipientAt: 0, using: createOnly) }
  }

  /// A key recovered from a recipient has no Base IV.
  @Test func aPartialIVNeedsTheKeyOfDecryptUsing() throws {
    let withBase = try COSEKey.symmetric(key, baseIV: Data(count: 12))
    let encrypted = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, nonce: .partialIV(Data([1])), using: withBase.contentKey())
    #expect(try encrypted.decrypt(using: withBase.contentKey()) == plaintext)
    let spy = CountingRecipientKey(secret: key)
    let error = COSEError.invalidKey("A Partial IV needs a key with a Base IV of 12 bytes")
    #expect(throws: error) { try encrypted.decrypt(recipientAt: 0, using: spy) }
    #expect(throws: error) { try encrypted.decrypt(recipientAt: 0, using: withBase.recipientKey()) }
    // Whatever its length, where `decrypt(using:)` judges the length first.
    let long = try COSEEncrypt(
      headers: COSEHeaders(protectedBytes: encrypted.headers.protectedBytes, unprotected: [COSELabel.partialIV.cborValue: .bytes(Data(count: 13))]),
      ciphertext: encrypted.ciphertext,
      recipients: encrypted.recipients
    )
    #expect(throws: COSEError.invalidFormat("The Partial IV is longer than 12 bytes")) { try long.decrypt(using: withBase.contentKey()) }
    #expect(throws: error) { try long.decrypt(recipientAt: 0, using: spy) }
    // The recipient is judged first, as for an IV.
    #expect(throws: COSEError.invalidFormat("There is no recipient at index 1")) { try encrypted.decrypt(recipientAt: 1, using: spy) }
    #expect(spy.calls.count == 0)
  }

  /// HMAC 256/64 only when `allowedAlgorithms` names it, even for a key whose `alg` is HMAC
  /// 256/64, which `verify(using:)` accepts.
  @Test func theTruncatedTagNeedsToBeNamed() throws {
    let authenticated = try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256Truncated64, recipients: direct, using: key)
    let bound = try COSEKey.symmetric(key, algorithm: .hmacSHA256Truncated64)
    try authenticated.verify(using: bound.authenticator())
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try authenticated.verify(recipientAt: 0, using: bound.recipientKey()) }
    try authenticated.verify(recipientAt: 0, using: bound.recipientKey(), allowedAlgorithms: [.hmacSHA256Truncated64, .direct])
  }

  /// Every cose-wg vector with a direct recipient gives through `decrypt(recipientAt: 0)` and
  /// `verify(recipientAt: 0)` what it gives through `decrypt(using:)` and `verify(using:)`, once
  /// `allowedAlgorithms` names direct, except that a Partial IV needs the Base IV that only the
  /// latter takes.
  @Test func theDirectVectorsGiveWhatTheyGaveBefore() throws {
    var encrypted = 0
    for folder in ["enveloped-tests", "aes-gcm-examples", "chacha-poly-examples"] {
      for vector in try Vector.all(in: folder) {
        guard let body = vector.input["enveloped"] as? JSON else { continue }
        let raw = try coseKey(fromJWK: (body["recipients"] as! [JSON])[0]["key"] as! JSON).symmetricKey()
        let aad = externalAAD(body)
        let expected = Data((vector.input["plaintext"] as! String).utf8)
        let fails = vector.isFailure || vector.json["fail"] as? Bool == true
        let partialIV = ((body["unprotected"] as? JSON)?["partialIV_hex"] as? String).map(hex)
        let baseIV = ((body["unsent"] as? JSON)?["IV_hex"] as? String).map(hex).map { iv in
          Data(zip(iv, Data(count: iv.count - (partialIV?.count ?? 0)) + (partialIV ?? Data())).map { $0 ^ $1 })
        }
        let contentKey = try COSEKey.symmetric(raw, baseIV: baseIV).contentKey()
        let bytes = vector.output
        let before = Result { () throws(COSEError) -> Data in try COSEEncrypt(decoding: bytes).decrypt(using: contentKey, externalAAD: aad, requireProtectedAlgorithm: false) }
        let now = Result { () throws(COSEError) -> Data in
          try COSEEncrypt(decoding: bytes).decrypt(recipientAt: 0, using: raw, externalAAD: aad, requireProtectedAlgorithm: false)
        }
        if partialIV != nil {
          #expect(before == .success(expected), "\(vector.name)")
          #expect(now == .failure(.invalidKey("A Partial IV needs a key with a Base IV of 12 bytes")), "\(vector.name)")
        } else {
          #expect(now == before, "\(vector.name)")
          #expect(now == .success(expected) || fails, "\(vector.name)")
          #expect((try? now.get()) == nil || !fails, "\(vector.name)")
        }
        if case .success = now {
          let message = try COSEEncrypt(decoding: bytes)
          let algorithm = try message.headers.algorithm(requireProtected: false)
          #expect(throws: COSEError.unsupportedAlgorithm(.direct)) {
            try message.decrypt(recipientAt: 0, using: raw, externalAAD: aad, requireProtectedAlgorithm: false, allowedAlgorithms: [algorithm])
          }
          #expect(try message.decrypt(recipientAt: 0, using: raw, externalAAD: aad, requireProtectedAlgorithm: false, allowedAlgorithms: [algorithm, .direct]) == expected)
        }
        encrypted += 1
      }
    }
    var authenticated = 0
    let hmacs: Set<COSEAlgorithm> = [.hmacSHA256Truncated64, .hmacSHA256, .hmacSHA384, .hmacSHA512]
    for folder in ["mac-tests", "hmac-examples"] {
      for vector in try Vector.all(in: folder) {
        guard let body = vector.input["mac"] as? JSON else { continue }
        let raw = try coseKey(fromJWK: (body["recipients"] as! [JSON])[0]["key"] as! JSON).symmetricKey()
        let aad = externalAAD(body)
        let bytes = vector.output
        let before = Result { () throws(COSEError) -> Bool in
          try COSEMac(decoding: bytes).verify(using: raw, externalAAD: aad, requireProtectedAlgorithm: false, allowedAlgorithms: hmacs)
          return true
        }
        let now = Result { () throws(COSEError) -> Bool in
          try COSEMac(decoding: bytes).verify(recipientAt: 0, using: raw, externalAAD: aad, requireProtectedAlgorithm: false, allowedAlgorithms: hmacs.union([.direct]))
          return true
        }
        #expect(now == before, "\(vector.name)")
        #expect((now == .success(true)) != vector.isFailure, "\(vector.name)")
        authenticated += 1
      }
    }
    #expect(encrypted == 16 && authenticated == 15)
  }
}

/// `encrypt(…recipients:)` and `authenticate(…recipients:)` with a direct recipient: the key the
/// sender and the recipient share is the content or MAC key (RFC 9053 §6.1.1).
@Suite struct DirectSendingTests {
  private let plaintext = Data("This is the content.".utf8)
  private let keyID = Data("our-secret".utf8)
  private let aad = Data("external".utf8)
  /// `[h'', {1: -6, 4: 'our-secret'}, h'']`, in the order the cose-wg vectors write it.
  private let directWithKeyID = hex("8340A20125044A6F75722D73656372657440")

  @Test(arguments: [(COSEAlgorithm.a128GCM, 16), (.a192GCM, 24), (.a256GCM, 32), (.chaCha20Poly1305, 32)])
  func aDirectRecipientEncryptsUnderTheSharedKey(algorithm: COSEAlgorithm, size: Int) throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: size))
    let message = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: algorithm, recipients: [.direct(key, keyID: keyID)], externalAAD: aad)
    #expect(message.recipients.map(\.cborValue.encoded) == [directWithKeyID])
    #expect(try message.decrypt(recipientAt: 0, using: key, externalAAD: aad) == plaintext)
    #expect(try message.decrypt(using: key, externalAAD: aad) == plaintext)
    #expect(try COSEEncrypt(decoding: message.encoded()).decrypt(recipientAt: 0, using: key, externalAAD: aad) == plaintext)
    let bound = try COSEKey.symmetric(key, algorithm: algorithm, keyOperations: [.encrypt]).recipientKey()
    let fromBound = try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: algorithm, recipients: [.direct(bound)])
    #expect(fromBound.recipients.map(\.cborValue.encoded) == [hex("8340A1012540")])
    #expect(try fromBound.decrypt(recipientAt: 0, using: key) == plaintext)
  }

  @Test(arguments: [(COSEAlgorithm.hmacSHA256Truncated64, 32), (.hmacSHA256, 32), (.hmacSHA384, 48), (.hmacSHA512, 64)])
  func aDirectRecipientAuthenticatesUnderTheSharedKey(algorithm: COSEAlgorithm, size: Int) throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: size))
    let allowed: Set<COSEAlgorithm> = [algorithm, .direct]
    let message = try COSEMac.authenticate(payload: plaintext, algorithm: algorithm, recipients: [.direct(key, keyID: keyID)], externalAAD: aad)
    #expect(message.recipients.map(\.cborValue.encoded) == [directWithKeyID])
    #expect(try COSEMac.authenticate(payload: plaintext, algorithm: algorithm, recipients: message.recipients, externalAAD: aad, using: key) == message)
    try message.verify(recipientAt: 0, using: key, externalAAD: aad, allowedAlgorithms: allowed)
    try message.verify(using: key, externalAAD: aad, allowedAlgorithms: [algorithm])
    let detached = try COSEMac.authenticate(payload: plaintext, algorithm: algorithm, recipients: [.direct(key)], detach: true)
    #expect(detached.payload == nil)
    try detached.verify(recipientAt: 0, using: key, detachedPayload: plaintext, allowedAlgorithms: allowed)
    let bound = try COSEKey.symmetric(key, algorithm: algorithm, keyOperations: [.macCreate]).recipientKey()
    #expect(try COSEMac.authenticate(payload: plaintext, algorithm: algorithm, recipients: [.direct(bound)]).authenticationTag == detached.authenticationTag)
  }

  /// The shared key is checked on the way out as on the way in: its length, its `alg` and its
  /// `key_ops`.
  @Test func theSharedKeyIsCheckedAsForEncryptUsing() throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    #expect(throws: COSEError.invalidKey("A128GCM needs a key of 16 bytes")) { try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a128GCM, recipients: [.direct(key)]) }
    let decryptOnly = try COSEKey.symmetric(key, keyOperations: [.decrypt]).recipientKey()
    #expect(throws: COSEError.invalidKey("key_ops does not allow 3")) { try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, recipients: [.direct(decryptOnly)]) }
    let chaCha = try COSEKey.symmetric(key, algorithm: .chaCha20Poly1305).recipientKey()
    #expect(throws: COSEError.unsupportedAlgorithm(.a256GCM)) { try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, recipients: [.direct(chaCha)]) }
    #expect(throws: COSEError.invalidKey("HMAC 384/384 needs a key of at least 48 bytes")) { try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA384, recipients: [.direct(key)]) }
    let verifyOnly = try COSEKey.symmetric(key, keyOperations: [.macVerify]).recipientKey()
    #expect(throws: COSEError.invalidKey("key_ops does not allow 9")) { try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256, recipients: [.direct(verifyOnly)]) }
  }

  /// Every cose-wg pass vector with a direct recipient comes out of `encrypt(…recipients:)`, with
  /// the IV its `rng_stream` drew, and of `authenticate(…recipients:)` byte for byte. A Partial IV
  /// needs a Base IV, which a key from a recipient does not have.
  @Test func theDirectVectorsComeOutByteForByte() throws {
    let algorithms: [String: COSEAlgorithm] = [
      "A128GCM": .a128GCM, "A192GCM": .a192GCM, "A256GCM": .a256GCM, "ChaCha-Poly1305": .chaCha20Poly1305,
      "HS256/64": .hmacSHA256Truncated64, "HS256": .hmacSHA256, "HS384": .hmacSHA384, "HS512": .hmacSHA512,
    ]
    var reproduced = 0
    var refused = 0
    for folder in ["enveloped-tests", "aes-gcm-examples", "chacha-poly-examples", "mac-tests", "hmac-examples"] {
      for vector in try Vector.all(in: folder) where !vector.isFailure && vector.json["fail"] as? Bool != true {
        let enveloped = vector.input["enveloped"] as? JSON
        guard let body = enveloped ?? vector.input["mac"] as? JSON else { continue }
        let protectedInput = body["protected"] as? JSON ?? [:]
        let unprotectedInput = body["unprotected"] as? JSON ?? [:]
        let recipientInput = (body["recipients"] as! [JSON])[0]
        let key = try coseKey(fromJWK: recipientInput["key"] as! JSON).symmetricKey()
        let recipients = [COSEKeyDistribution.direct(key, keyID: Data(((recipientInput["unprotected"] as! JSON)["kid"] as! String).utf8))]
        let algorithm = algorithms[(protectedInput["alg"] ?? unprotectedInput["alg"]) as! String]!
        let inProtected = protectedInput["alg"] != nil
        let header: CBORMap = [COSELabel.algorithm.cborValue: algorithm.cborValue]
        let protected = inProtected ? header : CBORMap()
        let unprotected = inProtected ? CBORMap() : header
        let content = Data((vector.input["plaintext"] as! String).utf8)
        let aad = externalAAD(body)
        let failures = vector.input["failures"] as? JSON ?? [:]
        let changedProtected = (failures["ChangeProtected"] as? String).map(hex)
        let tagged = failures["RemoveCBORTag"] == nil
        let bytes: Data
        if enveloped != nil {
          if let partialIV = (unprotectedInput["partialIV_hex"] as? String).map(hex) {
            #expect(throws: COSEError.invalidKey("A Partial IV needs a key with a Base IV of 12 bytes"), "\(vector.name)") {
              try COSEEncrypt.encrypt(plaintext: content, algorithm: algorithm, protected: protected, unprotected: unprotected, recipients: recipients, externalAAD: aad, nonce: .partialIV(partialIV))
            }
            refused += 1
            continue
          }
          var message = try COSEEncrypt.encrypt(
            plaintext: content,
            algorithm: algorithm,
            protected: protected,
            unprotected: unprotected,
            recipients: recipients,
            externalAAD: aad,
            nonce: .iv(hex((vector.input["rng_stream"] as! [String])[0])),
            requireProtectedAlgorithm: inProtected
          )
          if let changedProtected {
            let headers = try COSEHeaders(protectedBytes: changedProtected, unprotected: message.headers.unprotected)
            message = try COSEEncrypt(headers: headers, ciphertext: message.ciphertext, recipients: message.recipients)
          }
          bytes = message.encoded(tagged: tagged)
        } else {
          var message = try COSEMac.authenticate(
            payload: content,
            algorithm: algorithm,
            protected: protected,
            unprotected: unprotected,
            recipients: recipients,
            externalAAD: aad,
            requireProtectedAlgorithm: inProtected
          )
          if let changedProtected {
            let headers = try COSEHeaders(protectedBytes: changedProtected, unprotected: message.headers.unprotected)
            message = try COSEMac(headers: headers, payload: message.payload, authenticationTag: message.authenticationTag, recipients: message.recipients)
          }
          bytes = message.encoded(tagged: tagged)
        }
        #expect(bytes == vector.output, "\(vector.name)")
        reproduced += 1
      }
    }
    #expect(reproduced == 16 && refused == 1)
  }
}

/// What `encrypt(…recipients:)` and `authenticate(…recipients:)` refuse from public data, before
/// any key is asked.
@Suite struct SendingRuleTests {
  private let plaintext = Data("This is the content.".utf8)
  private let spy = CountingRecipientKey(secret: SymmetricKey(data: Data(repeating: 7, count: 32)))
  /// A P-256 public key, without `d`, as the recipient of ECDH.
  private let peer = try! COSEKey(P256.Signing.PrivateKey().publicKey)

  /// A distribution as the factories of direct+HKDF, key wrap and ECDH make one.
  private func distribution(
    _ algorithm: COSEAlgorithm,
    _ method: COSEKeyDistribution.Method,
    keyID: Data? = nil,
    protected: CBORMap = [:],
    unprotected: CBORMap = [:],
    kdfContext: COSEKDFContext = COSEKDFContext()
  ) -> COSEKeyDistribution {
    COSEKeyDistribution(algorithm: algorithm, method: method, keyID: keyID, protected: protected, unprotected: unprotected, kdfContext: kdfContext)
  }

  /// Both calls throw `error`, and no key is asked.
  private func expect(_ error: COSEError, _ recipients: [COSEKeyDistribution], sourceLocation: SourceLocation = #_sourceLocation) {
    #expect(throws: error, sourceLocation: sourceLocation) { try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, recipients: recipients) }
    #expect(throws: error, sourceLocation: sourceLocation) { try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256, recipients: recipients) }
    #expect(spy.calls.count == 0, sourceLocation: sourceLocation)
  }

  /// The content `alg` is AEAD and the MAC `alg` HMAC before any recipient is written.
  @Test func theBodyAlgorithmComesFirst() {
    for algorithm: COSEAlgorithm in [.hmacSHA256, 10, .direct, .a128KW] {
      #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: algorithm, recipients: []) }
    }
    for algorithm: COSEAlgorithm in [.a128GCM, 14, .direct] {
      #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try COSEMac.authenticate(payload: plaintext, algorithm: algorithm, recipients: [.direct(spy)]) }
    }
    #expect(throws: COSEError.invalidFormat("alg must be in the protected header")) {
      try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256, unprotected: [1: 5], recipients: [.direct(spy)])
    }
    // So are the content headers and the nonce.
    let nonceHeaders = "encrypt writes the IV or Partial IV that its nonce argument gives"
    let cases: [(CBORMap, CBORMap, COSENonce, String)] = [
      ([:], [5: .bytes(Data(count: 12))], .random, nonceHeaders),
      ([6: .bytes(Data([1]))], [:], .random, nonceHeaders),
      ([1: 1], [:], .random, "alg does not match the signer's or key's algorithm"),
      ([:], [1: 3], .random, "alg must be in the protected header"),
      ([:], [:], .iv(Data(count: 11)), "The IV must be 12 bytes"),
    ]
    for (protected, unprotected, nonce, error) in cases {
      #expect(throws: COSEError.invalidFormat(error)) {
        try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, protected: protected, unprotected: unprotected, recipients: [.direct(spy)], nonce: nonce)
      }
    }
    #expect(spy.calls.count == 0)
  }

  @Test func aMessageNeedsARecipient() {
    expect(.invalidFormat("A message needs at least one recipient"), [])
  }

  /// RFC 9052 §8.5.1 and §8.5.4: a direct, direct+HKDF or direct ECDH recipient gives the key, so
  /// it is the only recipient. Only the families that wrap a fresh key go together.
  @Test func aRecipientThatGivesTheKeyIsTheOnlyOne() {
    let keyWrap = distribution(.a128KW, .keyWrap(key: spy))
    expect(.invalidFormat("A recipient of direct is the only recipient"), [.direct(spy), .direct(spy)])
    expect(.invalidFormat("A recipient of direct is the only recipient"), [keyWrap, .direct(spy)])
    expect(.invalidFormat("A recipient of direct+HKDF-SHA-512 is the only recipient"), [keyWrap, distribution(.directHKDFSHA512, .keyDerivation(secret: spy))])
    expect(.invalidFormat("A recipient of ECDH-SS + HKDF-256 is the only recipient"), [distribution(.ecdhSSHKDF256, .keyAgreement(recipientKey: peer, senderKey: spy)), keyWrap])
    expect(.invalidFormat("A recipient of ECDH-ES + HKDF-512 is the only recipient"), [keyWrap, distribution(.ecdhESHKDF512, .keyAgreement(recipientKey: peer, senderKey: nil))])
  }

  /// Each family's factory names an algorithm of that family (RFC 9053 §6).
  @Test func theAlgorithmIsOfTheFamily() {
    expect(.unsupportedAlgorithm(.a128KW), [distribution(.a128KW, .direct(spy))])
    expect(.unsupportedAlgorithm(.a128GCM), [distribution(.a128GCM, .direct(spy))])
    expect(.unsupportedAlgorithm(.direct), [distribution(.direct, .keyWrap(key: spy))])
    expect(.unsupportedAlgorithm(-12), [distribution(-12, .keyDerivation(secret: spy))])
    expect(.unsupportedAlgorithm(.ecdhESA128KW), [distribution(.ecdhESA128KW, .keyWrap(key: spy))])
    expect(.unsupportedAlgorithm(.a256KW), [distribution(.a256KW, .keyAgreement(recipientKey: peer, senderKey: nil))])
    expect(.unsupportedAlgorithm(.a128KW), [distribution(.a256KW, .keyWrap(key: spy)), distribution(.a128KW, .direct(spy))])
  }

  /// The library alone writes the ephemeral key, fresh for every recipient of every message
  /// (RFC 9053 §6.3.1).
  @Test func theCallerWritesNoEphemeralKey() {
    let error = COSEError.invalidFormat("Only the library writes an ephemeral key (-1)")
    expect(error, [distribution(.ecdhESHKDF256, .keyAgreement(recipientKey: peer, senderKey: nil), unprotected: [-1: peer.cborValue])])
    expect(error, [distribution(.ecdhSSA128KW, .keyAgreement(recipientKey: peer, senderKey: spy), protected: [-1: peer.cborValue])])
    expect(error, [distribution(.a128KW, .keyWrap(key: spy), unprotected: [-1: peer.cborValue])])
  }

  /// ECDH-SS needs the sender's static private key and ECDH-ES takes none, and the static key
  /// header (-2) that names the sender never carries its `d`.
  @Test func theSenderKeyFitsTheMode() throws {
    let privateKey = try COSEKey(P256.Signing.PrivateKey())
    let ss = COSEKeyDistribution.Method.keyAgreement(recipientKey: peer, senderKey: spy)
    expect(.invalidKey("The static key (-2) carries a d"), [distribution(.ecdhSSHKDF256, ss, unprotected: [-2: privateKey.cborValue])])
    expect(.invalidKey("The static key (-2) carries a d"), [distribution(.ecdhSSA128KW, ss, protected: [-2: privateKey.cborValue])])
    expect(.invalidKey("ECDH-SS + HKDF-256 needs senderKey, the sender's static private key"), [distribution(.ecdhSSHKDF256, .keyAgreement(recipientKey: peer, senderKey: nil))])
    expect(.invalidKey("ECDH-ES + A128KW takes no senderKey: its key is ephemeral"), [distribution(.ecdhESA128KW, ss)])
  }

  /// The salt, PartyU and PartyV headers have the types of RFC 9053 Tables 9 and 10 and agree
  /// with `kdfContext`, as the receiver reads them. An empty salt is refused: HKDF derives with it
  /// the key it derives with none (RFC 9053 §6.1.2).
  @Test func theKDFHeadersAreCheckedAsTheReceiverReadsThem() {
    func hkdf(_ unprotected: CBORMap, protected: CBORMap = [:], kdfContext: COSEKDFContext = COSEKDFContext()) -> COSEKeyDistribution {
      distribution(.directHKDFSHA256, .keyDerivation(secret: spy), protected: protected, unprotected: unprotected, kdfContext: kdfContext)
    }
    let empty = COSEError.invalidFormat("The salt (-20) must not be empty")
    expect(empty, [hkdf([-20: .bytes(Data())])])
    expect(empty, [distribution(.ecdhESHKDF256, .keyAgreement(recipientKey: peer, senderKey: nil), protected: [-20: .bytes(Data())])])
    expect(.invalidFormat("Header -20 must be a byte string"), [hkdf([-20: "salt"])])
    expect(.invalidFormat("Header -24 must be a byte string"), [hkdf([:], protected: [-24: 1])])
    expect(.invalidFormat("Header -22 must be a byte string or an integer"), [hkdf([-22: "nonce"])])
    expect(.invalidFormat("Header -21 does not match kdfContext"), [hkdf([-21: .bytes(Data([1]))], kdfContext: COSEKDFContext(partyUIdentity: Data([2])))])
    expect(.invalidFormat("kdfContext.partyUNonce must be a byte string or an integer"), [hkdf([:], kdfContext: COSEKDFContext(partyUNonce: "nonce"))])
  }

  /// A header that the library writes, `alg` and `kid`, and the caller writes again clashes in any
  /// recipient, and stops the message before the key of an earlier recipient is asked.
  @Test func aHeaderClashComesBeforeAnyKey() {
    let first = distribution(.a128KW, .keyWrap(key: spy))
    let repeats = COSEError.invalidFormat("CBOR: A map repeats a key")
    let bothBuckets = COSEError.invalidFormat("A header label is in both buckets")
    let ss = COSEKeyDistribution.Method.keyAgreement(recipientKey: peer, senderKey: spy)
    expect(repeats, [first, distribution(.a128KW, .keyWrap(key: spy), keyID: Data([1]), unprotected: [4: .bytes(Data([2]))])])
    expect(repeats, [first, distribution(.a192KW, .keyWrap(key: spy), unprotected: [1: -4])])
    expect(bothBuckets, [first, distribution(.ecdhESA128KW, .keyAgreement(recipientKey: peer, senderKey: nil), unprotected: [1: -29])])
    expect(bothBuckets, [distribution(.ecdhSSHKDF256, ss, unprotected: [1: -27])])
    expect(repeats, [distribution(.ecdhSSHKDF256, ss, keyID: Data([1]), unprotected: [4: .bytes(Data([2]))])])
    expect(repeats, [distribution(.directHKDFSHA256, .keyDerivation(secret: spy), protected: [1: -10])])
  }

  /// The recipient key of ECDH is public data too: every one is checked before any key is asked.
  @Test func anECDHRecipientKeyComesBeforeAnyKey() throws {
    let privateKey = try COSEKey(P256.Signing.PrivateKey())
    let recipients = [distribution(.a128KW, .keyWrap(key: spy)), distribution(.ecdhESA128KW, .keyAgreement(recipientKey: privateKey, senderKey: nil))]
    #expect(throws: COSEError.self) { try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, recipients: recipients) }
    #expect(throws: COSEError.self) { try COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA256, recipients: recipients) }
    #expect(spy.calls.count == 0)
  }

  /// RFC 9052 §3.1: a Partial IV needs the Base IV of the key's context, and a key made for the
  /// recipients has none, so `.partialIV` is refused whatever its length.
  @Test func aPartialIVIsRefused() {
    for partialIV in [Data([1]), Data(count: 13)] {
      #expect(throws: COSEError.invalidKey("A Partial IV needs a key with a Base IV of 12 bytes")) {
        try COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, recipients: [.direct(spy)], nonce: .partialIV(partialIV))
      }
    }
    #expect(spy.calls.count == 0)
  }

  /// A direct+HKDF or key wrap recipient that passes every check asks its key once per message.
  @Test func aRecipientThatPassesTheChecksAsksTheKeyOnce() {
    let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    let secret = CountingRecipientKey(secret: key)
    let keyEncryptionKey = CountingRecipientKey(secret: key)
    let cases = [(distribution(.directHKDFSHA256, .keyDerivation(secret: secret)), secret), (distribution(.a256KW, .keyWrap(key: keyEncryptionKey)), keyEncryptionKey)]
    for (recipient, counting) in cases {
      _ = try? COSEEncrypt.encrypt(plaintext: plaintext, algorithm: .a256GCM, recipients: [recipient])
      _ = try? COSEMac.authenticate(payload: plaintext, algorithm: .hmacSHA512, recipients: [recipient])
      #expect(counting.calls.count == 2, "\(recipient.algorithm)")
    }
  }
}

/// The order in which `encrypt(…recipients:)` and `authenticate(…recipients:)` write a recipient's
/// headers, which the cose-wg vectors follow, and the salt they add.
@Suite struct RecipientHeaderTests {
  private let key = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let peer = try! COSEKey(P256.Signing.PrivateKey().publicKey)
  private let keyID = Data("meriadoc.brandybuck@buckland.example".utf8)

  private func headers(
    _ algorithm: COSEAlgorithm,
    _ method: COSEKeyDistribution.Method,
    keyID: Data? = nil,
    protected: CBORMap = [:],
    unprotected: CBORMap = [:],
    kdfContext: COSEKDFContext = COSEKDFContext(),
    ephemeralKey: COSEKey? = nil,
    salt: Data? = nil
  ) throws -> COSEHeaders {
    let distribution = COSEKeyDistribution(algorithm: algorithm, method: method, keyID: keyID, protected: protected, unprotected: unprotected, kdfContext: kdfContext)
    return try RecipientWriting(distribution).headers(ephemeralKey: ephemeralKey, randomness: RecipientRandomness(salt: salt))
  }

  /// RFC 9052 §8.5.1 and §8.5.2: direct and key wrap have an empty protected header, so `alg`
  /// leads the unprotected one, and `kid` ends it.
  @Test func directAndKeyWrapPutAlgFirstInTheUnprotectedHeader() throws {
    let direct = try headers(.direct, .direct(key), keyID: keyID)
    #expect(direct.protectedBytes.isEmpty && direct.unprotected.keys == [1, 4])
    let wrap = try headers(.a128KW, .keyWrap(key: key), keyID: keyID, unprotected: [99: 0])
    #expect(wrap.protectedBytes.isEmpty && wrap.unprotected.keys == [1, 99, 4])
    #expect(wrap.unprotected[1] == COSEAlgorithm.a128KW.cborValue && wrap.keyID == keyID)
  }

  /// direct+HKDF and ECDH put `alg` first in the protected header, which COSE_KDF_Context covers,
  /// as hmac-sha-256-03 (`{1: -10}`, `{-20, 4}`), p256-hkdf-256-01 (`{1: -25}`, `{-1, 4}`) and
  /// p256-ss-hkdf-256-01 (`{1: -27}`, `{-2, 4, -22}`) do.
  @Test func kdfAndKeyAgreementPutAlgFirstInTheProtectedHeader() throws {
    let hkdf = try headers(.directHKDFSHA256, .keyDerivation(secret: key), keyID: keyID, protected: [-24: .bytes(Data([1]))], unprotected: [-20: .bytes(Data("aabbccddeeffgghh".utf8))])
    #expect(hkdf.protected.keys == [1, -24] && hkdf.unprotected.keys == [-20, 4])
    #expect(hkdf.protectedBytes == hex("A20129374101"))
    let es = try headers(.ecdhESHKDF256, .keyAgreement(recipientKey: peer, senderKey: nil), keyID: keyID, ephemeralKey: peer)
    #expect(es.protected.keys == [1] && es.unprotected.keys == [-1, 4] && es[.ephemeralKey] == peer.cborValue)
    let ss = try headers(.ecdhSSHKDF256, .keyAgreement(recipientKey: peer, senderKey: key), unprotected: [-2: peer.cborValue, 4: .bytes(keyID), -22: .bytes(Data([1]))])
    #expect(ss.protected.keys == [1] && ss.unprotected.keys == [-2, 4, -22])
    let esWrap = try headers(.ecdhESA128KW, .keyAgreement(recipientKey: peer, senderKey: nil), keyID: keyID, unprotected: [-21: .bytes(Data([1]))], ephemeralKey: peer)
    #expect(esWrap.protected.keys == [1] && esWrap.unprotected.keys == [-1, -21, 4])
  }

  /// RFC 9053 §6.1.2 and §6.3.1: direct+HKDF and ECDH-SS need a salt or a PartyU nonce for a key
  /// of their own. With neither, a random salt as long as the hash output goes before `kid`, for
  /// ECDH-SS + key wrap too. An empty nonce counts as none.
  @Test func aSaltIsAddedWhenNeitherIsGiven() throws {
    let ss = COSEKeyDistribution.Method.keyAgreement(recipientKey: peer, senderKey: key)
    let cases: [(COSEAlgorithm, COSEKeyDistribution.Method, Int)] = [
      (.directHKDFSHA256, .keyDerivation(secret: key), 32),
      (.directHKDFSHA512, .keyDerivation(secret: key), 64),
      (.ecdhSSHKDF256, ss, 32),
      (.ecdhSSHKDF512, ss, 64),
      (.ecdhSSA128KW, ss, 32),
      (.ecdhSSA256KW, ss, 32),
    ]
    for (algorithm, method, length) in cases {
      let added = try headers(algorithm, method, keyID: keyID)
      #expect(added.unprotected.keys == [-20, 4], "\(algorithm)")
      #expect(added[.salt]?.bytesValue?.count == length, "\(algorithm)")
      #expect(try headers(algorithm, method)[.salt] != added[.salt], "\(algorithm)")
      #expect(try headers(algorithm, method, unprotected: [-22: .bytes(Data())])[.salt]?.bytesValue?.count == length, "\(algorithm)")
      #expect(try headers(algorithm, method, unprotected: [-20: .bytes(Data([1]))]).unprotected.keys == [-20], "\(algorithm)")
      #expect(try headers(algorithm, method, protected: [-22: 0])[.salt] == nil, "\(algorithm)")
      #expect(try headers(algorithm, method, unprotected: [-22: .bytes(Data([1]))])[.salt] == nil, "\(algorithm)")
      #expect(try headers(algorithm, method, kdfContext: COSEKDFContext(partyUNonce: .bytes(Data([1]))))[.salt] == nil, "\(algorithm)")
      // Tests fix the salt, or leave it out as the cose-wg ECDH-SS + key wrap vectors do.
      #expect(try headers(algorithm, method, salt: Data([9]))[.salt] == .bytes(Data([9])), "\(algorithm)")
      #expect(try headers(algorithm, method, salt: Data())[.salt] == nil, "\(algorithm)")
    }
    let es = COSEKeyDistribution.Method.keyAgreement(recipientKey: peer, senderKey: nil)
    for (algorithm, method) in [(COSEAlgorithm.ecdhESHKDF256, es), (.ecdhESA128KW, es), (.a128KW, .keyWrap(key: key)), (.direct, .direct(key))] {
      #expect(try headers(algorithm, method)[.salt] == nil, "\(algorithm)")
    }
  }
}
