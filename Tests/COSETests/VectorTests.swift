import CBOR
import Crypto
import Foundation
import Testing

@testable import COSE

/// The cose-wg/Examples vectors, folder by folder. A failure file must be
/// refused at parse or at verification; a pass file must round-trip, reproduce
/// its intermediate bytes and verify.
@Suite struct VectorTests {
  private func isTagged(_ bytes: Data) -> Bool { bytes.first.map { $0 >> 5 == 6 } ?? false }

  private func isEd448(_ vector: Vector) -> Bool {
    let body = (vector.input["sign0"] ?? vector.input["sign"]) as! JSON
    let keys = ((body["signers"] as? [JSON])?.map { $0["key"] as! JSON }) ?? [body["key"] as! JSON]
    return keys.contains { $0["crv"] as? String == "Ed448" }
  }

  private func signaturesAndKeys(_ vector: Vector) -> [(key: JSON, external: Data)] {
    if let sign0 = vector.input["sign0"] as? JSON { return [(sign0["key"] as! JSON, externalAAD(sign0))] }
    let sign = vector.input["sign"] as! JSON
    return (sign["signers"] as! [JSON]).map { ($0["key"] as! JSON, externalAAD($0)) }
  }

  /// Verifies a COSE_Sign1 or COSE_Sign vector; returns whether it was refused.
  private func verifySigned(_ vector: Vector, bytes: Data) throws -> Bool {
    let keys = signaturesAndKeys(vector)
    let verifier = try coseKey(fromJWK: keys[0].key).verifier()
    do {
      if vector.input["sign0"] != nil {
        let message = try COSESign1(decoding: bytes)
        try message.verify(using: verifier, externalAAD: keys[0].external, requireProtectedAlgorithm: false)
        #expect(try message.toBeSigned(externalAAD: keys[0].external) == hex(vector.intermediates["ToBeSign_hex"] as! String), "\(vector.name)")
        #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
      } else {
        let message = try COSESign(decoding: bytes)
        for index in message.signatures.indices {
          try message.verifySignature(at: index, using: verifier, externalAAD: keys[0].external, requireProtectedAlgorithm: false)
          let expected = ((vector.intermediates["signers"] as! [JSON])[index])["ToBeSign_hex"] as! String
          #expect(try message.toBeSigned(forSignatureAt: index, externalAAD: keys[0].external) == hex(expected), "\(vector.name)")
        }
        #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
      }
      return false
    } catch {
      return true
    }
  }

  private func runSigned(_ folder: String, skipEd448: Bool = true) throws -> Tally {
    var tally = Tally(folder: folder)
    for vector in try Vector.all(in: folder) {
      if skipEd448 && isEd448(vector) {
        tally.skipped.append("\(vector.name): Ed448")
        continue
      }
      let refused = try verifySigned(vector, bytes: vector.output)
      if vector.isFailure {
        #expect(refused, "\(vector.name) must be refused")
      } else if vector.name == "ecdsa-04.json" || vector.name == "ecdsa-sig-04.json" {
        #expect(refused, "ES512 on a P-256 key is refused by the curve pairing rule")
        tally.skipped.append("\(vector.name): ES512 with a P-256 key, refused by design")
        continue
      } else {
        #expect(!refused, "\(vector.name) must verify")
        try signAgain(vector, exact: vector.name.hasPrefix("eddsa"))
      }
      tally.used += 1
    }
    print(tally)
    return tally
  }

  /// ECDSA signs with a fresh nonce, so it is signed and verified again; Ed25519
  /// is deterministic and must give the signature bytes of the vector.
  private func signAgain(_ vector: Vector, exact: Bool) throws {
    let keys = signaturesAndKeys(vector)
    let signer = try coseKey(fromJWK: keys[0].key).signer()
    let verifier = try coseKey(fromJWK: keys[0].key).verifier()
    let payload = Data((vector.input["plaintext"] as! String).utf8)
    if vector.input["sign0"] != nil {
      let original = try COSESign1(decoding: vector.output)
      let message = try COSESign1.sign(
        payload: payload,
        protected: original.headers.protected,
        unprotected: original.headers.unprotected,
        externalAAD: keys[0].external,
        requireProtectedAlgorithm: false,
        using: signer
      )
      try message.verify(using: verifier, externalAAD: keys[0].external, requireProtectedAlgorithm: false)
      #if !canImport(CryptoKit)
        if exact { #expect(message.signature == original.signature, "\(vector.name)") }
      #endif
    } else {
      let original = try COSESign(decoding: vector.output)
      let entries = original.signatures.map { COSESign.Signer(signer, protected: $0.headers.protected, unprotected: $0.headers.unprotected) }
      let message = try COSESign.sign(
        payload: payload,
        protected: original.headers.protected,
        unprotected: original.headers.unprotected,
        externalAAD: keys[0].external,
        requireProtectedAlgorithm: false,
        signers: entries
      )
      for index in message.signatures.indices {
        try message.verifySignature(at: index, using: verifier, externalAAD: keys[0].external, requireProtectedAlgorithm: false)
        #if !canImport(CryptoKit)
          if exact { #expect(message.signatures[index].signature == original.signatures[index].signature, "\(vector.name)") }
        #endif
      }
    }
  }

  @Test func sign1Tests() throws {
    let tally = try runSigned("sign1-tests")
    #expect(tally.used == 9 && tally.skipped.isEmpty)
  }

  @Test func signTests() throws {
    let tally = try runSigned("sign-tests")
    #expect(tally.used == 10 && tally.skipped.isEmpty)
  }

  @Test func ecdsaExamples() throws {
    let tally = try runSigned("ecdsa-examples")
    #expect(tally.used == 6 && tally.skipped.count == 2)
  }

  @Test func eddsaExamples() throws {
    let tally = try runSigned("eddsa-examples")
    #expect(tally.used == 2 && tally.skipped.count == 2)
  }

  // MARK: MACs

  private func macBody(_ vector: Vector) -> JSON {
    (vector.input["mac0"] ?? vector.input["mac"]) as! JSON
  }

  private func runMAC(_ folder: String) throws -> Tally {
    var tally = Tally(folder: folder)
    // The examples include HMAC 256/64, which verify refuses unless it is listed.
    let allowed: Set<COSEAlgorithm> = [.hmacSHA256Truncated64, .hmacSHA256, .hmacSHA384, .hmacSHA512]
    for vector in try Vector.all(in: folder) {
      let body = macBody(vector)
      let key = try coseKey(fromJWK: (body["recipients"] as! [JSON])[0]["key"] as! JSON).symmetricKey()
      let aad = externalAAD(body)
      let bytes = vector.output
      var refused = false
      do {
        if vector.input["mac0"] != nil {
          let message = try COSEMac0(decoding: bytes)
          try message.verify(using: key, externalAAD: aad, requireProtectedAlgorithm: false, allowedAlgorithms: allowed)
          #expect(try message.toBeMACed(externalAAD: aad) == hex(vector.intermediates["ToMac_hex"] as! String), "\(vector.name)")
          let algorithm = try message.headers.algorithm(requireProtected: false)
          #expect(try key.authenticationCode(for: message.toBeMACed(externalAAD: aad), algorithm: algorithm) == message.authenticationTag)
          #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
        } else {
          let message = try COSEMac(decoding: bytes)
          try message.verify(using: key, externalAAD: aad, requireProtectedAlgorithm: false, allowedAlgorithms: allowed)
          #expect(try message.toBeMACed(externalAAD: aad) == hex(vector.intermediates["ToMac_hex"] as! String), "\(vector.name)")
          #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
        }
      } catch {
        refused = true
      }
      #expect(refused == vector.isFailure, "\(vector.name)")
      tally.used += 1
    }
    print(tally)
    return tally
  }

  @Test func mac0Tests() throws {
    #expect(try runMAC("mac0-tests").used == 10)
  }

  @Test func macTests() throws {
    #expect(try runMAC("mac-tests").used == 10)
  }

  @Test func hmacExamples() throws {
    #expect(try runMAC("hmac-examples").used == 10)
  }

  // MARK: Content encryption

  /// The vectors' names for the content algorithms.
  private static let contentAlgorithms: [String: COSEAlgorithm] = [
    "A128GCM": .a128GCM, "A192GCM": .a192GCM, "A256GCM": .a256GCM, "ChaCha-Poly1305": .chaCha20Poly1305,
  ]

  /// chacha-poly-enc-01 lists its `AAD_hex` with the context "Encrypt1". Its tag verifies under
  /// "Encrypt0" (RFC 9052 §5.3), so that is the AAD it must give.
  private static let correctedAAD = ["chacha-poly-enc-01.json": "8368456E63727970743044A101181840"]

  /// The key of the direct recipient, with the Base IV that a Partial IV vector implies: its
  /// unsent IV XORed with the left-padded Partial IV.
  private func contentKey(_ body: JSON) throws -> any COSEContentKey {
    let key = try coseKey(fromJWK: (body["recipients"] as! [JSON])[0]["key"] as! JSON).symmetricKey()
    var baseIV: Data?
    if let partialIV = ((body["unprotected"] as? JSON)?["partialIV_hex"] as? String).map(hex),
      let iv = ((body["unsent"] as? JSON)?["IV_hex"] as? String).map(hex)
    {
      let padded = Data(count: iv.count - partialIV.count) + partialIV
      baseIV = Data(zip(iv, padded).map { $0 ^ $1 })
    }
    return try COSEKey.symmetric(key, baseIV: baseIV).contentKey()
  }

  /// The error a fail vector must be refused with, from the change its `failures` made.
  private func refusal(_ vector: Vector, enveloped: Bool) -> COSEError {
    let failures = vector.input["failures"] as! JSON
    if let tag = failures["ChangeCBORTag"] as? Int {
      return .invalidFormat(enveloped ? "Expected COSE_Encrypt tag 96, found \(tag)" : "Expected COSE_Encrypt0 tag 16, found \(tag)")
    }
    if let change = failures["ChangeAttr"] as? JSON {
      return .unsupportedAlgorithm((change["alg"] as? Int).map { COSEAlgorithm(Int64($0)) } ?? COSEAlgorithm(change["alg"] as! String))
    }
    // ChangeTag, AddProtected and RemoveProtected change what the tag covers.
    return .decryptionFailed
  }

  /// `encrypt` on the vector's input, with the IV its `rng_stream` drew or its Partial IV,
  /// encoded with the changes its `failures` made to the output.
  private func encryptInput(_ vector: Vector, body: JSON, key: any COSEContentKey, enveloped: Bool) throws -> Data {
    let protectedInput = body["protected"] as? JSON ?? [:]
    let unprotectedInput = body["unprotected"] as? JSON ?? [:]
    let algorithm = Self.contentAlgorithms[(protectedInput["alg"] ?? unprotectedInput["alg"]) as! String]!
    let algorithmHeader: CBORMap = [COSELabel.algorithm.cborValue: algorithm.cborValue]
    let protected = protectedInput["alg"] == nil ? CBORMap() : algorithmHeader
    let unprotected = protectedInput["alg"] == nil ? algorithmHeader : CBORMap()
    let nonce: COSENonce = (unprotectedInput["partialIV_hex"] as? String).map { .partialIV(hex($0)) } ?? .iv(hex((vector.input["rng_stream"] as! [String])[0]))
    let plaintext = Data((vector.input["plaintext"] as! String).utf8)
    let aad = externalAAD(body)
    let failures = vector.input["failures"] as? JSON ?? [:]
    let changedProtected = (failures["ChangeProtected"] as? String).map(hex)
    let tagged = failures["RemoveCBORTag"] == nil
    let requireProtected = protectedInput["alg"] != nil
    if enveloped {
      let keyID = Data((((body["recipients"] as! [JSON])[0]["unprotected"] as! JSON)["kid"] as! String).utf8)
      var message = try COSEEncrypt.encrypt(
        plaintext: plaintext,
        algorithm: algorithm,
        protected: protected,
        unprotected: unprotected,
        keyID: keyID,
        externalAAD: aad,
        nonce: nonce,
        requireProtectedAlgorithm: requireProtected,
        using: key
      )
      if let changedProtected {
        let headers = try COSEHeaders(protectedBytes: changedProtected, unprotected: message.headers.unprotected)
        message = try COSEEncrypt(headers: headers, ciphertext: message.ciphertext, recipients: message.recipients)
      }
      return message.encoded(tagged: tagged)
    }
    var message = try COSEEncrypt0.encrypt(
      plaintext: plaintext,
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      externalAAD: aad,
      nonce: nonce,
      requireProtectedAlgorithm: requireProtected,
      using: key
    )
    if let changedProtected {
      message = COSEEncrypt0(headers: try COSEHeaders(protectedBytes: changedProtected, unprotected: message.headers.unprotected), ciphertext: message.ciphertext)
    }
    return message.encoded(tagged: tagged)
  }

  /// Every vector here is AEAD with a direct recipient, so none is skipped. A pass vector must
  /// round-trip, give its AAD, decrypt to its plaintext, and come out of `encrypt` byte for byte;
  /// a fail vector must be refused with the error its change calls for.
  @Test(arguments: [
    ("encrypted-tests", 4, 6), ("enveloped-tests", 4, 6), ("aes-gcm-examples", 7, 2), ("chacha-poly-examples", 2, 0),
  ])
  func contentEncryption(folder: String, passes: Int, refusals: Int) throws {
    var passed = 0
    var refused = 0
    for vector in try Vector.all(in: folder) {
      let enveloped = vector.input["enveloped"] != nil
      let body = (vector.input["encrypted"] ?? vector.input["enveloped"]) as! JSON
      let key = try contentKey(body)
      let aad = externalAAD(body)
      let bytes = vector.output
      func decrypt(requireProtectedAlgorithm: Bool = true) -> Result<Data, COSEError> {
        Result { () throws(COSEError) -> Data in
          if enveloped {
            return try COSEEncrypt(decoding: bytes).decrypt(using: key, externalAAD: aad, requireProtectedAlgorithm: requireProtectedAlgorithm)
          }
          return try COSEEncrypt0(decoding: bytes).decrypt(using: key, externalAAD: aad, requireProtectedAlgorithm: requireProtectedAlgorithm)
        }
      }
      if vector.isFailure || vector.json["fail"] as? Bool == true {
        #expect(decrypt() == .failure(refusal(vector, enveloped: enveloped)), "\(vector.name)")
        refused += 1
        continue
      }
      let expectedAAD = hex(Self.correctedAAD[vector.name] ?? vector.intermediates["AAD_hex"] as! String)
      if enveloped {
        let message = try COSEEncrypt(decoding: bytes)
        #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
        #expect(message.additionalAuthenticatedData(externalAAD: aad) == expectedAAD, "\(vector.name)")
      } else {
        let message = try COSEEncrypt0(decoding: bytes)
        #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
        #expect(message.additionalAuthenticatedData(externalAAD: aad) == expectedAAD, "\(vector.name)")
      }
      let unprotectedAlgorithm = (body["unprotected"] as? JSON)?["alg"] != nil
      if unprotectedAlgorithm {
        #expect(decrypt() == .failure(.invalidFormat("Missing alg in the protected header")), "\(vector.name)")
      }
      #expect(decrypt(requireProtectedAlgorithm: !unprotectedAlgorithm) == .success(Data((vector.input["plaintext"] as! String).utf8)), "\(vector.name)")
      #expect(try encryptInput(vector, body: body, key: key, enveloped: enveloped) == bytes, "\(vector.name)")
      passed += 1
    }
    print("\(folder): passed \(passed), refused \(refused), skipped 0")
    #expect(passed == passes && refused == refusals)
  }
}
