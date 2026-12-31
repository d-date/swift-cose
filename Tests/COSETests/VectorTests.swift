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

  // MARK: Encryption structures

  @Test(arguments: ["encrypted-tests", "enveloped-tests"])
  func encryptionStructures(folder: String) throws {
    var tally = Tally(folder: folder)
    for vector in try Vector.all(in: folder) {
      let bytes = vector.output
      let isEnveloped = folder == "enveloped-tests"
      let body = (vector.input["encrypted"] ?? vector.input["enveloped"]) as! JSON
      let aad = externalAAD(body)
      do {
        if isEnveloped {
          let message = try COSEEncrypt(decoding: bytes)
          #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
          if !vector.isFailure, let expected = vector.intermediates["AAD_hex"] as? String {
            #expect(message.additionalAuthenticatedData(externalAAD: aad) == hex(expected), "\(vector.name)")
          }
        } else {
          let message = try COSEEncrypt0(decoding: bytes)
          #expect(message.encoded(tagged: isTagged(bytes)) == bytes, "\(vector.name)")
          if !vector.isFailure, let expected = vector.intermediates["AAD_hex"] as? String {
            #expect(message.additionalAuthenticatedData(externalAAD: aad) == hex(expected), "\(vector.name)")
          }
        }
        if vector.name.hasSuffix("fail-01.json") { Issue.record("\(vector.name): wrong tag accepted") }
        tally.used += 1
      } catch {
        #expect(vector.name.hasSuffix("fail-01.json"), "\(vector.name) must parse: \(error)")
        tally.used += 1
      }
    }
    print(tally)
    #expect(tally.used == 10)
  }
}
