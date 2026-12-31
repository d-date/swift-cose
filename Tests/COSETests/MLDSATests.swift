import CBOR
import Crypto
import Foundation
import Testing

@testable import COSE

@Suite struct MLDSATests {
  struct Example {
    let name: String
    let algorithm: COSEAlgorithm
    let key: Data
    let sign1: Data
    let toBeSigned: Data
    let signature: Data
    let publicKey: Data
  }

  static let examples: [Example] = {
    let url = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "Vectors/rfc9964/cose-examples.json")
    let json = try! JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: JSON]
    let algorithms: [String: COSEAlgorithm] = ["ML-DSA-44": .mldsa44, "ML-DSA-65": .mldsa65, "ML-DSA-87": .mldsa87]
    return json.keys.sorted().map { name in
      let entry = json[name]!
      func field(_ key: String) -> Data { hex(entry[key] as! String) }
      return Example(
        name: name,
        algorithm: algorithms[name]!,
        key: field("key"),
        sign1: field("sign1"),
        toBeSigned: field("raw_to_be_signed"),
        signature: field("raw_signature"),
        publicKey: field("raw_public_key")
      )
    }
  }()

  static let supported = examples.filter { $0.algorithm != .mldsa44 }

  @Test(arguments: examples)
  func rfcKeyIsAnAKPKeyWithTheDocumentedParameters(example: Example) throws {
    let key = try COSEKey(decoding: example.key)
    #expect(key.keyType == .akp)
    #expect(key.algorithm == example.algorithm)
    #expect(key[COSEKey.akpPublicLabel]?.bytesValue == example.publicKey)
    #expect(key[COSEKey.akpPrivateLabel]?.bytesValue == Data(repeating: 0, count: 32))
    #expect(key.encoded == example.key)
  }

  @Test(arguments: supported)
  func rfcSign1Verifies(example: Example) throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
      let key = try COSEKey(decoding: example.key)
      #expect(throws: COSEError.unsupportedAlgorithm(example.algorithm)) { try key.verifier() }
      #expect(throws: COSEError.unsupportedAlgorithm(example.algorithm)) { try key.signer() }
      return
    }
    let key = try COSEKey(decoding: example.key)
    let message = try COSESign1(decoding: example.sign1)
    #expect(try message.toBeSigned() == example.toBeSigned)
    #expect(message.signature == example.signature)
    try message.verify(using: try key.verifier())
  }

  @Test(arguments: supported)
  func rfcSeedRebuildsTheRFCPublicKey(example: Example) throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
      let key = try COSEKey(decoding: example.key)
      #expect(throws: COSEError.unsupportedAlgorithm(example.algorithm)) { try key.verifier() }
      #expect(throws: COSEError.unsupportedAlgorithm(example.algorithm)) { try key.signer() }
      return
    }
    let key = try COSEKey(decoding: example.key)
    if example.algorithm == .mldsa65 {
      #expect(try key.mldsa65PrivateKey().publicKey.rawRepresentation == example.publicKey)
    } else {
      #expect(try key.mldsa87PrivateKey().publicKey.rawRepresentation == example.publicKey)
    }
  }

  @Test func mldsa44IsRecognizedButUnsupported() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
      let example = Self.examples.first { $0.algorithm == .mldsa44 }!
      let key = try COSEKey(decoding: example.key)
      #expect(throws: COSEError.unsupportedAlgorithm(.mldsa44)) { try key.verifier() }
      #expect(throws: COSEError.unsupportedAlgorithm(.mldsa44)) { try key.signer() }
      return
    }
    let example = Self.examples.first { $0.algorithm == .mldsa44 }!
    let key = try COSEKey(decoding: example.key)
    #expect(throws: COSEError.unsupportedAlgorithm(.mldsa44)) { try key.verifier() }
    #expect(throws: COSEError.unsupportedAlgorithm(.mldsa44)) { try key.signer() }
    let message = try COSESign1(decoding: example.sign1)
    #expect(throws: COSEError.unsupportedAlgorithm(.mldsa44)) { try message.verify(using: try MLDSA65.PublicKey(rawRepresentation: Self.supported[0].publicKey)) }
  }

  @Test func signAndVerifyMLDSA65() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key = try MLDSA65.PrivateKey()
    let message = try COSESign1.sign(payload: Data("payload".utf8), using: key)
    #expect(try message.headers.algorithm() == .mldsa65)
    try message.verify(using: key.publicKey)
    let reread = try COSESign1(decoding: message.encoded())
    try reread.verify(using: key.publicKey)
  }

  @Test func signAndVerifyMLDSA87() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key = try MLDSA87.PrivateKey()
    let message = try COSESign1.sign(payload: Data("payload".utf8), using: key)
    try message.verify(using: key.publicKey)
  }

  @Test func tamperedPayloadAndSignatureAreRefused() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key = try MLDSA65.PrivateKey()
    let message = try COSESign1.sign(payload: Data("payload".utf8), using: key)
    let payload = COSESign1(headers: message.headers, payload: Data("Payload".utf8), signature: message.signature)
    #expect(throws: COSEError.verificationFailed) { try payload.verify(using: key.publicKey) }
    var bytes = message.signature
    bytes[bytes.startIndex] ^= 1
    let signature = COSESign1(headers: message.headers, payload: message.payload, signature: bytes)
    #expect(throws: COSEError.verificationFailed) { try signature.verify(using: key.publicKey) }
    let truncated = COSESign1(headers: message.headers, payload: message.payload, signature: message.signature.dropLast())
    #expect(throws: COSEError.verificationFailed) { try truncated.verify(using: key.publicKey) }
  }

  @Test func otherKeyIsRefused() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let message = try COSESign1.sign(payload: Data("payload".utf8), using: try MLDSA65.PrivateKey())
    #expect(throws: COSEError.verificationFailed) { try message.verify(using: try MLDSA65.PrivateKey().publicKey) }
  }

  @Test func algorithmAndKeyMismatchIsRefused() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key65 = try MLDSA65.PrivateKey()
    let key87 = try MLDSA87.PrivateKey()
    let message = try COSESign1.sign(payload: Data("payload".utf8), using: key65)
    #expect(throws: COSEError.unsupportedAlgorithm(.mldsa65)) { try message.verify(using: key87.publicKey) }
    #expect(throws: COSEError.unsupportedAlgorithm(.mldsa65)) { try message.verify(using: P256.Signing.PrivateKey().publicKey) }
    let es256 = try COSESign1.sign(payload: Data("payload".utf8), using: P256.Signing.PrivateKey())
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try es256.verify(using: key65.publicKey) }
    #expect(throws: COSEError.self) { try COSEKey(key65).mldsa87PrivateKey() }
  }

  @Test func keysRoundTripThroughCOSEKeyBytes() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key65 = try MLDSA65.PrivateKey()
    let privateKey = try COSEKey(decoding: COSEKey(key65, keyID: Data([1])).encoded)
    #expect(privateKey.keyID == Data([1]))
    #expect(try privateKey.mldsa65PrivateKey().seedRepresentation == key65.seedRepresentation)
    #expect(try privateKey.mldsa65PublicKey().rawRepresentation == key65.publicKey.rawRepresentation)
    let publicKey = try COSEKey(decoding: COSEKey(key65.publicKey).encoded)
    #expect(publicKey[COSEKey.akpPrivateLabel] == nil)
    #expect(throws: COSEError.self) { try publicKey.mldsa65PrivateKey() }

    let key87 = try MLDSA87.PrivateKey()
    let key = try COSEKey(decoding: COSEKey(key87).encoded)
    #expect(try key.mldsa87PrivateKey().seedRepresentation == key87.seedRepresentation)
    #expect(try COSEKey(key87.publicKey).mldsa87PublicKey().rawRepresentation == key87.publicKey.rawRepresentation)
  }

  @Test func coseKeySignerAndVerifierSignAndVerify() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key = try COSEKey(MLDSA87.PrivateKey())
    let message = try COSESign1.sign(payload: Data("payload".utf8), using: try key.signer())
    try message.verify(using: try COSEKey(decoding: key.encoded).verifier())
  }

  @Test func unknownParametersSurviveARoundTrip() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    var map = try COSEKey(MLDSA65.PrivateKey()).parameters
    try map.add("extra", .bytes(Data([9])))
    let key = try COSEKey(decoding: COSEKey(parameters: map).encoded)
    #expect(key["extra"] == .bytes(Data([9])))
    _ = try key.mldsa65PrivateKey()
  }

  @Test func malformedKeysAreRefused() throws {
    guard #available(iOS 26, macOS 26, tvOS 26, watchOS 26, visionOS 26, *) else { return }
    let key = try MLDSA65.PrivateKey()
    let pub = key.publicKey.rawRepresentation
    let seed = key.seedRepresentation
    #expect(throws: COSEError.self) { try COSEKey.akp(algorithm: .mldsa65, pub: pub.dropLast()).mldsa65PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey.akp(algorithm: .mldsa65, pub: pub, priv: seed.dropLast()).mldsa65PrivateKey() }
    #expect(throws: COSEError.self) { try COSEKey.akp(algorithm: .mldsa87, pub: pub).mldsa65PublicKey() }
    #expect(throws: COSEError.self) { try COSEKey.akp(algorithm: .mldsa65, pub: pub, priv: Data(repeating: 0, count: 32)).mldsa65PrivateKey() }
    #expect(throws: COSEError.self) { try COSEKey.okp(curve: .ed25519, x: Data(count: 32)).mldsa65PublicKey() }
  }
}

extension MLDSATests.Example: CustomTestStringConvertible {
  var testDescription: String { name }
}
