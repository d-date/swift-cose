import CBOR
import Crypto
import Foundation
import Testing

@testable import COSE

/// The RFC 9052 Appendix C.7 keys that RFC 9338 Appendix A and cose-wg/Examples use.
private enum Keys {
  static let ed25519 = try! COSEKey.okp(
    curve: .ed25519,
    x: hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    d: hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  )
  static let p256 = try! COSEKey.ec2(
    curve: .p256,
    x: base64URL("usWxHK2PmfnHKwXPS54m0kTcGJ90UiglWiGahtagnv8"),
    y: .coordinate(base64URL("IBOL-C3BttVivg-lSreASjpkttcsz-1rb7btKLv8EX4")),
    d: base64URL("V8kgd2ZBRuh2dgyVINBUqpPDr7BOMGcF22CQMIUHtNM")
  )
  static let p521 = try! COSEKey.ec2(
    curve: .p521,
    x: base64URL("AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt"),
    y: .coordinate(base64URL("AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1")),
    d: base64URL("AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt")
  )
  /// `our-secret`.
  static let mac = SymmetricKey(data: base64URL("hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"))
  static let kid11: CBORMap = [4: .bytes(Data("11".utf8))]
}

/// RFC 9338 Appendix A, encoded from its diagnostic notation.
private enum AppendixA {
  /// A.1.1, a countersignature on the body of a COSE_Sign; 180 bytes.
  static let a11 = hex(
    "D8628440A10B8343A10126A10442313158405AC05E289D5D0E1B0A7F048A5D2B643813DED50BC9E49220F4F7278F85F19D4A77D655C9D3B51E805A74B099E1E085AACD97FC29D72F887E8802BB6650CCEB2C54546869732069732074686520636F6E74656E742E818343A10126A1044231315840E2AEAFD40D69D19DFE6E52077C5D7FF4E408282CBEFB5D06CBF414AF2E19D982AC45AC98B8544C908B4507DE1E90B717C3D34816FE926A2B98F53AFD2FA0F30A"
  )
  static let a11ToBeSigned = "8570436F756E7465725369676E61747572654043A101264054546869732069732074686520636F6E74656E742E"
  /// A.2.1, a countersignature on a COSE_Sign1; 275 bytes.
  static let a21 = hex(
    "D28445A201260300A2044231310B8344A1013823A104581E62696C626F2E62616767696E7340686F626269746F6E2E6578616D706C65588401B1291B0E60A79C459A4A9184A0D393E034B34AF069A1CCA34F5A913AFFFF698002295FA9F8FCBFB6FDFF59132FC0C406E98754A98F1FBFE81C03095F481856BC470170227206FA5BEE3C0431C56A66824E7AAF692985952E31271434B2BA2E47A335C658B5E995AEB5D63CF2D0CED367D3E4CC8FFFD53B70D115BAA9E86961FBD1A5CF54546869732069732074686520636F6E74656E742E5840BB587D6B15F47BFD54D2CBFCECEF75451E92B08A514BD439FA3AA65C6AC92DF0D7328C4A47529B32ADD3DD1B4E940071C021E9A8F2641F1D8E3B053DDD65AE52"
  )
  static let a21ToBeSigned =
    "8672436F756E7465725369676E6174757265563245A20126030044A10138234054546869732069732074686520636F6E74656E742E815840BB587D6B15F47BFD54D2CBFCECEF75451E92B08A514BD439FA3AA65C6AC92DF0D7328C4A47529B32ADD3DD1B4E940071C021E9A8F2641F1D8E3B053DDD65AE52"
  /// A.3.1, a countersignature on a COSE_Encrypt; 326 bytes.
  static let a31 = hex(
    "D8608443A10101A2054CC9CF4DF2FE6C632BF78864130B8344A1013823A104581E62696C626F2E62616767696E7340686F626269746F6E2E6578616D706C65588400929663C8789BB28177AE28467E66377DA12302D7F9594D2999AFA5DFA531294F8896F2B6CDF1740014F4C7F1A358E3A6CF57F4ED6FB02FCF8F7AA989F5DFD07F0700A3A7D8F3C604BA70FA9411BD10C2591B483E1D2C31DE003183E434D8FBA18F17A4C7E3DFA003AC1CF3D30D44D2533C4989D3AC38C38B71481CC3430C9D65E7DDFF58247ADBE2709CA818FB415F1E5DF66F4E1A51053BA6D65A1A0C52A357DA7A644B8070A151B0818344A1013818A220A40102200121582098F50A4FF6C05861C8860D13A638EA56C3F5AD7590BBFBF054E1C7B4D91D628022F50458246D65726961646F632E6272616E64796275636B406275636B6C616E642E6578616D706C6540"
  )
  static let a31ToBeSigned = "8570436F756E7465725369676E617475726543A1010144A10138234058247ADBE2709CA818FB415F1E5DF66F4E1A51053BA6D65A1A0C52A357DA7A644B8070A151B0"
  /// A.4.1, a countersignature on a COSE_Encrypt0; 136 bytes.
  static let a41 = hex(
    "D08343A10101A2054C02D1F7E6F26C43D4868D87CE0B8343A10127A1044231315840E10439154CC75C7A3A5391491F88651E0292FD0FE0E02CF740547EAF6677B4A4040B8ECA16DB592881262F77B14C1A086C02268B17171CA16BE4B8595F8C0A08582460973A94BB2898009EE52ECFD9AB1DD25867374B162E2C03568B41F57C3CC16F9166250A"
  )
  static let a41ToBeSigned = "8570436F756E7465725369676E617475726543A1010143A1012740582460973A94BB2898009EE52ECFD9AB1DD25867374B162E2C03568B41F57C3CC16F9166250A"
  /// A.5.1, a countersignature on a COSE_Mac; 159 bytes.
  static let a51 = hex(
    "D8618543A10105A10B8343A10127A1044231315840602566F4A311DC860740D2DF54D4864555E85BC036EA5A6CF7905B96E499C5F66B01C4997F6A20C37C37543ADEA1D705347D38A5B13594B29583DD741F45510154546869732069732074686520636F6E74656E742E58202BDCC89F058216B8A208DDC6D8B54AA91F48BD63484986565105C9AD5A6682F6818340A20125044A6F75722D73656372657440"
  )
  static let a51ToBeSigned =
    "8672436F756E7465725369676E6174757265563243A1010543A101274054546869732069732074686520636F6E74656E742E8158202BDCC89F058216B8A208DDC6D8B54AA91F48BD63484986565105C9AD5A6682F6"
  /// A.6.1, a countersignature on a COSE_Mac0. The RFC gives its size as 159 bytes, that of A.5.1;
  /// its diagnostic notation encodes to 139, and the countersignature verifies over those.
  static let a61 = hex(
    "D18443A10105A10B8343A10127A1044231315840968A315DF6B4F26362E11F4CFD2F2F4E76232F39657BF1598837FF9332CDDD7581E248116549451F81EF823DA5974F885B681D3D6E38FC4142D8F8E9E7DC8F0D54546869732069732074686520636F6E74656E742E5820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  )
  static let a61ToBeSigned =
    "8672436F756E7465725369676E6174757265563243A1010543A101274054546869732069732074686520636F6E74656E742E815820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
}

/// Values made from the A.4.1 and A.6.1 targets by an encoder and an Ed25519 signer outside this
/// package (Python and OpenSSL), with the Ed25519 key above.
private enum Made {
  /// Label 12 on the A.6.1 COSE_Mac0.
  static let abbreviatedMac0ToBeSigned =
    "8573436F756E7465725369676E617475726530563243A101054054546869732069732074686520636F6E74656E742E815820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  static let abbreviatedMac0 = hex(
    "D18443A10105A10C5840CDD419F4D5DCEE999C16F30D3BFA07921D3E55B92E272D65DB07176EE4425CC255833A728C4FBA731ABF97192B4AD0F231E8397EF3024A56B9C5E9EAE3767E0A54546869732069732074686520636F6E74656E742E5820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  )
  /// The same, signed over the structure with an empty `sign_protected`, as go-cose writes it.
  static let abbreviatedMac0WithEmptySignProtected = hex(
    "D18443A10105A10C58403E845F1D96FF843595B1AAE41AD24C2F3671481C368AEADCC02A6F8754ED48304242830CB50DDE0073928FB943618DECCA9C526F756F058662D179F4033E4C0854546869732069732074686520636F6E74656E742E5820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  )
  /// Label 12 on the A.4.1 COSE_Encrypt0: context `"CounterSignature0"`, four elements.
  static let abbreviatedEncrypt0ToBeSigned = "8471436F756E7465725369676E61747572653043A1010140582460973A94BB2898009EE52ECFD9AB1DD25867374B162E2C03568B41F57C3CC16F9166250A"
  static let abbreviatedEncrypt0 = hex(
    "D08343A10101A2054C02D1F7E6F26C43D4868D87CE0C5840EC5F5ABAE69A2FB6C373F31D95280533B775A9BE5B72E526558FF64C825B0A7E112BB2B691D1ADF912F9C1E46D3DAC5B22C4F70272AECB6090A8EAA086441B03582460973A94BB2898009EE52ECFD9AB1DD25867374B162E2C03568B41F57C3CC16F9166250A"
  )
  /// A countersignature on the A.6.1 countersignature, in its unprotected header.
  static let nestedToBeSigned =
    "8570436F756E7465725369676E617475726543A1012743A10127405840968A315DF6B4F26362E11F4CFD2F2F4E76232F39657BF1598837FF9332CDDD7581E248116549451F81EF823DA5974F885B681D3D6E38FC4142D8F8E9E7DC8F0D"
  static let nestedSignature = hex(
    "D54C09220F38FCDA886A354A60A9C20F587CEC849A5BFA97F68A52B3C40BEF2AC73CD307E53B1DAD4AEEF1F9CAC8A1AF694080BD87C69E989199E8149736100E"
  )
  static let nested = hex(
    "D18443A10105A10B8343A10127A2044231310B8343A10127A1044231315840D54C09220F38FCDA886A354A60A9C20F587CEC849A5BFA97F68A52B3C40BEF2AC73CD307E53B1DAD4AEEF1F9CAC8A1AF694080BD87C69E989199E8149736100E5840968A315DF6B4F26362E11F4CFD2F2F4E76232F39657BF1598837FF9332CDDD7581E248116549451F81EF823DA5974F885B681D3D6E38FC4142D8F8E9E7DC8F0D54546869732069732074686520636F6E74656E742E5820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  )
  /// A second countersignature on the A.6.1 COSE_Mac0, over `external_aad` h'0011'.
  static let secondToBeSigned =
    "8672436F756E7465725369676E6174757265563243A1010543A1012742001154546869732069732074686520636F6E74656E742E815820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  static let secondSignature = hex(
    "7E2095EB0BB210C556DCB14D188E13D2322A02ECDE4608A4933F6947EF18002F463007C91F2F925BF7A2691403A75FE0E1696115D4B3621391817E2263F2F007"
  )
  static let two = hex(
    "D18443A10105A10B828343A10127A1044231315840968A315DF6B4F26362E11F4CFD2F2F4E76232F39657BF1598837FF9332CDDD7581E248116549451F81EF823DA5974F885B681D3D6E38FC4142D8F8E9E7DC8F0D8343A10127A10442313158407E2095EB0BB210C556DCB14D188E13D2322A02ECDE4608A4933F6947EF18002F463007C91F2F925BF7A2691403A75FE0E1696115D4B3621391817E2263F2F00754546869732069732074686520636F6E74656E742E5820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
  )
}

/// Signs only `message`, with a recorded `signature`, so that the bytes a countersignature is made
/// over and the message it goes into can be checked exactly on every platform, including those
/// where Ed25519 and ECDSA signatures are randomized.
private struct Replay: COSESigner {
  let algorithm: COSEAlgorithm
  let message: Data
  let signature: Data

  init(_ algorithm: COSEAlgorithm, over message: String, giving signature: Data) {
    self.algorithm = algorithm
    self.message = hex(message)
    self.signature = signature
  }

  func signature(over message: Data) throws(COSEError) -> Data {
    guard message == self.message else { throw .invalidKey("Replay was asked to sign other bytes") }
    return signature
  }
}

/// Fails any call, to show that a refusal comes before the signer runs.
private struct NeverCalled: COSESigner {
  var algorithm: COSEAlgorithm { .eddsa }
  func signature(over message: Data) throws(COSEError) -> Data { throw .invalidKey("signer called") }
}

private struct AcceptsAnything: COSEVerifier {
  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool { true }
}

private struct NeverVerifies: COSEVerifier {
  func isValidSignature(_ signature: Data, over message: Data, algorithm: COSEAlgorithm) throws(COSEError) -> Bool {
    throw .invalidKey("verifier called")
  }
}

/// The `Countersign_structure` that ``COSECountersignable/verifyCountersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)``
/// checks the countersignature at `index` over.
private func toBeSigned(_ target: some COSECountersignable, at index: Int = 0, v1: Bool = false) throws -> Data {
  let countersignature = try (v1 ? target.v1Countersignatures() : target.countersignatures())[index]
  let content = try target.countersignedContent(detachedPayload: nil)
  return COSEStructure.countersignature(
    bodyProtectedBytes: target.headers.signedProtectedBytes,
    signProtectedBytes: countersignature.headers.signedProtectedBytes,
    payload: content.payload,
    otherFields: v1 ? [] : content.otherFields
  )
}

/// `target` with its unprotected header's `from` label renamed `to`, in place.
private func relabel<Target: COSECountersignable>(_ target: Target, _ from: UInt64, _ to: UInt64) throws -> Target {
  var unprotected = CBORMap()
  for entry in target.headers.unprotected { try unprotected.append(entry.key == .unsigned(from) ? .unsigned(to) : entry.key, entry.value) }
  return try target.replacingUnprotected(unprotected)
}

/// `target` without a label in its unprotected header.
private func removing<Target: COSECountersignable>(_ label: COSELabel, from target: Target) throws -> Target {
  var unprotected = target.headers.unprotected
  unprotected.removeValue(forKey: label.cborValue)
  return try target.replacingUnprotected(unprotected)
}

@Suite struct CountersignatureAppendixTests {
  @Test func a11CountersignatureOnASignBody() throws {
    let message = try COSESign(decoding: AppendixA.a11)
    #expect(AppendixA.a11.count == 180 && message.encoded() == AppendixA.a11)
    try message.verifyCountersignature(at: 0, using: Keys.p256.verifier())
    #expect(try toBeSigned(message) == hex(AppendixA.a11ToBeSigned))
    try message.verifySignature(at: 0, using: Keys.p256.verifier())
    let made = try removing(.countersignatureV2, from: message).countersigned(
      unprotected: Keys.kid11,
      using: Replay(.es256, over: AppendixA.a11ToBeSigned, giving: try message.countersignatures()[0].signature)
    )
    #expect(made.encoded() == AppendixA.a11)
  }

  @Test func a21CountersignatureOnASign1() throws {
    let message = try COSESign1(decoding: AppendixA.a21)
    #expect(AppendixA.a21.count == 275 && message.encoded() == AppendixA.a21)
    try message.verifyCountersignature(at: 0, using: Keys.p521.verifier(), allowedAlgorithms: [.es512])
    #expect(try toBeSigned(message) == hex(AppendixA.a21ToBeSigned))
    try message.verify(using: Keys.p256.verifier())
    let made = try removing(.countersignatureV2, from: message).countersigned(
      unprotected: [4: .bytes(Data("bilbo.baggins@hobbiton.example".utf8))],
      using: Replay(.es512, over: AppendixA.a21ToBeSigned, giving: try message.countersignatures()[0].signature)
    )
    #expect(made.encoded() == AppendixA.a21)
  }

  @Test func a31CountersignatureOnAnEncrypt() throws {
    let message = try COSEEncrypt(decoding: AppendixA.a31)
    #expect(AppendixA.a31.count == 326 && message.encoded() == AppendixA.a31)
    try message.verifyCountersignature(at: 0, using: Keys.p521.verifier())
    #expect(try toBeSigned(message) == hex(AppendixA.a31ToBeSigned))
    let made = try removing(.countersignatureV2, from: message).countersigned(
      unprotected: [4: .bytes(Data("bilbo.baggins@hobbiton.example".utf8))],
      using: Replay(.es512, over: AppendixA.a31ToBeSigned, giving: try message.countersignatures()[0].signature)
    )
    #expect(made.encoded() == AppendixA.a31)
  }

  @Test func a41CountersignatureOnAnEncrypt0() throws {
    let message = try COSEEncrypt0(decoding: AppendixA.a41)
    #expect(AppendixA.a41.count == 136 && message.encoded() == AppendixA.a41)
    try message.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(try toBeSigned(message) == hex(AppendixA.a41ToBeSigned))
    try countersignAgain(message, expected: AppendixA.a41, toBeSigned: AppendixA.a41ToBeSigned)
  }

  @Test func a51CountersignatureOnAMac() throws {
    let message = try COSEMac(decoding: AppendixA.a51)
    #expect(AppendixA.a51.count == 159 && message.encoded() == AppendixA.a51)
    try message.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(try toBeSigned(message) == hex(AppendixA.a51ToBeSigned))
    try message.verify(using: Keys.mac)
    try countersignAgain(message, expected: AppendixA.a51, toBeSigned: AppendixA.a51ToBeSigned)
  }

  @Test func a61CountersignatureOnAMac0() throws {
    let message = try COSEMac0(decoding: AppendixA.a61)
    #expect(AppendixA.a61.count == 139 && message.encoded() == AppendixA.a61)
    try message.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(try toBeSigned(message) == hex(AppendixA.a61ToBeSigned))
    try message.verify(using: Keys.mac)
    try countersignAgain(message, expected: AppendixA.a61, toBeSigned: AppendixA.a61ToBeSigned)
  }

  /// Takes label 11 off an Ed25519 example and countersigns it again, with the recorded signature
  /// and with the key. Ed25519 is deterministic, but CryptoKit randomizes it.
  private func countersignAgain<Target: COSECountersignable & Hashable>(_ message: Target, expected: Data, toBeSigned: String) throws {
    let bare = try removing(.countersignatureV2, from: message)
    #expect(try bare.countersignatures().isEmpty)
    let replayed = try bare.countersigned(
      unprotected: Keys.kid11,
      using: Replay(.eddsa, over: toBeSigned, giving: try message.countersignatures()[0].signature)
    )
    #expect(replayed == message)
    let signed = try bare.countersigned(unprotected: Keys.kid11, using: Keys.ed25519.signer())
    try signed.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    #if !canImport(CryptoKit)
      #expect(signed == message)
    #endif
  }
}

@Suite struct CountersignatureCreationTests {
  @Test func abbreviatedOnAMac0() throws {
    let mac0 = try COSEMac0(decoding: Made.abbreviatedMac0)
    try mac0.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .eddsa)
    try mac0.verify(using: Keys.mac)
    #expect(try mac0.countersignatures().isEmpty)
    let target = try removing(.countersignatureV2, from: COSEMac0(decoding: AppendixA.a61))
    let signature = try #require(try mac0.abbreviatedCountersignature())
    let replayed = try target.countersignedAbbreviated(using: Replay(.eddsa, over: Made.abbreviatedMac0ToBeSigned, giving: signature))
    #expect(replayed.encoded() == Made.abbreviatedMac0)
    let signed = try target.countersignedAbbreviated(using: Keys.ed25519.signer())
    try signed.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .eddsa)
    #if !canImport(CryptoKit)
      #expect(signed.encoded() == Made.abbreviatedMac0)
    #endif
    #expect(throws: COSEError.verificationFailed) {
      try mac0.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .eddsa, externalAAD: Data([0]))
    }
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) {
      try mac0.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .es256)
    }
  }

  @Test func abbreviatedOnAnEncrypt0() throws {
    let encrypt0 = try COSEEncrypt0(decoding: Made.abbreviatedEncrypt0)
    try encrypt0.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .eddsa)
    let target = try removing(.countersignatureV2, from: COSEEncrypt0(decoding: AppendixA.a41))
    let signature = try #require(try encrypt0.abbreviatedCountersignature())
    let replayed = try target.countersignedAbbreviated(using: Replay(.eddsa, over: Made.abbreviatedEncrypt0ToBeSigned, giving: signature))
    #expect(replayed.encoded() == Made.abbreviatedEncrypt0)
  }

  @Test func abbreviatedWithAnEmptySignProtectedIsRefused() throws {
    let mac0 = try COSEMac0(decoding: Made.abbreviatedMac0WithEmptySignProtected)
    #expect(throws: COSEError.verificationFailed) {
      try mac0.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .eddsa)
    }
  }

  @Test func aCountersignatureIsCountersignedInPlace() throws {
    let nested = try COSEMac0(decoding: Made.nested)
    try nested.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    let outer = try nested.countersignatures()[0]
    #expect(
      try COSEStructure.countersignature(
        bodyProtectedBytes: outer.headers.signedProtectedBytes,
        signProtectedBytes: outer.countersignatures()[0].headers.signedProtectedBytes,
        payload: outer.signature,
        otherFields: []
      ) == hex(Made.nestedToBeSigned)
    )
    try outer.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(throws: COSEError.invalidFormat("A countersignature on a COSE_Countersignature covers its signature: pass no detached payload")) {
      try outer.verifyCountersignature(at: 0, using: Keys.ed25519.verifier(), detachedPayload: Data())
    }

    let mac0 = try COSEMac0(decoding: AppendixA.a61)
    let first = try mac0.countersignatures()[0]
    let archived = try first.countersigned(unprotected: Keys.kid11, using: Replay(.eddsa, over: Made.nestedToBeSigned, giving: Made.nestedSignature))
    let replaced = try mac0.replacingCountersignature(at: 0, with: archived)
    #expect(replaced.encoded() == Made.nested)
    #expect(try replaced.replacingCountersignature(at: 0, with: first) == mac0)
  }

  @Test func aSecondCountersignatureMakesAnArray() throws {
    let two = try COSEMac0(decoding: Made.two)
    try two.verifyCountersignature(at: 0, using: Keys.ed25519.verifier())
    try two.verifyCountersignature(at: 1, using: Keys.ed25519.verifier(), externalAAD: hex("0011"))
    #expect(throws: COSEError.verificationFailed) { try two.verifyCountersignature(at: 1, using: Keys.ed25519.verifier()) }
    #expect(throws: COSEError.verificationFailed) { try two.verifyCountersignature(at: 0, using: Keys.ed25519.verifier(), externalAAD: hex("0011")) }
    let read = try two.countersignatures()
    try two.verifyCountersignature(read[0], using: Keys.ed25519.verifier())
    try two.verifyCountersignature(read[1], using: Keys.ed25519.verifier(), externalAAD: hex("0011"))
    #expect(throws: COSEError.verificationFailed) { try two.verifyCountersignature(read[1], using: Keys.ed25519.verifier()) }

    let mac0 = try COSEMac0(decoding: AppendixA.a61)
    let made = try mac0.countersigned(
      unprotected: Keys.kid11,
      externalAAD: hex("0011"),
      using: Replay(.eddsa, over: Made.secondToBeSigned, giving: Made.secondSignature)
    )
    #expect(made.encoded() == Made.two)
    let three = try made.addingCountersignature(try mac0.countersignatures()[0])
    #expect(try three.countersignatures() == [mac0.countersignatures()[0], made.countersignatures()[1], mac0.countersignatures()[0]])
    #expect(try three.replacingCountersignature(at: 2, with: made.countersignatures()[1]).countersignatures().count == 3)
  }

  @Test func aCountersignatureGoesLastAndLeavesTheOtherHeadersInOrder() throws {
    let key = Curve25519.Signing.PrivateKey()
    let message = try COSESign1.sign(payload: Data("content".utf8), unprotected: [4: .bytes(Data("a".utf8)), 3: 0], using: key)
    let countersigned = try message.countersigned(using: key)
    #expect(countersigned.headers.unprotected.keys == [4, 3, 11])
    #expect(countersigned.headers.protectedBytes == message.headers.protectedBytes)
    #expect(countersigned.payload == message.payload && countersigned.signature == message.signature)
    try countersigned.verify(using: key.publicKey)
    try countersigned.verifyCountersignature(at: 0, using: key.publicKey)
    #expect(try countersigned.countersignatures()[0].headers.protectedBytes == hex("A10127"))
  }

  @Test func eachSignerOfASignAndEachRecipientCarriesItsOwn() throws {
    let key = P256.Signing.PrivateKey()
    let notary = Curve25519.Signing.PrivateKey()
    let sign = try COSESign.sign(payload: Data("content".utf8), signers: [.init(key), .init(key)])
    var signatures = sign.signatures
    signatures[1] = try signatures[1].countersigned(using: notary)
    let witnessed = try COSESign(decoding: COSESign(headers: sign.headers, payload: sign.payload, signatures: signatures).encoded())
    try witnessed.signatures[1].verifyCountersignature(at: 0, using: notary.publicKey)
    try witnessed.verifySignature(at: 1, using: key.publicKey)
    #expect(try witnessed.countersignatures().isEmpty && witnessed.signatures[0].countersignatures().isEmpty)
    #expect(throws: COSEError.invalidFormat("A countersignature on a COSE_Signature covers its signature: pass no detached payload")) {
      try witnessed.signatures[1].verifyCountersignature(at: 0, using: notary.publicKey, detachedPayload: Data("content".utf8))
    }

    let recipient = COSERecipient(headers: try COSEHeaders(protected: [1: -3]), ciphertext: Data(repeating: 7, count: 24))
    let encrypt = try COSEEncrypt(headers: try COSEHeaders(protected: [1: 1]), ciphertext: Data(repeating: 9, count: 32), recipients: [recipient])
    let signedRecipient = try encrypt.recipients[0].countersigned(using: notary)
    let rebuilt = try COSEEncrypt(decoding: COSEEncrypt(headers: encrypt.headers, ciphertext: encrypt.ciphertext, recipients: [signedRecipient]).encoded())
    try rebuilt.recipients[0].verifyCountersignature(at: 0, using: notary.publicKey)
    #expect(throws: COSEError.invalidFormat("COSE_recipient has no ciphertext to countersign")) {
      try COSERecipient(headers: try COSEHeaders(unprotected: [1: -6]), ciphertext: Data()).countersigned(using: NeverCalled())
    }
  }

  @Test func aDetachedPayloadIsGivenToBoth() throws {
    let key = Curve25519.Signing.PrivateKey()
    let payload = Data("content".utf8)
    let detached = try COSESign1.sign(payload: payload, detach: true, using: key)
    #expect(throws: COSEError.invalidFormat("The payload is detached and none was given")) { try detached.countersigned(using: NeverCalled()) }
    let countersigned = try detached.countersigned(detachedPayload: payload, using: key)
    try countersigned.verifyCountersignature(at: 0, using: key.publicKey, detachedPayload: payload)
    #expect(throws: COSEError.verificationFailed) {
      try countersigned.verifyCountersignature(at: 0, using: key.publicKey, detachedPayload: Data("other".utf8))
    }
    #expect(throws: COSEError.invalidFormat("The payload is detached and none was given")) {
      try countersigned.verifyCountersignature(at: 0, using: key.publicKey)
    }
    let attached = try COSESign1.sign(payload: payload, using: key).countersigned(using: key)
    #expect(throws: COSEError.invalidFormat("A detached payload was given for a message that carries one")) {
      try attached.verifyCountersignature(at: 0, using: key.publicKey, detachedPayload: payload)
    }
  }

  @Test func aStandaloneCountersignatureHasTag19() throws {
    let key = Curve25519.Signing.PrivateKey()
    let message = try COSEMac0.authenticate(payload: Data("content".utf8), algorithm: .hmacSHA256, using: Keys.mac)
    let countersignature = try message.countersigned(using: key).countersignatures()[0]
    let standalone = countersignature.encoded()
    #expect(standalone.first == 0xD3)
    #expect(try COSECountersignature(decoding: standalone) == countersignature)
    #expect(try COSECountersignature(decoding: countersignature.encoded(tagged: false)) == countersignature)
    #expect(throws: COSEError.invalidFormat("Expected COSE_Countersignature tag 19, found 18")) {
      try COSECountersignature(decoding: Data([0xD2]) + countersignature.encoded(tagged: false))
    }
    #expect(throws: COSEError.invalidFormat("COSE_Countersignature is an array of 3 elements")) {
      try COSECountersignature(decoding: hex("D3824040"))
    }
    try message.verifyCountersignature(COSECountersignature(decoding: standalone), using: key.publicKey)
    #expect(throws: COSEError.verificationFailed) {
      try message.verifyCountersignature(COSECountersignature(decoding: standalone), using: key.publicKey, externalAAD: Data([0]))
    }
    let attached = try message.addingCountersignature(try COSECountersignature(decoding: standalone))
    try attached.verifyCountersignature(at: 0, using: key.publicKey)
    #expect(attached.headers.unprotected[COSELabel.countersignatureV2.cborValue] == countersignature.cborValue(tagged: false))
  }
}

@Suite struct CountersignatureRefusalTests {
  private let key = Curve25519.Signing.PrivateKey()
  private let payload = Data("content".utf8)

  private func countersigned(protected: CBORMap = CBORMap(), unprotected: CBORMap = CBORMap(), requireProtectedAlgorithm: Bool = true) throws -> COSESign1 {
    try COSESign1.sign(payload: payload, using: key).countersigned(
      protected: protected,
      unprotected: unprotected,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      using: key
    )
  }

  @Test func countersignaturesSitInTheUnprotectedBucket() throws {
    let countersignature = try countersigned().countersignatures()[0].cborValue(tagged: false)
    let error = COSEError.invalidFormat("Countersignatures must be in the unprotected header")
    let protected11 = try COSESign1.sign(payload: payload, protected: [11: countersignature], using: key)
    #expect(throws: error) { try protected11.countersignatures() }
    #expect(throws: error) { try protected11.verifyCountersignature(at: 0, using: key.publicKey) }
    #expect(throws: error) { try protected11.countersigned(using: NeverCalled()) }
    let protected7 = try COSESign1.sign(payload: payload, protected: [7: countersignature], using: key)
    #expect(throws: error) { try protected7.verifyV1Countersignature(at: 0, using: key.publicKey) }
    let protected12 = try COSESign1.sign(payload: payload, protected: [12: .bytes(Data(count: 64))], using: key)
    #expect(throws: error) { try protected12.abbreviatedCountersignature() }
    #expect(throws: error) { try protected12.verifyAbbreviatedCountersignature(using: key.publicKey, algorithm: .eddsa) }
    #expect(throws: COSEError.invalidFormat("The structure already has an abbreviated countersignature")) {
      try protected12.countersignedAbbreviated(using: NeverCalled())
    }
  }

  @Test func aCountersignatureLabelInAnyProtectedHeaderIsRefused() throws {
    let good = try countersigned().countersignatures()[0]
    let error = COSEError.invalidFormat("Countersignatures must be in the unprotected header")
    let message = try COSESign1.sign(payload: payload, using: key)
    for protected: CBORMap in [[7: good.cborValue(tagged: false)], [11: good.cborValue(tagged: false)], [12: .bytes(Data(count: 64))]] {
      // Made: refused before the signer runs, since the readers would refuse the result.
      #expect(throws: error) { try message.countersigned(protected: protected, using: NeverCalled()) }
      // Checked: refused even though the verifier would accept the signature.
      var countersignerProtected = protected
      try countersignerProtected.append(1, -8)
      let placed = COSECountersignature(headers: try COSEHeaders(protected: countersignerProtected), signature: Data(count: 64))
      #expect(throws: error) { try message.verifyCountersignature(placed, using: AcceptsAnything()) }
      #expect(throws: error) { try message.verifyV1Countersignature(placed, using: AcceptsAnything()) }
      // A countersignature passed by value is refused on a target that has one in its protected header.
      let target = try COSESign1.sign(payload: payload, protected: protected, using: key)
      #expect(throws: error) { try target.verifyCountersignature(good, using: AcceptsAnything()) }
      #expect(throws: error) { try target.verifyV1Countersignature(good, using: AcceptsAnything()) }
      // Such a target is not countersigned, since the verifiers would refuse the result, and its
      // abbreviated countersignature is refused before the verifier runs.
      #expect(throws: error) { try target.countersigned(using: NeverCalled()) }
      if protected[12] == nil {
        #expect(throws: error) { try target.countersignedAbbreviated(using: NeverCalled()) }
        let abbreviated = try COSESign1.sign(payload: payload, protected: protected, unprotected: [12: .bytes(Data(count: 64))], using: key)
        #expect(throws: error) { try abbreviated.verifyAbbreviatedCountersignature(using: NeverVerifies(), algorithm: .eddsa) }
      } else {
        #expect(throws: COSEError.invalidFormat("The structure already has an abbreviated countersignature")) {
          try target.countersignedAbbreviated(using: NeverCalled())
        }
        #expect(throws: error) { try target.verifyAbbreviatedCountersignature(using: NeverVerifies(), algorithm: .eddsa) }
      }
    }
    try message.verifyCountersignature(good, using: AcceptsAnything())
    try message.countersignedAbbreviated(using: key).verifyAbbreviatedCountersignature(using: AcceptsAnything(), algorithm: .eddsa)
  }

  @Test func label11HoldsOneUntaggedCountersignatureOrANonEmptyArray() throws {
    let countersignature = try countersigned().countersignatures()[0]
    let shape = COSEError.invalidFormat("A countersignature header holds one untagged COSE_Countersignature or a non-empty array of them")
    for value: CBORValue in [.bytes(Data(count: 64)), .array([]), countersignature.cborValue(), .map(CBORMap()), .unsigned(1)] {
      let message = try COSESign1.sign(payload: payload, unprotected: [11: value], using: key)
      #expect(throws: shape) { try message.countersignatures() }
      #expect(throws: shape) { try message.verifyCountersignature(at: 0, using: AcceptsAnything()) }
      #expect(throws: shape) { try message.countersigned(using: NeverCalled()) }
      #expect(throws: shape) { try message.addingCountersignature(countersignature) }
    }
    let tagged = try COSESign1.sign(payload: payload, unprotected: [11: .array([countersignature.cborValue()])], using: key)
    #expect(throws: COSEError.invalidFormat("A countersignature in a header is an untagged array")) { try tagged.countersignatures() }
    let short = try COSESign1.sign(payload: payload, unprotected: [11: .array([.bytes(Data()), .map(CBORMap())])], using: key)
    #expect(throws: COSEError.invalidFormat("COSE_Countersignature is an array of 3 elements")) { try short.countersignatures() }
    let one = try COSESign1.sign(payload: payload, unprotected: [11: .array([countersignature.cborValue(tagged: false)])], using: key)
    #expect(try one.countersignatures() == [countersignature])
    #expect(try one.addingCountersignature(countersignature).countersignatures().count == 2)
  }

  @Test func label12IsOneByteString() throws {
    let text = try COSESign1.sign(payload: payload, unprotected: [12: "signature"], using: key)
    #expect(throws: COSEError.invalidFormat("An abbreviated countersignature must be a byte string")) { try text.abbreviatedCountersignature() }
    #expect(throws: COSEError.invalidFormat("The structure has no abbreviated countersignature")) {
      try COSESign1.sign(payload: payload, using: key).verifyAbbreviatedCountersignature(using: key.publicKey, algorithm: .eddsa)
    }
    let once = try COSESign1.sign(payload: payload, using: key).countersignedAbbreviated(using: key)
    try once.verifyAbbreviatedCountersignature(using: key.publicKey, algorithm: .eddsa)
    #expect(throws: COSEError.invalidFormat("The structure already has an abbreviated countersignature")) {
      try once.countersignedAbbreviated(using: NeverCalled())
    }
  }

  @Test func anIndexWithNoCountersignatureIsRefused() throws {
    let message = try countersigned()
    let error = COSEError.invalidFormat("No countersignature at index 1")
    #expect(throws: error) { try message.verifyCountersignature(at: 1, using: key.publicKey) }
    #expect(throws: error) { try message.replacingCountersignature(at: 1, with: message.countersignatures()[0]) }
    #expect(throws: COSEError.invalidFormat("No countersignature at index -1")) { try message.verifyCountersignature(at: -1, using: key.publicKey) }
    #expect(throws: COSEError.invalidFormat("No countersignature at index 0")) { try message.verifyV1Countersignature(at: 0, using: key.publicKey) }
  }

  @Test func theOptionsBoundTheCountersignatureHeaders() throws {
    let target = try COSESign1.sign(payload: payload, using: key)
    // {_ 1: -8}, an indefinite-length map.
    let indefinite = try COSEHeaders(protectedBytes: hex("BF0127FF"), unprotected: CBORMap())
    let toBeSigned = COSEStructure.countersignature(
      bodyProtectedBytes: target.headers.signedProtectedBytes,
      signProtectedBytes: indefinite.signedProtectedBytes,
      payload: payload,
      otherFields: [target.signature]
    )
    let message = try target.addingCountersignature(COSECountersignature(headers: indefinite, signature: key.signature(over: toBeSigned)))
    try message.verifyCountersignature(at: 0, using: key.publicKey)
    let strict = CBORDecodingOptions(allowsIndefiniteLength: false)
    let error = COSEError.invalidFormat("CBOR: \(CBORError.indefiniteLengthNotAllowed)")
    #expect(throws: error) { try message.countersignatures(options: strict) }
    #expect(throws: error) { try message.verifyCountersignature(at: 0, using: key.publicKey, options: strict) }
    let v1 = try relabel(message, 11, 7)
    #expect(try v1.v1Countersignatures().count == 1)
    #expect(throws: error) { try v1.v1Countersignatures(options: strict) }
    #expect(throws: error) { try v1.verifyV1Countersignature(at: 0, using: key.publicKey, options: strict) }
  }

  @Test func algMustBeProtected() throws {
    #expect(throws: COSEError.invalidFormat("alg must be in the protected header")) {
      try COSESign1.sign(payload: payload, using: key).countersigned(unprotected: [1: -8], using: NeverCalled())
    }
    #expect(throws: COSEError.invalidFormat("alg does not match the signer's or key's algorithm")) {
      try COSESign1.sign(payload: payload, using: key).countersigned(protected: [1: -7], using: NeverCalled())
    }
    let unprotectedAlg = try countersigned(unprotected: [1: -8], requireProtectedAlgorithm: false)
    #expect(try unprotectedAlg.countersignatures()[0].headers.protectedBytes.isEmpty)
    #expect(throws: COSEError.invalidFormat("Missing alg in the protected header")) {
      try unprotectedAlg.verifyCountersignature(at: 0, using: key.publicKey)
    }
    try unprotectedAlg.verifyCountersignature(at: 0, using: key.publicKey, requireProtectedAlgorithm: false)
  }

  @Test func allowedAlgorithmsAreCheckedBeforeTheVerifier() throws {
    let message = try countersigned()
    try message.verifyCountersignature(at: 0, using: key.publicKey, allowedAlgorithms: [.eddsa])
    #expect(throws: COSEError.unsupportedAlgorithm(.eddsa)) {
      try message.verifyCountersignature(at: 0, using: AcceptsAnything(), allowedAlgorithms: [.ed25519])
    }
    #expect(throws: COSEError.unsupportedAlgorithm(.eddsa)) {
      try relabel(message, 11, 7).verifyV1Countersignature(at: 0, using: AcceptsAnything(), allowedAlgorithms: [])
    }
    #expect(throws: COSEError.unsupportedAlgorithm(.eddsa)) {
      try message.verifyCountersignature(at: 0, using: P256.Signing.PrivateKey().publicKey)
    }
  }

  @Test func aKeyAlgAndKeyOpsLimitTheVerifier() throws {
    let message = try countersigned()
    let x = key.publicKey.rawRepresentation
    try message.verifyCountersignature(at: 0, using: COSEKey.okp(curve: .ed25519, x: x, algorithm: .eddsa).verifier())
    #expect(throws: COSEError.unsupportedAlgorithm(.eddsa)) {
      try message.verifyCountersignature(at: 0, using: COSEKey.okp(curve: .ed25519, x: x, algorithm: .ed25519).verifier())
    }
    #expect(throws: COSEError.invalidKey("key_ops does not allow \(COSEKeyOperation.sign)")) {
      try COSESign1.sign(payload: payload, using: key).countersigned(
        using: COSEKey.okp(curve: .ed25519, x: x, d: key.rawRepresentation, keyOperations: [.verify]).signer()
      )
    }
    #expect(throws: COSEError.invalidKey("key_ops does not allow \(COSEKeyOperation.verify)")) {
      try message.verifyCountersignature(at: 0, using: COSEKey.okp(curve: .ed25519, x: x, keyOperations: [.sign]).verifier())
    }
  }

  @Test func critIsCheckedInTheTargetThenTheCountersignatureThenAlg() throws {
    let acme: COSELabel = -65537
    let critical: CBORMap = [2: .array([acme.cborValue]), acme.cborValue: 1]
    let message = try countersigned(protected: critical)
    #expect(throws: COSEError.criticalHeaderNotUnderstood(acme)) { try message.verifyCountersignature(at: 0, using: key.publicKey) }
    try message.verifyCountersignature(at: 0, using: key.publicKey, understoodCriticalLabels: [acme])

    let other: COSELabel = -65538
    let target = try COSESign1.sign(payload: payload, protected: [2: .array([other.cborValue]), other.cborValue: 1], using: key)
    let both = try target.countersigned(protected: critical, using: key)
    #expect(throws: COSEError.criticalHeaderNotUnderstood(other)) { try both.verifyCountersignature(at: 0, using: key.publicKey) }
    #expect(throws: COSEError.criticalHeaderNotUnderstood(acme)) {
      try both.verifyCountersignature(at: 0, using: key.publicKey, understoodCriticalLabels: [other])
    }
    #expect(throws: COSEError.criticalHeaderNotUnderstood(other)) {
      try target.countersignedAbbreviated(using: key).verifyAbbreviatedCountersignature(using: key.publicKey, algorithm: .eddsa)
    }

    let critAndUnprotectedAlg = try countersigned(protected: critical, unprotected: [1: -8], requireProtectedAlgorithm: false)
    #expect(throws: COSEError.criticalHeaderNotUnderstood(acme)) {
      try critAndUnprotectedAlg.verifyCountersignature(at: 0, using: key.publicKey)
    }
  }

  @Test func anUnfinishedTargetIsRefusedBeforeTheSignerRuns() throws {
    let headers = try COSEHeaders(protected: [1: -8])
    #expect(throws: COSEError.invalidFormat("COSE_Sign1 has no signature to countersign")) {
      try COSESign1(headers: headers, payload: payload, signature: Data()).countersigned(using: NeverCalled())
    }
    #expect(throws: COSEError.invalidFormat("COSE_Sign1 has no signature to countersign")) {
      try COSESign1(headers: headers, payload: payload, signature: Data()).countersignedAbbreviated(using: NeverCalled())
    }
    let unsigned = try COSESign1(headers: headers, payload: payload, signature: Data()).addingCountersignature(countersigned().countersignatures()[0])
    #expect(throws: COSEError.invalidFormat("COSE_Sign1 has no signature to countersign")) {
      try unsigned.verifyCountersignature(at: 0, using: AcceptsAnything())
    }
    #expect(throws: COSEError.invalidFormat("COSE_Signature has no signature to countersign")) {
      try COSESignature(headers: headers, signature: Data()).countersigned(using: NeverCalled())
    }
    let signed = COSESignature(headers: headers, signature: Data(count: 64))
    let halfSigned = try COSESign(headers: COSEHeaders(), payload: payload, signatures: [signed, COSESignature(headers: headers, signature: Data())])
    #expect(throws: COSEError.invalidFormat("COSE_Sign has a COSE_Signature with no signature to countersign")) {
      try halfSigned.countersigned(using: NeverCalled())
    }
    let bodyCountersigned = try COSESign(headers: COSEHeaders(), payload: payload, signatures: [signed]).countersigned(using: key)
    try bodyCountersigned.verifyCountersignature(at: 0, using: key.publicKey)
    #expect(throws: COSEError.invalidFormat("COSE_Sign has a COSE_Signature with no signature to countersign")) {
      try COSESign(headers: bodyCountersigned.headers, payload: payload, signatures: halfSigned.signatures).verifyCountersignature(at: 0, using: key.publicKey)
    }
    #expect(throws: COSEError.invalidFormat("COSE_Mac0 has no tag to countersign")) {
      try COSEMac0(headers: headers, payload: payload, authenticationTag: Data()).countersigned(using: NeverCalled())
    }
    #expect(throws: COSEError.invalidFormat("COSE_Encrypt0 has no ciphertext to countersign")) {
      try COSEEncrypt0(headers: headers, ciphertext: Data()).countersigned(using: NeverCalled())
    }
    #expect(throws: COSEError.invalidKey("signer called")) {
      try COSESign1.sign(payload: payload, using: key).countersigned(using: NeverCalled())
    }
  }

  @Test func theBuilderWritesTheCBORTree() {
    for size in [0, 1, 23, 24, 255, 256, 65535, 65536, 70000] {
      let body = hex("A10105")
      let sign = hex("A10127")
      let payload = Data(repeating: 0xAB, count: size)
      let aad = Data(repeating: 1, count: size % 300)
      let others = [Data(repeating: 2, count: size % 40), payload]
      let tree = { (items: [CBORValue]) in CBORValue.array(items).encoded }
      #expect(
        COSEStructure.countersignature(bodyProtectedBytes: body, signProtectedBytes: sign, externalAAD: aad, payload: payload, otherFields: [])
          == tree(["CounterSignature", .bytes(body), .bytes(sign), .bytes(aad), .bytes(payload)])
      )
      #expect(
        COSEStructure.countersignature(bodyProtectedBytes: body, signProtectedBytes: nil, externalAAD: aad, payload: payload, otherFields: [])
          == tree(["CounterSignature0", .bytes(body), .bytes(aad), .bytes(payload)])
      )
      #expect(
        COSEStructure.countersignature(bodyProtectedBytes: body, signProtectedBytes: sign, externalAAD: aad, payload: payload, otherFields: others)
          == tree(["CounterSignatureV2", .bytes(body), .bytes(sign), .bytes(aad), .bytes(payload), .array(others.map { .bytes($0) })])
      )
      #expect(
        COSEStructure.countersignature(bodyProtectedBytes: body, signProtectedBytes: nil, externalAAD: aad, payload: payload, otherFields: others)
          == tree(["CounterSignature0V2", .bytes(body), .bytes(aad), .bytes(payload), .array(others.map { .bytes($0) })])
      )
    }
    let many = (0..<24).map { Data([UInt8($0)]) }
    #expect(
      COSEStructure.countersignature(bodyProtectedBytes: Data(), signProtectedBytes: Data(), payload: Data(), otherFields: many)
        == CBORValue.array(["CounterSignatureV2", .bytes(Data()), .bytes(Data()), .bytes(Data()), .bytes(Data()), .array(many.map { .bytes($0) })]).encoded
    )
  }
}

@Suite struct CountersignatureVersion1Tests {
  @Test func aV1CountersignatureOnASignBodyHasTheV2Bytes() throws {
    let message = try relabel(COSESign(decoding: AppendixA.a11), 11, 7)
    #expect(try message.countersignatures().isEmpty && message.v1Countersignatures().count == 1)
    try message.verifyV1Countersignature(at: 0, using: Keys.p256.verifier())
    try message.verifyV1Countersignature(message.v1Countersignatures()[0], using: Keys.p256.verifier())
    #expect(try toBeSigned(message, v1: true) == hex(AppendixA.a11ToBeSigned))
  }

  @Test func aV1CountersignatureDoesNotCoverTheSignatureOrTag() throws {
    let a21 = try COSESign1(decoding: AppendixA.a21)
    try a21.verifyCountersignature(a21.countersignatures()[0], using: Keys.p521.verifier())
    #expect(throws: COSEError.verificationFailed) { try a21.verifyV1Countersignature(a21.countersignatures()[0], using: Keys.p521.verifier()) }
    #expect(throws: COSEError.verificationFailed) {
      try relabel(COSESign1(decoding: AppendixA.a21), 11, 7).verifyV1Countersignature(at: 0, using: Keys.p521.verifier())
    }
    #expect(throws: COSEError.verificationFailed) {
      try relabel(COSEMac0(decoding: AppendixA.a61), 11, 7).verifyV1Countersignature(at: 0, using: Keys.ed25519.verifier())
    }
    let vectors = try Vector.all(in: "countersign")
    func named(_ name: String) -> Data { vectors.first { $0.name == name }!.output }
    let sign1 = try COSESign1(decoding: named("signed1-01.json"))
    try sign1.verifyV1Countersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(throws: COSEError.verificationFailed) { try relabel(sign1, 7, 11).verifyCountersignature(at: 0, using: Keys.ed25519.verifier()) }
    let mac0 = try COSEMac0(decoding: named("mac0-01.json"))
    try mac0.verifyV1Countersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(throws: COSEError.verificationFailed) { try relabel(mac0, 7, 11).verifyCountersignature(at: 0, using: Keys.ed25519.verifier()) }
    let mac = try COSEMac(decoding: named("mac-01.json"))
    try mac.verifyV1Countersignature(at: 0, using: Keys.ed25519.verifier())
    #expect(throws: COSEError.verificationFailed) { try relabel(mac, 7, 11).verifyCountersignature(at: 0, using: Keys.ed25519.verifier()) }
  }
}

/// The cose-wg/Examples `countersign` (label 7) and `countersign1` (label 9) folders.
@Suite struct CountersignatureVectorTests {
  private struct Found {
    var target: any COSECountersignable
    /// The JSON input of the structure that carries the countersignatures.
    var input: JSON
    var intermediates: JSON
    var reencoded: Data
  }

  /// The structure that carries the vector's countersignatures: the message, a signer of a
  /// COSE_Sign or a recipient of a COSE_Encrypt.
  private func found(_ vector: Vector) throws -> Found {
    let bytes = vector.output
    let tagged = bytes.first.map { $0 >> 5 == 6 } ?? false
    let input = vector.input
    func carries(_ body: JSON) -> Bool { body["countersign"] != nil || body["countersign0"] != nil }
    if let body = input["sign0"] as? JSON {
      let message = try COSESign1(decoding: bytes)
      return Found(target: message, input: body, intermediates: vector.intermediates, reencoded: message.encoded(tagged: tagged))
    }
    if let body = input["sign"] as? JSON {
      let message = try COSESign(decoding: bytes)
      if carries(body) { return Found(target: message, input: body, intermediates: vector.intermediates, reencoded: message.encoded(tagged: tagged)) }
      let signer = (body["signers"] as! [JSON])[0]
      let intermediates = (vector.intermediates["signers"] as! [JSON])[0]
      return Found(target: message.signatures[0], input: signer, intermediates: intermediates, reencoded: message.encoded(tagged: tagged))
    }
    if let body = input["mac0"] as? JSON {
      let message = try COSEMac0(decoding: bytes)
      return Found(target: message, input: body, intermediates: vector.intermediates, reencoded: message.encoded(tagged: tagged))
    }
    if let body = input["mac"] as? JSON {
      let message = try COSEMac(decoding: bytes)
      return Found(target: message, input: body, intermediates: vector.intermediates, reencoded: message.encoded(tagged: tagged))
    }
    if let body = input["encrypted"] as? JSON {
      let message = try COSEEncrypt0(decoding: bytes)
      return Found(target: message, input: body, intermediates: vector.intermediates, reencoded: message.encoded(tagged: tagged))
    }
    let body = input["enveloped"] as! JSON
    let message = try COSEEncrypt(decoding: bytes)
    if carries(body) { return Found(target: message, input: body, intermediates: vector.intermediates, reencoded: message.encoded(tagged: tagged)) }
    let recipient = (body["recipients"] as! [JSON])[0]
    let intermediates = (vector.intermediates["recipients"] as! [JSON])[0]
    return Found(target: message.recipients[0], input: recipient, intermediates: intermediates, reencoded: message.encoded(tagged: tagged))
  }

  private func verifyAll(_ target: some COSECountersignable, signers: [JSON], intermediates: [JSON], name: String) throws {
    #expect(try target.countersignatures().isEmpty, "\(name)")
    let countersignatures = try target.v1Countersignatures()
    #expect(countersignatures.count == signers.count, "\(name)")
    for (index, signer) in signers.enumerated() {
      try target.verifyV1Countersignature(countersignatures[index], using: coseKey(fromJWK: signer["key"] as! JSON).verifier())
      #expect(try toBeSigned(target, at: index, v1: true) == hex(intermediates[index]["ToBeSign_hex"] as! String), "\(name)")
    }
  }

  @Test func countersign() throws {
    var tally = Tally(folder: "countersign")
    var countersignatures = 0
    for vector in try Vector.all(in: "countersign") {
      let found = try found(vector)
      #expect(found.reencoded == vector.output, "\(vector.name)")
      let signers = (found.input["countersign"] as! JSON)["signers"] as! [JSON]
      let intermediates = found.intermediates["countersigners"] as! [JSON]
      if vector.name == "Enveloped-03.json" {
        #expect(throws: COSEError.invalidFormat("COSE_recipient has no ciphertext to countersign")) {
          try found.target.verifyV1Countersignature(at: 0, using: coseKey(fromJWK: signers[0]["key"] as! JSON).verifier())
        }
        tally.skipped.append("\(vector.name): refused by design, the countersigned recipient is direct and its ciphertext is empty")
        continue
      }
      try verifyAll(found.target, signers: signers, intermediates: intermediates, name: vector.name)
      countersignatures += signers.count
      tally.used += 1
    }
    print(tally)
    #expect(tally.used == 13 && tally.skipped.count == 1 && countersignatures == 19)
  }

  @Test func countersign1() throws {
    var tally = Tally(folder: "countersign1")
    for vector in try Vector.all(in: "countersign1") {
      let found = try found(vector)
      #expect(found.reencoded == vector.output, "\(vector.name)")
      let target = found.target
      #expect(target.headers.unprotected[9] != nil, "\(vector.name)")
      #expect(try target.countersignatures().isEmpty && target.v1Countersignatures().isEmpty && target.abbreviatedCountersignature() == nil, "\(vector.name)")
      let signature = try #require(target.headers.unprotected[9]?.bytesValue)
      let payload = target is COSERecipient ? Data() : try target.countersignedContent(detachedPayload: nil).payload
      let emptySignProtected = CBORValue.array(["CounterSignature0", .bytes(target.headers.signedProtectedBytes), .bytes(Data()), .bytes(Data()), .bytes(payload)])
      #expect(try Keys.ed25519.verifier().isValidSignature(signature, over: emptySignProtected.encoded, algorithm: .eddsa), "\(vector.name)")
      let relabelled = try relabel(target, 9, 12)
      let expected: COSEError = target is COSERecipient ? .invalidFormat("COSE_recipient has no ciphertext to countersign") : .verificationFailed
      #expect(throws: expected, "\(vector.name)") {
        try relabelled.verifyAbbreviatedCountersignature(using: Keys.ed25519.verifier(), algorithm: .eddsa)
      }
      tally.skipped.append(
        "\(vector.name): label 9 is not verified; RFC 9338 §1 leaves it optional (a lowercase may, not a BCP 14 keyword), and the vector signs an empty sign_protected that RFC 8152 Appendix A.2 leaves out"
      )
    }
    print(tally)
    #expect(tally.used == 0 && tally.skipped.count == 8)
  }
}
