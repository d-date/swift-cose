import CBOR
import Foundation
import Testing

@testable import COSE

/// RFC 9360 header parameters: the cose-wg/Examples `x509-examples`, then the
/// shapes the RFC allows and the ones this package refuses.
@Suite struct X509Tests {
  private static let directory = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "Vectors/x509-examples")

  private func file(_ name: String) throws -> Data { try Data(contentsOf: Self.directory.appending(path: name)) }

  /// The first signer's headers of `signed-0N`, after the signature verifies.
  ///
  /// `signed-01` and `signed-02` carry the signer's `kid` as a text string, which RFC 9052 §3.1
  /// does not allow, so with `textKeyID` the message must be refused as it is and is then read
  /// without that unprotected `kid`, which the signature does not cover.
  private func signerHeaders(_ name: String, textKeyID: Bool = false) throws -> COSEHeaders {
    let json = try JSONSerialization.jsonObject(with: file(name)) as! JSON
    let sign = (json["input"] as! JSON)["sign"] as! JSON
    var jwk = (sign["signers"] as! [JSON])[0]["key"] as! JSON
    jwk["kty"] = "EC"
    let bytes = hex((json["output"] as! JSON)["cbor"] as! String)
    var value = try CBORValue(decoding: bytes)
    if textKeyID {
      #expect(throws: COSEError.invalidFormat("kid must be a byte string")) { try COSESign(decoding: bytes) }
      guard case .tagged(let tag, .array(var body)) = value, case .array(var signatures) = body[3], case .array(var signature) = signatures[0],
        case .map(let unprotected) = signature[1], unprotected[4]?.textValue != nil
      else {
        throw COSEError.invalidFormat("\(name) has no text kid in its first signer's unprotected header")
      }
      signature[1] = .map(try CBORMap(unprotected.entries.filter { $0.key != 4 }.map { ($0.key, $0.value) }))
      signatures[0] = .array(signature)
      body[3] = .array(signatures)
      value = .tagged(tag, .array(body))
    }
    let message = try COSESign(value)
    try message.verifySignature(at: 0, using: coseKey(fromJWK: jwk).verifier())
    return message.signatures[0].headers
  }

  @Test func bagWithOneCertificate() throws {
    let headers = try signerHeaders("signed-01.json", textKeyID: true)
    #expect(try headers.x5bag() == [file("alice.der")])
    #expect(try headers.x5chain() == nil)
  }

  @Test func bagWithTwoCertificates() throws {
    #expect(try signerHeaders("signed-02.json", textKeyID: true).x5bag() == [file("alice.der"), file("ca.der")])
  }

  @Test func chainWithOneCertificate() throws {
    let headers = try signerHeaders("signed-03.json")
    #expect(try headers.x5chain() == [file("alice.der")])
    #expect(try headers.x5bag() == nil)
  }

  @Test func chainWithTwoCertificatesIsLeafFirst() throws {
    #expect(try signerHeaders("signed-04.json").x5chain() == [file("alice.der"), file("ca.der")])
  }

  @Test func thumbprintMatchesTheEndEntityCertificate() throws {
    let thumbprint = try #require(try signerHeaders("signed-05.json").x5t())
    #expect(thumbprint.algorithm == .sha256)
    #expect(thumbprint.value == hex("11FA0500D6763AE15A3238296E04C048A8FDD220A0DDA0234824B18FB6666600"))
    #expect(try thumbprint.matches(certificate: file("alice.der")))
    #expect(try !thumbprint.matches(certificate: file("ca.der")))
    #expect(try COSECertHash(algorithm: .sha256, certificate: file("alice.der")) == thumbprint)
  }

  @Test func labels() {
    #expect(COSELabel.x5bag == 32 && COSELabel.x5chain == 33 && COSELabel.x5t == 34 && COSELabel.x5u == 35)
  }

  private let certificateA = Data([0x30, 0x03, 0x01, 0x02, 0x03])
  private let certificateB = Data([0x30, 0x01, 0x05])

  @Test func oneCertificateIsWrittenAsAByteStringAndManyAsAnArray() throws {
    #expect(try COSEHeaders.certificatesValue([certificateA]) == .bytes(certificateA))
    #expect(try COSEHeaders.certificatesValue([certificateA, certificateB]) == .array([.bytes(certificateA), .bytes(certificateB)]))
    #expect(throws: COSEError.self) { try COSEHeaders.certificatesValue([]) }
    #expect(throws: COSEError.self) { try COSEHeaders.certificatesValue([certificateA, Data()]) }
  }

  @Test(arguments: [[Data([1]), Data([2, 3])], [Data([4])]])
  func chainAndBagRoundTripThroughEncodedHeaders(certificates: [Data]) throws {
    let value = try COSEHeaders.certificatesValue(certificates)
    let built = try COSEHeaders(protected: [COSELabel.x5chain.cborValue: value], unprotected: [COSELabel.x5bag.cborValue: value])
    let read = try COSEHeaders(protectedBytes: built.protectedBytes, unprotected: built.unprotected)
    #expect(try read.x5chain() == certificates)
    #expect(try read.x5bag() == certificates)
  }

  @Test func aOneElementArrayIsAccepted() throws {
    let headers = try COSEHeaders(unprotected: [COSELabel.x5chain.cborValue: .array([.bytes(certificateA)])])
    #expect(try headers.x5chain() == [certificateA])
  }

  @Test(arguments: [
    CBORValue.array([]), .array([.bytes(Data([1])), .text("x")]), .array([.array([.bytes(Data([1]))])]),
    .text("cert"), .unsigned(1), .bytes(Data()), .array([.bytes(Data([1])), .bytes(Data())]), .null,
  ])
  func malformedCertificatesAreRefused(value: CBORValue) throws {
    let headers = try COSEHeaders(unprotected: [COSELabel.x5chain.cborValue: value, COSELabel.x5bag.cborValue: value])
    #expect(throws: COSEError.self) { try headers.x5chain() }
    #expect(throws: COSEError.self) { try headers.x5bag() }
  }

  @Test func thumbprintShapes() throws {
    let thumbprint = try COSECertHash(algorithm: .sha256, certificate: certificateA)
    #expect(try COSECertHash(thumbprint.cborValue) == thumbprint)
    let textual = try COSECertHash(.array([.text("SHA-256"), .bytes(Data([1]))]))
    #expect(textual.algorithm == "SHA-256")
    #expect(throws: COSEError.unsupportedAlgorithm("SHA-256")) { try textual.matches(certificate: certificateA) }

    for malformed: CBORValue in [
      .array([]), .array([-16]), .array([-16, .bytes(Data()), .null]), .array([.bytes(Data()), .bytes(Data())]),
      .array([-16, .text("x")]), .array([.array([]), .bytes(Data())]), .bytes(Data()),
    ] {
      #expect(throws: COSEError.self) { try COSECertHash(malformed) }
      let headers = try COSEHeaders(unprotected: [COSELabel.x5t.cborValue: malformed])
      #expect(throws: COSEError.self) { try headers.x5t() }
    }
  }

  @Test func thumbprintWithAFilterOnlyHash() throws {
    let thumbprint = try COSECertHash(algorithm: .sha256Truncated64, certificate: certificateA)
    #expect(thumbprint.value.count == 8)
    #expect(try thumbprint.matches(certificate: certificateA))
    #expect(try !thumbprint.matches(certificate: certificateB))
    #expect(thumbprint.algorithm.isFilterOnly)
  }

  @Test func thumbprintOverEveryRFC9054Hash() throws {
    for algorithm: COSEAlgorithm in [.sha1, .sha256Truncated64, .sha256, .sha512Truncated256, .shake128, .sha384, .sha512, .shake256] {
      let thumbprint = try COSECertHash(algorithm: algorithm, certificate: certificateA)
      #expect(try thumbprint.matches(certificate: certificateA), "\(algorithm)")
      #expect(try !thumbprint.matches(certificate: certificateB), "\(algorithm)")
    }
    #expect(throws: COSEError.unsupportedAlgorithm(.es256)) { try COSECertHash(algorithm: .es256, certificate: certificateA) }
  }

  @Test func uriIsCarriedAsText() throws {
    let headers = try COSEHeaders(unprotected: [COSELabel.x5u.cborValue: "https://example.com/ca.der"])
    #expect(try headers.x5u() == "https://example.com/ca.der")
    #expect(try COSEHeaders().x5u() == nil)
    for malformed: CBORValue in [.bytes(Data([1])), .unsigned(1), .array([.text("https://example.com")])] {
      let headers = try COSEHeaders(unprotected: [COSELabel.x5u.cborValue: malformed])
      #expect(throws: COSEError.self) { try headers.x5u() }
    }
  }

  @Test func eitherBucketIsAcceptedUnlessProtectionIsRequired() throws {
    let protected = try COSEHeaders(protected: [COSELabel.x5chain.cborValue: .bytes(certificateA), COSELabel.x5t.cborValue: .array([-16, .bytes(Data([1]))]), COSELabel.x5u.cborValue: "u"])
    #expect(try protected.x5chain(requireProtected: true) == [certificateA])
    #expect(try protected.x5t(requireProtected: true) != nil)
    #expect(try protected.x5u(requireProtected: true) == "u")

    let unprotected = try COSEHeaders(unprotected: [COSELabel.x5chain.cborValue: .bytes(certificateA), COSELabel.x5bag.cborValue: .bytes(certificateA), COSELabel.x5t.cborValue: .array([-16, .bytes(Data([1]))]), COSELabel.x5u.cborValue: "u"])
    #expect(try unprotected.x5chain() == [certificateA])
    #expect(throws: COSEError.self) { try unprotected.x5chain(requireProtected: true) }
    #expect(throws: COSEError.self) { try unprotected.x5bag(requireProtected: true) }
    #expect(throws: COSEError.self) { try unprotected.x5t(requireProtected: true) }
    #expect(throws: COSEError.self) { try unprotected.x5u(requireProtected: true) }
    #expect(try COSEHeaders().x5chain(requireProtected: true) == nil)
  }

  @Test func aLabelInBothBucketsIsRefused() {
    #expect(throws: COSEError.self) {
      try COSEHeaders(protected: [COSELabel.x5chain.cborValue: .bytes(certificateA)], unprotected: [COSELabel.x5chain.cborValue: .bytes(certificateB)])
    }
  }
}
