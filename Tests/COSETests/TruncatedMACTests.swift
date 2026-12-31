import COSE
import Crypto
import Foundation
import Testing

/// A 32-byte key also checks HMAC 256/256, so a sender's `alg` must not pick
/// the 8-byte HMAC 256/64 tag unless the caller or the key asks for it.
@Suite struct TruncatedMACTests {
  private let payload = Data("This is the content.".utf8)
  private let raw = SymmetricKey(data: Data(repeating: 7, count: 32))
  private let recipients = [COSERecipient(headers: try! COSEHeaders(), ciphertext: Data())]

  private func mac0(_ algorithm: COSEAlgorithm = .hmacSHA256Truncated64) throws -> COSEMac0 {
    try COSEMac0.authenticate(payload: payload, algorithm: algorithm, using: raw)
  }

  private func mac(_ algorithm: COSEAlgorithm = .hmacSHA256Truncated64) throws -> COSEMac {
    try COSEMac.authenticate(payload: payload, algorithm: algorithm, recipients: recipients, using: raw)
  }

  @Test func aBareKeyRefusesTheTruncatedTagByDefault() throws {
    #expect(try mac0().authenticationTag.count == 8)
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try mac0().verify(using: raw) }
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try mac().verify(using: raw) }
  }

  @Test func theAlgorithmIsRefusedBeforeTheTagIsChecked() throws {
    let message = try mac0()
    let forged = COSEMac0(headers: message.headers, payload: payload, authenticationTag: Data(count: 8))
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try forged.verify(using: raw) }
  }

  @Test func listingTheAlgorithmAcceptsIt() throws {
    try mac0().verify(using: raw, allowedAlgorithms: [.hmacSHA256Truncated64])
    try mac().verify(using: raw, allowedAlgorithms: [.hmacSHA256, .hmacSHA256Truncated64])
  }

  @Test func aKeyWhoseAlgIsTheTruncatedTagAcceptsIt() throws {
    let key = try COSEKey.symmetric(raw, algorithm: .hmacSHA256Truncated64)
    try mac0().verify(using: key.authenticator())
    try mac().verify(using: key.authenticator())
  }

  @Test func aKeyForAnotherOrNoAlgRefusesIt() throws {
    let hmac256 = try COSEKey.symmetric(raw, algorithm: .hmacSHA256)
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try mac0().verify(using: hmac256.authenticator()) }
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try mac().verify(using: hmac256.authenticator()) }
    let unbound = try COSEKey.symmetric(raw)
    #expect(throws: COSEError.unsupportedAlgorithm(.hmacSHA256Truncated64)) { try mac0().verify(using: unbound.authenticator()) }
  }

  @Test func fullLengthTagsStillVerifyByDefault() throws {
    try mac0(.hmacSHA256).verify(using: raw)
    try mac(.hmacSHA256).verify(using: raw)
  }
}
