#if canImport(CryptoKit)
  import COSE
  import Crypto
  import Foundation
  import Testing

  @Suite struct SecureEnclaveTests {
    @Test(.enabled(if: SecureEnclave.isAvailable, "The Secure Enclave is unavailable here"))
    func aSecureEnclaveKeySignsES256AndESP256() throws {
      let key = try SecureEnclave.P256.Signing.PrivateKey()
      let payload = Data("This is the content.".utf8)

      let es256 = try COSESign1.sign(payload: payload, using: key)
      #expect(try es256.headers.algorithm() == .es256)
      #expect(es256.signature.count == 64)
      try es256.verify(using: key.publicKey, allowedAlgorithms: [.es256])

      let esp256 = try COSESign1.sign(payload: payload, using: key.declaring(.esp256))
      #expect(try esp256.headers.algorithm() == .esp256)
      try esp256.verify(using: key.publicKey, allowedAlgorithms: [.esp256])

      let other = P256.Signing.PrivateKey().publicKey
      #expect(throws: COSEError.self) { try es256.verify(using: other) }
    }
  }
#endif
