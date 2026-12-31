import COSE
import CWT
import Crypto
import Foundation
import Testing

@Suite struct CWTTruncatedMACTests {
  @Test func aMACedCWTRefusesTheTruncatedTagByDefault() throws {
    let key = SymmetricKey(data: Data(repeating: 7, count: 32))
    var claims = CWTClaims()
    claims.issuer = "coap://as.example.com"
    let cwt = try CWT.authenticated(.claims(claims), algorithm: .hmacSHA256Truncated64, using: key)
    #expect(throws: CWTError.cose(.unsupportedAlgorithm(.hmacSHA256Truncated64))) {
      try cwt.verifiedContent(using: .authentication(key))
    }
    let optedIn = CWT.VerificationOptions(allowedAlgorithms: [.hmacSHA256Truncated64])
    #expect(try cwt.verifiedContent(using: .authentication(key), options: optedIn) == .claims(claims))
  }
}
