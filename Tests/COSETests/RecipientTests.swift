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
