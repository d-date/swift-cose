import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The parts of COSE_KDF_Context (RFC 9053 §5.2) that the application knows without the message.
///
/// AlgorithmID, keyDataLength and SuppPubInfo `protected` come from the message and cannot be set.
///
/// A PartyU or PartyV field comes from the recipient's header (-21 to -26) or from here. When both have it they must be equal, or the call throws ``COSEError/invalidFormat(_:)``: an identity you expect, given here, also checks the one the sender wrote. Neither gives nil. PartyU is the party that makes the message and PartyV the one that reads it, unless the protocol says otherwise. On the sending side these values enter the context but are not written; to carry one in the message, put it in `unprotected` under its label.
public struct COSEKDFContext: Sendable {
  /// PartyU identity, as header -21 carries it.
  public var partyUIdentity: Data?
  /// PartyU nonce: a byte string or an integer (RFC 9053 Table 10), as header -22 carries it; any other value throws ``COSEError/invalidFormat(_:)`` when used.
  public var partyUNonce: CBORValue?
  /// PartyU other, as header -23 carries it.
  public var partyUOther: Data?
  /// PartyV identity, as header -24 carries it.
  public var partyVIdentity: Data?
  /// PartyV nonce: a byte string or an integer, as header -25 carries it; any other value throws ``COSEError/invalidFormat(_:)`` when used.
  public var partyVNonce: CBORValue?
  /// PartyV other, as header -26 carries it.
  public var partyVOther: Data?
  /// SuppPubInfo `other`; left out of the array, not written as nil, when `nil`.
  public var suppPubOther: Data?
  /// SuppPrivInfo; left out of the array when `nil`.
  ///
  /// It goes into the HKDF `info` as plain `Data`, and the library does not hold it as a secret: it is not zeroed. For a secondary shared secret that needs that care, use a direct+HKDF key or an ECDH key instead.
  public var suppPrivInfo: Data?

  /// A context with the fields given; every other field is `nil`.
  ///
  /// - Parameters:
  ///   - partyUIdentity: The PartyU identity, as header -21 carries it.
  ///   - partyUNonce: The PartyU nonce, a byte string or an integer, as header -22 carries it.
  ///   - partyUOther: The PartyU other, as header -23 carries it.
  ///   - partyVIdentity: The PartyV identity, as header -24 carries it.
  ///   - partyVNonce: The PartyV nonce, a byte string or an integer, as header -25 carries it.
  ///   - partyVOther: The PartyV other, as header -26 carries it.
  ///   - suppPubOther: The SuppPubInfo `other`.
  ///   - suppPrivInfo: The SuppPrivInfo.
  public init(
    partyUIdentity: Data? = nil,
    partyUNonce: CBORValue? = nil,
    partyUOther: Data? = nil,
    partyVIdentity: Data? = nil,
    partyVNonce: CBORValue? = nil,
    partyVOther: Data? = nil,
    suppPubOther: Data? = nil,
    suppPrivInfo: Data? = nil
  ) {
    self.partyUIdentity = partyUIdentity
    self.partyUNonce = partyUNonce
    self.partyUOther = partyUOther
    self.partyVIdentity = partyVIdentity
    self.partyVNonce = partyVNonce
    self.partyVOther = partyVOther
    self.suppPubOther = suppPubOther
    self.suppPrivInfo = suppPrivInfo
  }
}

/// How a new COSE_Encrypt or COSE_Mac gets its content key or MAC key to one recipient (RFC 9052 §8.5).
///
/// The factories do not throw; ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` and ``COSEMac/authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` check them.
public struct COSEKeyDistribution: Sendable {
  /// The family of the recipient algorithm and the keys it takes.
  enum Method: Sendable {
    /// direct (-6): the content or MAC key itself.
    case direct(any COSERecipientKey)
    /// direct+HKDF (-10, -11): the HKDF input.
    case keyDerivation(secret: any COSERecipientKey)
    /// A128KW, A192KW or A256KW (-3 to -5): the key-encryption key.
    case keyWrap(key: any COSERecipientKey)
    /// ECDH-ES or ECDH-SS (-25 to -34): the recipient's public key, and for SS the sender's static private key.
    case keyAgreement(recipientKey: COSEKey, senderKey: (any COSERecipientKey)?)
  }

  let algorithm: COSEAlgorithm
  let method: Method
  let keyID: Data?
  let protected: CBORMap
  let unprotected: CBORMap
  let kdfContext: COSEKDFContext

  /// direct (-6): `key` is the content or MAC key.
  ///
  /// Writes `[h'', {1: -6, ? 4: keyID}, h'']`.
  ///
  /// - Parameters:
  ///   - key: The content or MAC key.
  ///   - keyID: The `kid` the recipient carries; none when `nil`.
  /// - Returns: The key distribution of one direct recipient.
  public static func direct(_ key: some COSERecipientKey, keyID: Data? = nil) -> COSEKeyDistribution {
    COSEKeyDistribution(algorithm: .direct, method: .direct(key), keyID: keyID, protected: CBORMap(), unprotected: CBORMap(), kdfContext: COSEKDFContext())
  }
}
