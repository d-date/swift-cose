import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The families of the recipient algorithms this package reads (RFC 9053 §5, §6).
enum RecipientFamily: Hashable {
  /// direct (-6): the shared key is the content or MAC key (RFC 9053 §6.1.1).
  case direct
  /// direct+HKDF (-10, -11): HKDF derives the key from a shared secret (RFC 9053 §6.1.2).
  case keyDerivation
  /// A128KW, A192KW and A256KW (-3 to -5): the key is wrapped under a shared KEK (RFC 9053 §6.2.1).
  case keyWrap
  /// ECDH-ES or ECDH-SS (-25 to -34): HKDF over the shared secret derives the key, or with `keyWrap` the KEK that wraps it (RFC 9053 §6.3.1, §6.4.1).
  case keyAgreement(isStatic: Bool, keyWrap: COSEAlgorithm?)

  /// ECDH-SS, whose peer is the sender's static key.
  var isStatic: Bool {
    guard case .keyAgreement(let isStatic, _) = self else { return false }
    return isStatic
  }

  /// ECDH-ES, whose peer is a fresh ephemeral key that anyone can make.
  var isEphemeral: Bool {
    guard case .keyAgreement(let isStatic, _) = self else { return false }
    return !isStatic
  }

  /// Whether the recipient's headers feed COSE_KDF_Context and HKDF.
  var readsKDFHeaders: Bool {
    switch self {
    case .keyDerivation, .keyAgreement: true
    case .direct, .keyWrap: false
    }
  }

  /// RFC 9053 §6.1.2 and §6.3.1: direct+HKDF and ECDH-SS + HKDF need a salt or a PartyU nonce.
  ///
  /// ECDH-SS + key wrap does not, since its content key is fresh for every message.
  var needsSaltOrNonce: Bool {
    switch self {
    case .keyDerivation, .keyAgreement(true, nil): true
    default: false
    }
  }

  /// Whether the recipient wraps a content or MAC key that is fresh for the message and that every recipient carries.
  ///
  /// The other families give the key, so their recipient is the only one (RFC 9052 §8.5.1, §8.5.4).
  var wrapsKey: Bool {
    switch self {
    case .keyWrap, .keyAgreement(_, _?): true
    case .direct, .keyDerivation, .keyAgreement(_, nil): false
    }
  }

  /// Checks whether a sender's `method` is of this family.
  ///
  /// - Returns: `true` when it is.
  func takes(_ method: COSEKeyDistribution.Method) -> Bool {
    switch (self, method) {
    case (.direct, .direct), (.keyDerivation, .keyDerivation), (.keyWrap, .keyWrap), (.keyAgreement, .keyAgreement): true
    default: false
    }
  }

  /// The labels the family reads, which its recipient's `crit` may list.
  var understoodLabels: Set<COSELabel> {
    let kdf: Set<COSELabel> = [.salt, .partyUIdentity, .partyUNonce, .partyUOther, .partyVIdentity, .partyVNonce, .partyVOther]
    switch self {
    case .direct, .keyWrap: return []
    case .keyDerivation: return kdf
    case .keyAgreement: return kdf.union([.ephemeralKey])
    }
  }
}

extension COSEAlgorithm {
  /// The family of direct and of the 15 recipient algorithms of RFC 9053 §6; `nil` for every other algorithm, such as HKDF-AES (-12, -13), RSA-OAEP or a content algorithm.
  var recipientFamily: RecipientFamily? {
    switch self {
    case .direct: .direct
    case .directHKDFSHA256, .directHKDFSHA512: .keyDerivation
    case .a128KW, .a192KW, .a256KW: .keyWrap
    case .ecdhESHKDF256, .ecdhESHKDF512: .keyAgreement(isStatic: false, keyWrap: nil)
    case .ecdhSSHKDF256, .ecdhSSHKDF512: .keyAgreement(isStatic: true, keyWrap: nil)
    case .ecdhESA128KW: .keyAgreement(isStatic: false, keyWrap: .a128KW)
    case .ecdhESA192KW: .keyAgreement(isStatic: false, keyWrap: .a192KW)
    case .ecdhESA256KW: .keyAgreement(isStatic: false, keyWrap: .a256KW)
    case .ecdhSSA128KW: .keyAgreement(isStatic: true, keyWrap: .a128KW)
    case .ecdhSSA192KW: .keyAgreement(isStatic: true, keyWrap: .a192KW)
    case .ecdhSSA256KW: .keyAgreement(isStatic: true, keyWrap: .a256KW)
    default: nil
    }
  }

  /// The MAC key length in bytes of an HMAC that a recipient carries: the hash output, which a derived key must match (RFC 9053 §3.1); `nil` for every other algorithm.
  var macKeyLength: Int? {
    switch self {
    case .hmacSHA256Truncated64, .hmacSHA256: 32
    case .hmacSHA384: 48
    case .hmacSHA512: 64
    default: nil
    }
  }

  /// The key-encryption key length in bytes of A128KW, A192KW and A256KW (RFC 9053 §6.2.1); `nil` for every other algorithm.
  var keyWrapLength: Int? {
    switch self {
    case .a128KW: 16
    case .a192KW: 24
    case .a256KW: 32
    default: nil
    }
  }
}

/// One recipient of a COSE_Encrypt or COSE_Mac as ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` read it: every check that public data decides is done, and the key has not been asked.
struct RecipientReading {
  let recipient: COSERecipient
  let algorithm: COSEAlgorithm
  let family: RecipientFamily
  /// The `alg` of the layer the recovered key serves, the content or MAC `alg`, and its key length in bytes.
  let layerAlgorithm: COSEAlgorithm
  let keyLength: Int
  /// The salt and the COSE_KDF_Context fields, headers and `kdfContext` merged; for the families that read them.
  let salt: Data?
  let parties: COSEKDFContext
  /// The checked peer key of ECDH: the ephemeral key, or the sender's static key.
  let peer: COSEKey?

  /// Reads `recipients[index]` for a layer under `layerAlgorithm`, whose key is `keyLength` bytes, in a COSE_Mac when `inMAC` is set.
  init(
    _ recipients: [COSERecipient],
    at index: Int,
    layerAlgorithm: COSEAlgorithm,
    keyLength: Int,
    inMAC: Bool,
    senderKey: COSEKey?,
    kdfContext: COSEKDFContext,
    allowedAlgorithms: Set<COSEAlgorithm>?,
    understoodCriticalLabels: Set<COSELabel>
  ) throws(COSEError) {
    guard recipients.indices.contains(index) else { throw .invalidFormat("There is no recipient at index \(index)") }
    let recipient = recipients[index]
    let headers = recipient.headers
    let named = (try? headers.algorithm(requireProtected: false))?.recipientFamily
    try headers.requireUnderstood(understoodCriticalLabels.union(named?.understoodLabels ?? []))

    let algorithm = try headers.algorithm(requireProtected: false)
    // One of the families, allowed, ECDH-SS when the caller trusts a sender key, and in a
    // COSE_Mac no ECDH-ES unless named: anyone with the recipient's public key can derive its MAC
    // key.
    guard let family = algorithm.recipientFamily,
      allowedAlgorithms?.contains(algorithm) ?? true,
      senderKey == nil || family.isStatic,
      !(inMAC && allowedAlgorithms == nil && family.isEphemeral)
    else { throw .unsupportedAlgorithm(algorithm) }

    try Self.requireShape(recipient, algorithm: algorithm, family: family, among: recipients, keyLength: keyLength)
    var salt: Data?
    var parties = COSEKDFContext()
    if family.readsKDFHeaders {
      salt = try Self.bytes(headers, .salt)
      parties = try Self.parties(headers, kdfContext)
      if family.needsSaltOrNonce, salt?.isEmpty != false, !Self.isNonEmptyNonce(parties.partyUNonce) {
        throw .invalidFormat("\(algorithm) needs a salt or a PartyU nonce")
      }
    }
    var peer: COSEKey?
    if case .keyAgreement(let isStatic, _) = family {
      var ephemeral: COSEKey?
      if !isStatic {
        guard let value = headers[.ephemeralKey] else { throw .invalidFormat("\(algorithm) needs an ephemeral key") }
        ephemeral = try COSEKey(value)
      }
      guard let key = senderKey ?? ephemeral else { throw .invalidKey("\(algorithm) needs the sender's static key as senderKey") }
      peer = try RecipientKeyAgreement.validatedPeer(key, algorithm: algorithm)
    }
    self.recipient = recipient
    self.algorithm = algorithm
    self.family = family
    self.layerAlgorithm = layerAlgorithm
    self.keyLength = keyLength
    self.salt = salt
    self.parties = parties
    self.peer = peer
  }

  /// Recovers the content or MAC key: asks `key` for what the family needs and runs the family.
  ///
  /// - Returns: The content or MAC key.
  /// - Throws: `failure` when a wrapped key does not unwrap.
  func recoveredKey(using key: some COSERecipientKey, operation: COSEKeyOperation, failure: COSEError) throws(COSEError) -> SymmetricKey {
    let wrapped = recipient.ciphertext ?? Data()
    switch family {
    case .direct:
      return try key.symmetricSecret(for: layerAlgorithm, operation: operation)
    case .keyDerivation:
      return try derivedKey(from: key.symmetricSecret(for: algorithm, operation: .deriveKey), for: layerAlgorithm, length: keyLength)
    case .keyWrap:
      let kek = try key.symmetricSecret(for: algorithm, operation: .unwrapKey)
      return try RecipientKeyWrap.unwrap(wrapped, algorithm: algorithm, kek: kek, failure: failure)
    case .keyAgreement(_, let keyWrap):
      // init sets peer for every key agreement recipient.
      let secret = try RecipientKeyAgreement.sharedSecret(of: key, with: peer!, algorithm: algorithm)
      guard let keyWrap, let kekLength = keyWrap.keyWrapLength else {
        return try derivedKey(from: secret, for: layerAlgorithm, length: keyLength)
      }
      let kek = try derivedKey(from: secret, for: keyWrap, length: kekLength)
      return try RecipientKeyWrap.unwrap(wrapped, algorithm: keyWrap, kek: kek, failure: failure)
    }
  }

  /// Derives `length` bytes of HKDF over `secret` for the layer whose `alg` is `layer`, the AlgorithmID of COSE_KDF_Context (RFC 9053 §5.2): the content or MAC `alg` for a direct family, the key wrap `alg` for ECDH + key wrap.
  ///
  /// - Returns: The derived key.
  private func derivedKey(from secret: SymmetricKey, for layer: COSEAlgorithm, length: Int) throws(COSEError) -> SymmetricKey {
    try RecipientKDF.deriveKey(
      from: secret,
      algorithm: algorithm,
      algorithmID: layer,
      keyDataLength: 8 * length,
      protectedBytes: recipient.headers.signedProtectedBytes,
      salt: salt,
      parties: parties
    )
  }

  /// The shape of the family (RFC 9052 §8.5, RFC 9053 §6).
  private static func requireShape(
    _ recipient: COSERecipient,
    algorithm: COSEAlgorithm,
    family: RecipientFamily,
    among recipients: [COSERecipient],
    keyLength: Int
  ) throws(COSEError) {
    switch family {
    case .direct:
      // RFC 9052 §8.5.1: direct is then the only mode. The recipients not chosen are not read
      // otherwise.
      try ContentEncryption.requireDirect(recipient)
      guard recipients.allSatisfy({ (try? $0.headers.algorithm(requireProtected: false)) == .direct }) else {
        throw .invalidFormat("Every recipient is direct when one is")
      }
    case .keyDerivation, .keyAgreement(_, nil):
      guard recipient.ciphertext?.isEmpty == true, recipient.recipients == nil else {
        throw .invalidFormat("A recipient of \(algorithm) has an empty ciphertext and no recipients")
      }
      guard recipients.count == 1 else { throw .invalidFormat("A recipient of \(algorithm) is the only recipient") }
    case .keyWrap, .keyAgreement:
      // Its own recipients, another way to the KEK, are ignored (RFC 9052 §8.5.2).
      if family == .keyWrap, !recipient.headers.protectedBytes.isEmpty {
        throw .invalidFormat("A key wrap recipient has an empty protected header")
      }
      guard recipient.ciphertext?.count == keyLength + 8 else {
        throw .invalidFormat("A recipient of \(algorithm) wraps a key of \(keyLength) bytes in \(keyLength + 8)")
      }
    }
  }

  /// Reads the byte string under `label` in either bucket.
  ///
  /// - Returns: The byte string; `nil` when absent.
  static func bytes(_ headers: COSEHeaders, _ label: COSELabel) throws(COSEError) -> Data? {
    guard let value = headers[label] else { return nil }
    guard let bytes = value.bytesValue else { throw .invalidFormat("Header \(label) must be a byte string") }
    return bytes
  }

  /// Checks a PartyU or PartyV nonce: a byte string or an integer (RFC 9053 Table 10).
  ///
  /// - Returns: The nonce.
  private static func nonce(_ value: CBORValue?, _ name: String) throws(COSEError) -> CBORValue? {
    switch value {
    case nil, .bytes?, .unsigned?, .negative?: return value
    default: throw .invalidFormat("\(name) must be a byte string or an integer")
    }
  }

  /// Checks whether a PartyU nonce counts for the MUST of RFC 9053 §6.1.2 and §6.3.1: an integer, or a byte string of at least one byte.
  ///
  /// An empty one derives the same key as none.
  ///
  /// - Returns: `true` when it counts.
  static func isNonEmptyNonce(_ value: CBORValue?) -> Bool {
    switch value {
    case .bytes(let bytes)?: !bytes.isEmpty
    case .unsigned?, .negative?: true
    default: false
    }
  }

  /// Merges the COSE_KDF_Context fields of the headers, in either bucket, with those of `context`.
  ///
  /// A field that both give must be equal; one that neither gives stays `nil`.
  ///
  /// - Returns: The fields of both together.
  static func parties(_ headers: COSEHeaders, _ context: COSEKDFContext) throws(COSEError) -> COSEKDFContext {
    func agreed<Value: Equatable>(_ label: COSELabel, _ found: Value?, _ given: Value?) throws(COSEError) -> Value? {
      if let found, let given, found != given { throw .invalidFormat("Header \(label) does not match kdfContext") }
      return found ?? given
    }
    return try COSEKDFContext(
      partyUIdentity: agreed(.partyUIdentity, bytes(headers, .partyUIdentity), context.partyUIdentity),
      partyUNonce: agreed(.partyUNonce, nonce(headers[.partyUNonce], "Header -22"), nonce(context.partyUNonce, "kdfContext.partyUNonce")),
      partyUOther: agreed(.partyUOther, bytes(headers, .partyUOther), context.partyUOther),
      partyVIdentity: agreed(.partyVIdentity, bytes(headers, .partyVIdentity), context.partyVIdentity),
      partyVNonce: agreed(.partyVNonce, nonce(headers[.partyVNonce], "Header -25"), nonce(context.partyVNonce, "kdfContext.partyVNonce")),
      partyVOther: agreed(.partyVOther, bytes(headers, .partyVOther), context.partyVOther),
      suppPubOther: context.suppPubOther,
      suppPrivInfo: context.suppPrivInfo
    )
  }
}

/// The content key that a recipient carries, as ``ContentEncryption/open(headers:ciphertext:context:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:recipientStage:)`` takes it: it has no Base IV, and it is recovered from ``key`` only when that function decrypts, once the nonce and the ciphertext have passed their checks.
struct RecipientContentKey<Key: COSERecipientKey>: COSEContentKey {
  let reading: RecipientReading
  let key: Key

  /// Never called: ``ContentEncryption/open(headers:ciphertext:context:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:recipientStage:)`` only decrypts, and a sender holds its content key itself.
  func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    throw .unsupportedAlgorithm(algorithm)
  }

  func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    try reading.recoveredKey(using: key, operation: .decrypt, failure: .decryptionFailed)
      .decryptContent(ciphertext, algorithm: algorithm, nonce: nonce, additionalAuthenticatedData: additionalAuthenticatedData)
  }
}

/// The random values a sender draws.
///
/// Only tests fix them, through `@testable import COSE`.
struct RecipientRandomness: Sendable {
  /// The content or MAC key that the recipients wrap; `nil` draws a fresh one for the message.
  var contentKey: SymmetricKey?
  /// The secret scalar of the ephemeral key of ECDH-ES, one for every recipient of the message; `nil` draws a fresh key for each.
  var ephemeralScalar: Data?
  /// The salt of a recipient that needs one and has neither a salt nor a PartyU nonce; `nil` draws a fresh one as long as the hash output, and an empty one writes none.
  var salt: Data?
}

/// One recipient that ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` or ``COSEMac/authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` writes, once every check of its headers is done; no key has been asked.
struct RecipientWriting {
  let distribution: COSEKeyDistribution
  let family: RecipientFamily
  /// The COSE_KDF_Context fields of the caller's headers and `kdfContext` together, as the receiver merges them; for the families that read them.
  let parties: COSEKDFContext
  /// Whether the recipient needs a salt and the caller gave neither a salt nor a PartyU nonce.
  let needsSalt: Bool

  /// Checks `distribution`: an algorithm of its family, no `ephemeral key` of the caller's, the salt, PartyU and PartyV headers as the receiver reads them and no empty salt, no header of the caller's that clashes with `alg` or `kid`, no `static key` with `d`, and `senderKey` for ECDH-SS only.
  init(_ distribution: COSEKeyDistribution) throws(COSEError) {
    let algorithm = distribution.algorithm
    guard let family = algorithm.recipientFamily, family.takes(distribution.method) else { throw .unsupportedAlgorithm(algorithm) }
    let ephemeralKey = COSELabel.ephemeralKey.cborValue
    guard distribution.protected[ephemeralKey] == nil, distribution.unprotected[ephemeralKey] == nil else {
      throw .invalidFormat("Only the library writes an ephemeral key (-1)")
    }
    let headers = try COSEHeaders(protected: distribution.protected, unprotected: distribution.unprotected)
    var parties = COSEKDFContext()
    var needsSalt = false
    if family.readsKDFHeaders {
      let salt = try RecipientReading.bytes(headers, .salt)
      guard salt?.isEmpty != true else { throw .invalidFormat("The salt (-20) must not be empty") }
      parties = try RecipientReading.parties(headers, distribution.kdfContext)
      // RFC 9053 §6.1.2 and §6.3.1, which §6.4.1 extends to ECDH-SS + key wrap.
      needsSalt = (family == .keyDerivation || family.isStatic) && salt == nil && !RecipientReading.isNonEmptyNonce(parties.partyUNonce)
    }
    self.distribution = distribution
    self.family = family
    self.parties = parties
    self.needsSalt = needsSalt
    // The ephemeral key and the salt that written() adds cannot clash: the caller has neither.
    _ = try self.headers(ephemeralKey: nil, randomness: RecipientRandomness(salt: Data()))
    if case .map(let staticKey)? = headers[.staticKey], staticKey[COSEKey.dLabel.cborValue] != nil {
      throw .invalidKey("The static key (-2) carries a d")
    }
    if case .keyAgreement(_, let senderKey) = distribution.method, (senderKey != nil) != family.isStatic {
      throw .invalidKey(family.isStatic ? "\(algorithm) needs senderKey, the sender's static private key" : "\(algorithm) takes no senderKey: its key is ephemeral")
    }
  }

  /// Checks the recipient key of ECDH as the receiver checks a peer key.
  ///
  /// - Returns: The checked key; `nil` for the other families.
  func validatedPeer() throws(COSEError) -> COSEKey? {
    guard case .keyAgreement(let recipientKey, _) = distribution.method else { return nil }
    return try RecipientKeyAgreement.validatedPeer(recipientKey, algorithm: distribution.algorithm)
  }

  /// Writes the recipients of a new message whose layer is under `layerAlgorithm` with a key of `keyLength` bytes.
  ///
  /// `operation` is `encrypt` or `MAC create`. The headers and the ECDH recipient key of every recipient are checked before any key is asked.
  ///
  /// - Returns: The recipients, and that key: the one a lone direct, direct+HKDF or direct ECDH recipient gives, or else a fresh one that every recipient wraps.
  static func seal(
    _ distributions: [COSEKeyDistribution],
    layerAlgorithm: COSEAlgorithm,
    keyLength: Int,
    operation: COSEKeyOperation,
    randomness: RecipientRandomness
  ) throws(COSEError) -> (key: SymmetricKey, recipients: [COSERecipient]) {
    guard !distributions.isEmpty else { throw .invalidFormat("A message needs at least one recipient") }
    // A recipient that gives the key is the only one (RFC 9052 §8.5.1, §8.5.4).
    if distributions.count > 1, let alone = distributions.first(where: { $0.algorithm.recipientFamily?.wrapsKey == false }) {
      throw .invalidFormat("A recipient of \(alone.algorithm) is the only recipient")
    }
    let writings = try distributions.map(RecipientWriting.init)
    let peers = try writings.map { (writing) throws(COSEError) in try writing.validatedPeer() }
    let contentKey = writings[0].family.wrapsKey ? randomness.contentKey ?? SymmetricKey(size: SymmetricKeySize(bitCount: 8 * keyLength)) : nil
    let written = try zip(writings, peers).map { (writing, peer) throws(COSEError) in
      try writing.written(layerAlgorithm: layerAlgorithm, keyLength: keyLength, operation: operation, contentKey: contentKey, peer: peer, randomness: randomness)
    }
    return (written[0].key, written.map(\.recipient))
  }

  /// Writes the recipient.
  ///
  /// `peer` is what ``validatedPeer()`` returned.
  ///
  /// - Returns: The recipient, and the key it carries: the one a direct family gives, or `contentKey`, which the other families wrap.
  private func written(
    layerAlgorithm: COSEAlgorithm,
    keyLength: Int,
    operation: COSEKeyOperation,
    contentKey: SymmetricKey?,
    peer: COSEKey?,
    randomness: RecipientRandomness
  ) throws(COSEError) -> (key: SymmetricKey, recipient: COSERecipient) {
    let algorithm = distribution.algorithm
    var ephemeralKey: COSEKey?
    var sharedSecret: SymmetricKey?
    if case .keyAgreement(_, let senderKey) = distribution.method {
      // validatedPeer() gives a key agreement recipient its peer.
      let peer = peer!
      if let senderKey {
        sharedSecret = try RecipientKeyAgreement.sharedSecret(of: senderKey, with: peer, algorithm: algorithm)
      } else {
        let ephemeral = try RecipientKeyAgreement.ephemeral(agreeingWith: peer, algorithm: algorithm, scalar: randomness.ephemeralScalar)
        ephemeralKey = ephemeral.publicKey
        sharedSecret = ephemeral.secret
      }
    }
    let headers = try headers(ephemeralKey: ephemeralKey, randomness: randomness)
    /// Derives `length` bytes of HKDF over `secret` for the layer whose `alg` is `layer`, as ``RecipientReading`` derives them.
    ///
    /// - Returns: The derived key.
    func derivedKey(from secret: SymmetricKey, for layer: COSEAlgorithm, length: Int) throws(COSEError) -> SymmetricKey {
      try RecipientKDF.deriveKey(
        from: secret,
        algorithm: algorithm,
        algorithmID: layer,
        keyDataLength: 8 * length,
        protectedBytes: headers.signedProtectedBytes,
        salt: headers[.salt]?.bytesValue,
        parties: parties
      )
    }
    let given: SymmetricKey
    switch (distribution.method, family) {
    case (.direct(let key), _):
      given = try key.symmetricSecret(for: layerAlgorithm, operation: operation)
    case (.keyDerivation(let secret), _):
      given = try derivedKey(from: secret.symmetricSecret(for: algorithm, operation: .deriveKey), for: layerAlgorithm, length: keyLength)
    case (.keyWrap(let key), _):
      // seal draws a content key whenever the recipients wrap one.
      let kek = try key.symmetricSecret(for: algorithm, operation: .wrapKey)
      return (contentKey!, COSERecipient(headers: headers, ciphertext: try RecipientKeyWrap.wrap(contentKey!, algorithm: algorithm, kek: kek)))
    case (.keyAgreement, .keyAgreement(_, let keyWrap?)):
      // The key agreement above sets sharedSecret, and keyWrapLength has every key wrap algorithm.
      let kek = try derivedKey(from: sharedSecret!, for: keyWrap, length: keyWrap.keyWrapLength!)
      return (contentKey!, COSERecipient(headers: headers, ciphertext: try RecipientKeyWrap.wrap(contentKey!, algorithm: keyWrap, kek: kek)))
    case (.keyAgreement, _):
      given = try derivedKey(from: sharedSecret!, for: layerAlgorithm, length: keyLength)
    }
    return (given, COSERecipient(headers: headers, ciphertext: Data()))
  }

  /// Builds the recipient's headers, in the order of the cose-wg vectors.
  ///
  /// The protected header starts with `alg` for direct+HKDF and ECDH, since COSE_KDF_Context covers it, and goes on with the caller's. The unprotected header starts with `alg` for direct and key wrap, whose protected header is empty (RFC 9052 §8.5.1, §8.5.2), or with `ephemeralKey` for ECDH-ES, and goes on with the caller's, a salt as long as the hash output when the recipient needs one, and `kid`.
  ///
  /// - Returns: The headers.
  func headers(ephemeralKey: COSEKey?, randomness: RecipientRandomness) throws(COSEError) -> COSEHeaders {
    let algorithm: CBORMap = [COSELabel.algorithm.cborValue: distribution.algorithm.cborValue]
    var protected = family.readsKDFHeaders ? algorithm : CBORMap()
    var unprotected = family.readsKDFHeaders ? CBORMap() : algorithm
    if let ephemeralKey { try unprotected.add(COSELabel.ephemeralKey.cborValue, ephemeralKey.cborValue) }
    for entry in distribution.protected { try protected.add(entry.key, entry.value) }
    for entry in distribution.unprotected { try unprotected.add(entry.key, entry.value) }
    if needsSalt {
      let length = [COSEAlgorithm.directHKDFSHA512, .ecdhSSHKDF512].contains(distribution.algorithm) ? 64 : 32
      let salt = randomness.salt ?? SymmetricKey(size: SymmetricKeySize(bitCount: 8 * length)).withUnsafeBytes { Data($0) }
      if !salt.isEmpty { try unprotected.add(COSELabel.salt.cborValue, .bytes(salt)) }
    }
    if let keyID = distribution.keyID { try unprotected.add(COSELabel.keyID.cborValue, .bytes(keyID)) }
    return try COSEHeaders(protected: protected, unprotected: unprotected)
  }
}
