import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// COSE_Encrypt0 (RFC 9052 §5.2), `[protected, unprotected, ciphertext]`: content encrypted with a key the recipient already holds.
///
/// ``encrypt(plaintext:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:using:)`` and ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` take A128GCM, A192GCM, A256GCM and ChaCha20/Poly1305.
public struct COSEEncrypt0: Hashable, Sendable {
  /// The CBOR tag of COSE_Encrypt0 (RFC 9052 §2).
  public static let tag: UInt64 = 16

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached ciphertext.
  public let ciphertext: Data?

  /// A message from its parts, as they are.
  ///
  /// - Parameters:
  ///   - headers: The protected and unprotected headers.
  ///   - ciphertext: The ciphertext, or `nil` for a detached ciphertext.
  public init(headers: COSEHeaders, ciphertext: Data?) {
    self.headers = headers
    self.ciphertext = ciphertext
  }

  /// Reads the array, with or without tag 16.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - options: The options that bound the decoding of the protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Encrypt0", counts: 3...3)
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The CBOR encoding of the message.
  ///   - options: The options that bound the decoding of `data` and of the protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 16.
  /// - Returns: The message as a CBOR value.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(headers.cborValues + [COSEParsing.optional(ciphertext)], tag: Self.tag, tagged: tagged)
  }

  /// The message encoded as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 16.
  /// - Returns: The encoded message.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Enc_structure` bytes that an AEAD algorithm takes as additional authenticated data.
  ///
  /// - Parameter externalAAD: The externally supplied data the structure carries; empty by default.
  /// - Returns: The encoded `Enc_structure`.
  public func additionalAuthenticatedData(externalAAD: Data = Data()) -> Data {
    COSEStructure.encryption(context: .encrypt0, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
  }

  /// The plaintext, once the tag has verified under `key` (RFC 9052 §5.3).
  ///
  /// `alg` must be A128GCM, A192GCM, A256GCM or ChaCha20/Poly1305. RFC 9052 §8.3 allows only AEAD algorithms for content, and RFC 9053 erratum 8061 warns that decrypting with one that is not AEAD opens a downgrade attack, so HMAC, `direct`, AES-CCM and the AES-CTR and AES-CBC of RFC 9459 are refused whatever the key. The nonce is the `IV` header, or the `Partial IV` header left-padded with zeros and XORed with the key's ``COSEContentKey/baseIV`` (RFC 9052 §3.1). The call decrypts the ciphertext once and returns no plaintext on any failure.
  ///
  /// - Parameters:
  ///   - key: The content key, which gets the message's `alg`.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedCiphertext: The ciphertext when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the key is used.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Returns: The plaintext.
  /// - Throws: In this order: ``COSEError/criticalHeaderNotUnderstood(_:)``, where `IV` and `Partial IV` count as understood; ``COSEError/invalidFormat(_:)`` for a missing or unprotected `alg`; ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` outside `allowedAlgorithms` or not one of the four; ``COSEError/invalidFormat(_:)`` for an `IV` that is not 12 bytes, a `Partial IV` longer than 12 bytes, or neither; ``COSEError/invalidKey(_:)`` for a `Partial IV` when the key has no 12-byte Base IV; ``COSEError/invalidFormat(_:)`` for a detached ciphertext and no `detachedCiphertext`, or both; what the key throws, which for the ``COSEKey/contentKey()`` of a key is ``COSEError/invalidKey(_:)`` for a `key_ops` without `decrypt`, ``COSEError/unsupportedAlgorithm(_:)`` for an `alg` other than the key's own and ``COSEError/invalidKey(_:)`` for a key of another length than `alg` needs; and last ``COSEError/decryptionFailed`` when the tag does not verify.
  public func decrypt(
    using key: some COSEContentKey,
    externalAAD: Data = Data(),
    detachedCiphertext: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) -> Data {
    let algorithm = try ContentEncryption.openingAlgorithm(
      headers: headers,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    ).algorithm
    return try ContentEncryption.open(
      headers: headers,
      ciphertext: ciphertext,
      context: .encrypt0,
      externalAAD: externalAAD,
      detachedCiphertext: detachedCiphertext,
      algorithm: algorithm,
      key: key
    )
  }

  /// Encrypts `plaintext` under `algorithm` (RFC 9052 §5.3).
  ///
  /// `alg` is added to the protected header unless it is already there.
  ///
  /// By default the nonce is a fresh random 12-byte `IV` in the unprotected header. A ``COSENonce/iv(_:)`` or ``COSENonce/partialIV(_:)`` puts the duty never to reuse a nonce under a key on the caller: see ``COSENonce``. To send the ciphertext apart from the message, keep ``ciphertext`` and send `COSEEncrypt0(headers: message.headers, ciphertext: nil)`.
  ///
  /// - Parameters:
  ///   - plaintext: The content to encrypt.
  ///   - algorithm: The content encryption algorithm.
  ///   - protected: The message's protected header, before `alg` is added.
  ///   - unprotected: The message's unprotected header, before the nonce is added.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - nonce: Where the nonce comes from.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  ///   - key: The content key, which gets `algorithm`.
  /// - Returns: The encrypted message.
  /// - Throws: In this order: ``COSEError/unsupportedAlgorithm(_:)`` for an `algorithm` other than A128GCM, A192GCM, A256GCM and ChaCha20/Poly1305; ``COSEError/invalidFormat(_:)`` for an `IV` or `Partial IV` in `protected` or `unprotected`, or a `nonce` of the wrong length; ``COSEError/invalidKey(_:)`` for a Partial IV when the key has no 12-byte Base IV; ``COSEError/invalidFormat(_:)`` for an `alg` header that is not `algorithm`, or headers that ``COSEHeaders/init(protected:unprotected:)`` refuses; and what the key throws, for example ``COSEError/invalidKey(_:)`` for a key of another length than `algorithm` needs.
  public static func encrypt(
    plaintext: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    externalAAD: Data = Data(),
    nonce: COSENonce = .random,
    requireProtectedAlgorithm: Bool = true,
    using key: some COSEContentKey
  ) throws(COSEError) -> COSEEncrypt0 {
    let sealed = try ContentEncryption.seal(
      plaintext,
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      externalAAD: externalAAD,
      nonce: nonce,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      context: .encrypt0,
      key: key
    )
    return COSEEncrypt0(headers: sealed.headers, ciphertext: sealed.ciphertext)
  }
}

/// COSE_Encrypt (RFC 9052 §5.1), `[protected, unprotected, ciphertext, [+ COSE_recipient]]`: content encrypted under a content key that each recipient carries (RFC 9052 §8.5).
///
/// ``encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` writes a recipient for each ``COSEKeyDistribution``, and ``decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` recovers the content key from one recipient with a ``COSERecipientKey`` (see ``COSERecipient``). ``encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)`` and ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` take direct recipients only (RFC 9053 §6.1.1): the key the sender and the recipient already share is the content key, and its Base IV serves a Partial IV. All of them take the content algorithms of ``COSEEncrypt0``.
public struct COSEEncrypt: Hashable, Sendable {
  /// The CBOR tag of COSE_Encrypt (RFC 9052 §2).
  public static let tag: UInt64 = 96

  /// The protected and unprotected headers.
  public let headers: COSEHeaders
  /// `nil` for a detached ciphertext.
  public let ciphertext: Data?
  /// The recipients, at least one.
  public let recipients: [COSERecipient]

  /// A message from its parts, as they are.
  ///
  /// - Parameters:
  ///   - headers: The protected and unprotected headers.
  ///   - ciphertext: The ciphertext, or `nil` for a detached ciphertext.
  ///   - recipients: The recipients, at least one.
  /// - Throws: ``COSEError/invalidFormat(_:)`` if `recipients` is empty.
  public init(headers: COSEHeaders, ciphertext: Data?, recipients: [COSERecipient]) throws(COSEError) {
    guard !recipients.isEmpty else { throw .invalidFormat("A COSE_Encrypt needs at least one recipient") }
    self.headers = headers
    self.ciphertext = ciphertext
    self.recipients = recipients
  }

  /// Reads the array, with or without tag 96.
  ///
  /// - Parameters:
  ///   - value: The CBOR value to read.
  ///   - options: The options that bound the decoding of each protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for another tag, the wrong shape or element types, no recipients, or headers that ``COSEHeaders/init(protectedBytes:unprotected:options:)`` refuses.
  public init(_ value: CBORValue, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    let array = try COSEParsing.elements(of: value, tag: Self.tag, name: "COSE_Encrypt", counts: 4...4)
    headers = try COSEHeaders(array, options: options)
    ciphertext = try COSEParsing.optionalBytes(array[2], "The ciphertext")
    recipients = try COSERecipient.list(array[3], options: options)
  }

  /// Decodes `data` and reads it as ``init(_:options:)`` does.
  ///
  /// - Parameters:
  ///   - data: The CBOR encoding of the message.
  ///   - options: The options that bound the decoding of `data` and of each protected header.
  /// - Throws: ``COSEError/invalidFormat(_:)`` for malformed CBOR.
  public init(decoding data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) {
    try self.init(try decodeCBOR(data, options: options), options: options)
  }

  /// The message as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 96.
  /// - Returns: The message as a CBOR value.
  public func cborValue(tagged: Bool = true) -> CBORValue {
    COSEParsing.wrap(
      headers.cborValues + [COSEParsing.optional(ciphertext), .array(recipients.map(\.cborValue))],
      tag: Self.tag,
      tagged: tagged
    )
  }

  /// The message encoded as CBOR.
  ///
  /// - Parameter tagged: Whether to wrap the message in tag 96.
  /// - Returns: The encoded message.
  public func encoded(tagged: Bool = true) -> Data {
    cborValue(tagged: tagged).encoded
  }

  /// The `Enc_structure` bytes that an AEAD algorithm takes as additional authenticated data.
  ///
  /// - Parameter externalAAD: The externally supplied data the structure carries; empty by default.
  /// - Returns: The encoded `Enc_structure`.
  public func additionalAuthenticatedData(externalAAD: Data = Data()) -> Data {
    COSEStructure.encryption(context: .encrypt, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
  }

  /// The plaintext, once the tag has verified under `key`, the key shared with the direct recipients.
  ///
  /// Every recipient must be direct (RFC 9052 §8.5.1, RFC 9053 §6.1.1): `alg` -6, an empty protected header, an empty ciphertext and no recipients of its own. Direct is then the only mode on the message, as RFC 9052 §8.5.1 requires, and `key` is the content key of every recipient, so the call does not choose among them and does not match their `kid`, which is a hint (RFC 9052 §3.1). To find the key, read the recipients' `kid` yourself, for example with ``COSEKeySet/keys(withID:)``, and try each key that matches. Everything else works as in ``COSEEncrypt0/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``.
  ///
  /// - Parameters:
  ///   - key: The content key, which gets the message's `alg`.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedCiphertext: The ciphertext when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether the content `alg` must be in the protected bucket.
  ///   - allowedAlgorithms: When not `nil`, the only content `alg` values accepted; any other throws ``COSEError/unsupportedAlgorithm(_:)`` before the key is used.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles; any other fails.
  /// - Returns: The plaintext.
  /// - Throws: As ``COSEEncrypt0/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` does, and after the checks of the content `alg`: ``COSEError/invalidFormat(_:)`` for a recipient without `alg`, ``COSEError/unsupportedAlgorithm(_:)`` for a recipient `alg` other than direct, and ``COSEError/invalidFormat(_:)`` for a direct recipient that is not shaped as above.
  public func decrypt(
    using key: some COSEContentKey,
    externalAAD: Data = Data(),
    detachedCiphertext: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) -> Data {
    let algorithm = try ContentEncryption.openingAlgorithm(
      headers: headers,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    ).algorithm
    for recipient in recipients { try ContentEncryption.requireDirect(recipient) }
    return try ContentEncryption.open(
      headers: headers,
      ciphertext: ciphertext,
      context: .encrypt,
      externalAAD: externalAAD,
      detachedCiphertext: detachedCiphertext,
      algorithm: algorithm,
      key: key
    )
  }

  /// Decrypts the ciphertext with the content key that `key` recovers from `recipients[index]` (RFC 9052 §5.3, §8.5; RFC 9053 §5, §6).
  ///
  /// Recipient algorithms: direct, direct+HKDF-SHA-256/512, A128KW/A192KW/A256KW, ECDH-ES/SS + HKDF-256/512 and ECDH-ES/SS + A128KW/A192KW/A256KW on P-256, P-384, P-521 and X25519. The content `alg` must be one of the AEAD algorithms of ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, whatever the recipient (RFC 9053 erratum 8061), and it is checked before any recipient is read.
  ///
  /// Only `recipients[index]` is read, whatever the others hold, except that direct is then the only mode on the message, and a direct+HKDF or direct ECDH recipient the only recipient (RFC 9052 §8.5.1, §8.5.4). The own recipients of a key wrap or ECDH + key wrap recipient are ignored (RFC 9052 §8.5.2), and those of any other are refused. `kid` is a hint and is not matched: choose the index yourself, for example
  ///
  /// ```swift
  /// for index in message.recipients.indices where message.recipients[index].headers.keyID == myKeyID {
  ///   if let plaintext = try? message.decrypt(recipientAt: index, using: myKey) { return plaintext }
  /// }
  /// ```
  ///
  /// That loop is safe because every failure that depends on a secret is ``COSEError/decryptionFailed``, and every other error depends on public input only. Do not tell anyone which index succeeded. A key recovered from a recipient has no Base IV, so a `Partial IV` needs the key of ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` instead.
  ///
  /// - Parameters:
  ///   - index: The recipient to read.
  ///   - key: The recipient's key: for direct the content key, for direct+HKDF the shared secret, for key wrap the key-encryption key, for ECDH the recipient's private key.
  ///   - senderKey: The sender's static public key, which you trust, for ECDH-SS. It is never taken from the `static key` header; to find it by the `static key id` header, use ``COSEKeySet/keys(withID:)``. When it is given, the recipient `alg` must be ECDH-SS, so a recipient anyone could write cannot stand in for the authenticated sender.
  ///   - kdfContext: The COSE_KDF_Context fields the application defines.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - detachedCiphertext: The ciphertext when the message does not carry it.
  ///   - requireProtectedAlgorithm: Whether the content `alg` must be in the protected bucket. The recipient `alg` is read from either.
  ///   - allowedAlgorithms: When not `nil`, both the content `alg` and the recipient `alg` must be in it, direct (-6) included: `[.a256GCM]` refuses a direct recipient, and `[.a256GCM, .direct]` takes it. ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` does not check the recipient `alg` against it, so add ``COSEAlgorithm/direct`` when you move a call from there.
  ///   - understoodCriticalLabels: The `crit` labels the caller handles, in the content headers and in the recipient's. The recipient's `crit` may also list the salt, PartyU and PartyV labels of direct+HKDF and ECDH, and the `ephemeral key` of ECDH.
  /// - Returns: The plaintext, once the content key has verified the tag.
  /// - Throws: In this order: ``COSEError/criticalHeaderNotUnderstood(_:)`` for the content `crit`, where `IV` and `Partial IV` count as understood; ``COSEError/invalidFormat(_:)`` for a missing or unprotected content `alg`; ``COSEError/unsupportedAlgorithm(_:)`` for a content `alg` outside `allowedAlgorithms` or not one of the four; ``COSEError/invalidFormat(_:)`` for no recipient at `index`; ``COSEError/criticalHeaderNotUnderstood(_:)`` for the recipient's `crit`; ``COSEError/invalidFormat(_:)`` for a recipient without `alg`; ``COSEError/unsupportedAlgorithm(_:)`` for a recipient `alg` that is none of the above, is outside `allowedAlgorithms`, or is not ECDH-SS when `senderKey` is given; ``COSEError/invalidFormat(_:)`` for a recipient whose protected header, ciphertext or own recipients its algorithm refuses, a direct recipient beside one that is not direct, a direct+HKDF or direct ECDH recipient that is not the only one, a salt, PartyU or PartyV header of the wrong type or that differs from `kdfContext`, no salt and no PartyU nonce for direct+HKDF or ECDH-SS + HKDF (RFC 9053 §6.1.2, §6.3.1; an empty one counts as none), or an ECDH-ES recipient without a COSE_Key as its `ephemeral key`; ``COSEError/invalidKey(_:)`` for ECDH-SS without `senderKey`, or a peer key with `d` or `key_ops`; ``COSEError/unsupportedAlgorithm(_:)`` for a peer `alg` other than the recipient's; ``COSEError/invalidKey(_:)`` for a peer point its curve refuses; the errors of the IV and the detached ciphertext that ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` throws, with ``COSEError/invalidKey(_:)`` for any `Partial IV`; what the key throws; ``COSEError/invalidKey(_:)`` for a key-encryption key of the wrong length, an empty direct+HKDF secret, a shared secret that is all zeros or of the wrong length, or a direct key of another length than the content `alg` needs; and last ``COSEError/decryptionFailed`` for a key that does not unwrap and for a tag that does not verify. The key is not asked before the IV and the ciphertext have passed their checks.
  public func decrypt(
    recipientAt index: Int,
    using key: some COSERecipientKey,
    senderKey: COSEKey? = nil,
    kdfContext: COSEKDFContext = COSEKDFContext(),
    externalAAD: Data = Data(),
    detachedCiphertext: Data? = nil,
    requireProtectedAlgorithm: Bool = true,
    allowedAlgorithms: Set<COSEAlgorithm>? = nil,
    understoodCriticalLabels: Set<COSELabel> = []
  ) throws(COSEError) -> Data {
    try ContentEncryption.open(
      headers: headers,
      ciphertext: ciphertext,
      context: .encrypt,
      externalAAD: externalAAD,
      detachedCiphertext: detachedCiphertext,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    ) { algorithm, keyLength throws(COSEError) in
      let reading = try RecipientReading(
        recipients,
        at: index,
        layerAlgorithm: algorithm,
        keyLength: keyLength,
        inMAC: false,
        senderKey: senderKey,
        kdfContext: kdfContext,
        allowedAlgorithms: allowedAlgorithms,
        understoodCriticalLabels: understoodCriticalLabels
      )
      // A recovered key has no Base IV, so the Partial IV is refused before its length is judged.
      if headers.iv == nil, headers.partialIV != nil {
        throw .invalidKey("A Partial IV needs a key with a Base IV of \(ContentEncryption.nonceLength) bytes")
      }
      return RecipientContentKey(reading: reading, key: key)
    }
  }

  /// Encrypts `plaintext` under `algorithm` with the key the sender and the recipient already share, and writes one direct recipient, `[h'', {1: -6, 4: keyID}, h'']` (RFC 9052 §8.5.1).
  ///
  /// The headers and `nonce` work as in ``COSEEncrypt0/encrypt(plaintext:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:using:)``, which also says how to detach the ciphertext.
  ///
  /// - Parameters:
  ///   - plaintext: The content to encrypt.
  ///   - algorithm: The content encryption algorithm.
  ///   - protected: The message's protected header, before `alg` is added.
  ///   - unprotected: The message's unprotected header, before the nonce is added.
  ///   - keyID: The recipient's `kid`, written only when given.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - nonce: Where the nonce comes from.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  ///   - key: The key the sender and the recipient already share, which gets `algorithm`.
  /// - Returns: The encrypted message.
  /// - Throws: As ``COSEEncrypt0/encrypt(plaintext:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:using:)`` does.
  public static func encrypt(
    plaintext: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    keyID: Data? = nil,
    externalAAD: Data = Data(),
    nonce: COSENonce = .random,
    requireProtectedAlgorithm: Bool = true,
    using key: some COSEContentKey
  ) throws(COSEError) -> COSEEncrypt {
    let sealed = try ContentEncryption.seal(
      plaintext,
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      externalAAD: externalAAD,
      nonce: nonce,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      context: .encrypt,
      key: key
    )
    var recipient = CBORMap()
    try recipient.add(COSELabel.algorithm.cborValue, COSEAlgorithm.direct.cborValue)
    if let keyID { try recipient.add(COSELabel.keyID.cborValue, .bytes(keyID)) }
    return try COSEEncrypt(
      headers: sealed.headers,
      ciphertext: sealed.ciphertext,
      recipients: [COSERecipient(headers: COSEHeaders(unprotected: recipient), ciphertext: Data())]
    )
  }

  /// Encrypts `plaintext` under `algorithm` for `recipients`, written in their order (RFC 9052 §5.3, §8.5).
  ///
  /// A direct, direct+HKDF or direct ECDH recipient must be the only one, and gives the content key; otherwise a fresh random content key is wrapped for each recipient. The headers and `nonce` work as in ``encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)``, except that ``COSENonce/partialIV(_:)`` is refused: a key made for the recipients has no Base IV.
  ///
  /// With more than one recipient, a recipient cannot tell that the others read what it reads: AES-GCM and ChaCha20/Poly1305 do not commit to the key, so a sender that wraps another content key for each recipient can show each another plaintext. Sign the content when every recipient must see the same.
  ///
  /// - Parameters:
  ///   - plaintext: The content to encrypt.
  ///   - algorithm: The content algorithm: A128GCM, A192GCM, A256GCM or ChaCha20/Poly1305.
  ///   - protected: The message's protected header; `alg` is added to it unless a header already has it.
  ///   - unprotected: The message's unprotected header.
  ///   - recipients: One ``COSEKeyDistribution`` for each recipient, written in this order.
  ///   - externalAAD: The externally supplied data the tag covers; empty by default.
  ///   - nonce: Where the nonce comes from; ``COSENonce/random`` by default.
  ///   - requireProtectedAlgorithm: Whether an `alg` in `unprotected` is refused.
  /// - Returns: The encrypted message.
  /// - Throws: In this order: ``COSEError/unsupportedAlgorithm(_:)`` for an `algorithm` other than A128GCM, A192GCM, A256GCM and ChaCha20/Poly1305; ``COSEError/invalidKey(_:)`` for a ``COSENonce/partialIV(_:)``; what ``encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)`` throws for the headers and `nonce`; ``COSEError/invalidFormat(_:)`` for no recipients, or a direct, direct+HKDF or direct ECDH recipient beside another; for each recipient, ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm that is not of its family, ``COSEError/invalidFormat(_:)`` for an `ephemeral key` (-1), which only the library writes, a salt, PartyU or PartyV header of the wrong type or that differs from the recipient's `kdfContext`, an empty salt, or an `alg` or `kid` header that clashes with the one the library writes, and ``COSEError/invalidKey(_:)`` for a `static key` (-2) with `d`, or a `senderKey` with ECDH-ES or none with ECDH-SS; then for each ECDH recipient ``COSEError/invalidKey(_:)`` for a recipient key with `d` or `key_ops` or a point its curve refuses, and ``COSEError/unsupportedAlgorithm(_:)`` for one whose `alg` is not the recipient's; then for each recipient what its keys throw, and ``COSEError/invalidKey(_:)`` for a key-encryption key of the wrong length, an empty direct+HKDF secret, or a shared secret that is all zeros or of the wrong length; and last what the content key throws, for example ``COSEError/invalidKey(_:)`` for a direct key of another length than `algorithm` needs. No key is asked before every recipient's headers and ECDH recipient key have passed.
  public static func encrypt(
    plaintext: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    recipients: [COSEKeyDistribution],
    externalAAD: Data = Data(),
    nonce: COSENonce = .random,
    requireProtectedAlgorithm: Bool = true
  ) throws(COSEError) -> COSEEncrypt {
    try encrypt(
      plaintext: plaintext,
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      recipients: recipients,
      externalAAD: externalAAD,
      nonce: nonce,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      randomness: RecipientRandomness()
    )
  }

  /// ``encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` with the random values that `randomness` fixes.
  static func encrypt(
    plaintext: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap = CBORMap(),
    unprotected: CBORMap = CBORMap(),
    recipients: [COSEKeyDistribution],
    externalAAD: Data = Data(),
    nonce: COSENonce = .random,
    requireProtectedAlgorithm: Bool = true,
    randomness: RecipientRandomness
  ) throws(COSEError) -> COSEEncrypt {
    guard let keyLength = algorithm.contentKeyLength else { throw .unsupportedAlgorithm(algorithm) }
    if case .partialIV = nonce {
      throw .invalidKey("A Partial IV needs a key with a Base IV of \(ContentEncryption.nonceLength) bytes")
    }
    // The content headers are public data, so they are checked before any recipient key is asked.
    let (headers, nonceBytes) = try ContentEncryption.sealingHeaders(
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      nonce: nonce,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      baseIV: nil
    )
    let sent = try RecipientWriting.seal(recipients, layerAlgorithm: algorithm, keyLength: keyLength, operation: .encrypt, randomness: randomness)
    let aad = COSEStructure.encryption(context: .encrypt, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
    let ciphertext = try sent.key.encryptContent(plaintext, algorithm: algorithm, nonce: nonceBytes, additionalAuthenticatedData: aad)
    return try COSEEncrypt(headers: headers, ciphertext: ciphertext, recipients: sent.recipients)
  }
}
