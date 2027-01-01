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
    try ContentEncryption.open(
      headers: headers,
      ciphertext: ciphertext,
      recipients: [],
      context: .encrypt0,
      externalAAD: externalAAD,
      detachedCiphertext: detachedCiphertext,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels,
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

/// COSE_Encrypt (RFC 9052 §5.1), `[protected, unprotected, ciphertext, [+ COSE_recipient]]`.
///
/// ``encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)``
/// and ``decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``
/// take the algorithms of ``COSEEncrypt0`` with direct recipients only (RFC 9053 §6.1.1): the
/// key the sender and the recipient already share is the content key. Key wrap, key agreement
/// and direct key with a KDF are not implemented.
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
    try ContentEncryption.open(
      headers: headers,
      ciphertext: ciphertext,
      recipients: recipients,
      context: .encrypt,
      externalAAD: externalAAD,
      detachedCiphertext: detachedCiphertext,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels,
      key: key
    )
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
}
