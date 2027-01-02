import CBOR
import Crypto

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Encrypts and decrypts COSE content with an AEAD algorithm (RFC 9052 §5.3, RFC 9053 §4).
///
/// Conform a type from any package, such as a key held in hardware, to plug it in.
///
/// `SymmetricKey` conforms, and ``COSEKey/contentKey()`` returns one bound by the key's `alg`, `key_ops` and Base IV. ``COSEEncrypt0/encrypt(plaintext:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:using:)``, ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)``, ``COSEEncrypt0/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEEncrypt/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` hand a conforming key only A128GCM, A192GCM, A256GCM or ChaCha20/Poly1305, with a 12-byte nonce, and the ciphertext carries the 16-byte tag at its end.
public protocol COSEContentKey: Sendable {
  /// `plaintext` encrypted under `algorithm` and `nonce`, authenticating `additionalAuthenticatedData`, with the tag appended.
  ///
  /// - Parameters:
  ///   - plaintext: The content to encrypt.
  ///   - algorithm: The algorithm to encrypt under.
  ///   - nonce: The nonce to encrypt under.
  ///   - additionalAuthenticatedData: The additional data that the tag authenticates.
  /// - Returns: The ciphertext, with the tag appended.
  /// - Throws: ``COSEError/unsupportedAlgorithm(_:)`` for an algorithm the key cannot use, and ``COSEError/invalidKey(_:)`` for a key that does not fit it.
  func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data
  /// The plaintext of `ciphertext`, whose tag is appended to it.
  ///
  /// - Parameters:
  ///   - ciphertext: The ciphertext to decrypt.
  ///   - algorithm: The algorithm to decrypt under.
  ///   - nonce: The nonce to decrypt under.
  ///   - additionalAuthenticatedData: The additional data that the tag authenticates.
  /// - Returns: The plaintext.
  /// - Throws: As ``encryptContent(_:algorithm:nonce:additionalAuthenticatedData:)`` does, and ``COSEError/decryptionFailed`` when the tag does not verify. On any failure it returns no plaintext.
  func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data
  /// The Base IV of the key's context (RFC 9052 §3.1, §7.1), which a Partial IV is XORed into; `nil` by default.
  var baseIV: Data? { get }
}

extension COSEContentKey {
  /// No Base IV, so a message with a Partial IV does not decrypt under this key.
  public var baseIV: Data? { nil }
}

/// Where ``COSEEncrypt0/encrypt(plaintext:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:using:)`` and ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)`` take the nonce from (RFC 9052 §3.1).
///
/// Keep the default, ``random``. AES-GCM and ChaCha20/Poly1305 lose both confidentiality and integrity when a key encrypts two messages under one nonce (RFC 9053 §4.1.1, §4.3.1): the XOR of the two plaintexts leaks, and tags can be forged. ``iv(_:)`` and ``partialIV(_:)`` are for protocols that fix the nonce, such as a message counter, and for test vectors. With them the caller must make sure that a key never sees the same nonce twice.
///
/// A minor release may add cases.
@nonexhaustive
public enum COSENonce: Hashable, Sendable {
  /// A fresh random 12-byte IV, written to the unprotected `IV` header.
  case random
  /// `iv` as the nonce, written to the unprotected `IV` header.
  ///
  /// It must be 12 bytes.
  case iv(Data)
  /// `partialIV` left-padded with zeros to 12 bytes and XORed with the key's ``COSEContentKey/baseIV``, and written to the unprotected `Partial IV` header.
  ///
  /// It must be at most 12 bytes, and the key needs a 12-byte Base IV.
  case partialIV(Data)
}

/// A128GCM, A192GCM and A256GCM with swift-crypto's `AES.GCM`, and ChaCha20/Poly1305 with `ChaChaPoly`.
///
/// The key must be exactly as long as the algorithm's key: 16, 24 or 32 bytes for AES-GCM and 32 for ChaCha20/Poly1305 (RFC 9053 §4.1, §4.3).
///
/// A 32-byte key takes both A256GCM and ChaCha20/Poly1305. RFC 9053 §6.1.1.1 asks for one algorithm per key, so pin it with `allowedAlgorithms`, or use the ``COSEKey/contentKey()`` of a key whose `alg` names it.
extension SymmetricKey: COSEContentKey {
  private func requireContentKey(for algorithm: COSEAlgorithm, nonce: Data) throws(COSEError) {
    guard let length = algorithm.contentKeyLength else { throw .unsupportedAlgorithm(algorithm) }
    guard bitCount == 8 * length else { throw .invalidKey("\(algorithm) needs a key of \(length) bytes") }
    guard nonce.count == ContentEncryption.nonceLength else {
      throw .invalidFormat("The nonce must be \(ContentEncryption.nonceLength) bytes")
    }
  }

  /// `plaintext` encrypted with AES-GCM or ChaCha20/Poly1305, with the 16-byte tag appended.
  ///
  /// - Parameters:
  ///   - plaintext: The content to encrypt.
  ///   - algorithm: The algorithm, one of A128GCM, A192GCM, A256GCM and ChaCha20/Poly1305.
  ///   - nonce: The 12-byte nonce.
  ///   - additionalAuthenticatedData: The additional data that the tag authenticates.
  /// - Returns: The ciphertext, with the 16-byte tag appended.
  /// - Throws: In this order: ``COSEError/unsupportedAlgorithm(_:)`` for any other algorithm, ``COSEError/invalidKey(_:)`` for a key of another length than the algorithm's, and ``COSEError/invalidFormat(_:)`` for a nonce that is not 12 bytes.
  public func encryptContent(_ plaintext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    try requireContentKey(for: algorithm, nonce: nonce)
    // The boxes' ciphertext is a slice of their combined bytes; copying it starts the result at 0.
    do {
      if algorithm == .chaCha20Poly1305 {
        let box = try ChaChaPoly.seal(plaintext, using: self, nonce: ChaChaPoly.Nonce(data: nonce), authenticating: additionalAuthenticatedData)
        return Data(box.ciphertext) + box.tag
      }
      let box = try AES.GCM.seal(plaintext, using: self, nonce: AES.GCM.Nonce(data: nonce), authenticating: additionalAuthenticatedData)
      return Data(box.ciphertext) + box.tag
    } catch {
      throw .invalidKey("\(algorithm) refused the key or nonce")
    }
  }

  /// The plaintext of `ciphertext`, whose last 16 bytes are the tag.
  ///
  /// - Parameters:
  ///   - ciphertext: The ciphertext to decrypt.
  ///   - algorithm: The algorithm, one of A128GCM, A192GCM, A256GCM and ChaCha20/Poly1305.
  ///   - nonce: The 12-byte nonce.
  ///   - additionalAuthenticatedData: The additional data that the tag authenticates.
  /// - Returns: The plaintext.
  /// - Throws: As ``encryptContent(_:algorithm:nonce:additionalAuthenticatedData:)`` does, and then ``COSEError/decryptionFailed`` for a ciphertext shorter than the tag or a tag that does not verify.
  public func decryptContent(_ ciphertext: Data, algorithm: COSEAlgorithm, nonce: Data, additionalAuthenticatedData: Data) throws(COSEError) -> Data {
    try requireContentKey(for: algorithm, nonce: nonce)
    guard ciphertext.count >= ContentEncryption.tagLength else { throw .decryptionFailed }
    let body = ciphertext.dropLast(ContentEncryption.tagLength)
    let tag = ciphertext.suffix(ContentEncryption.tagLength)
    do {
      if algorithm == .chaCha20Poly1305 {
        let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: body, tag: tag)
        return try ChaChaPoly.open(box, using: self, authenticating: additionalAuthenticatedData)
      }
      let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: body, tag: tag)
      return try AES.GCM.open(box, using: self, authenticating: additionalAuthenticatedData)
    } catch {
      throw .decryptionFailed
    }
  }
}

extension COSEAlgorithm {
  /// The key length in bytes of an AEAD algorithm that ``COSEEncrypt0/encrypt(plaintext:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:using:)``, ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:keyID:externalAAD:nonce:requireProtectedAlgorithm:using:)``, ``COSEEncrypt0/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEEncrypt/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` take; `nil` for every other algorithm, so HMAC, `direct`, AES-CCM and the AES-CTR and AES-CBC of RFC 9459 are refused.
  var contentKeyLength: Int? {
    switch self {
    case .a128GCM: 16
    case .a192GCM: 24
    case .a256GCM, .chaCha20Poly1305: 32
    default: nil
    }
  }
}

/// The steps of RFC 9052 §5.3 that COSE_Encrypt0 and COSE_Encrypt share.
enum ContentEncryption {
  /// The nonce length of every algorithm in ``COSEAlgorithm/contentKeyLength`` (RFC 9053 §4.1, §4.3).
  static let nonceLength = 12
  /// The tag length of every algorithm in ``COSEAlgorithm/contentKeyLength``.
  static let tagLength = 16

  static func seal(
    _ plaintext: Data,
    algorithm: COSEAlgorithm,
    protected: CBORMap,
    unprotected: CBORMap,
    externalAAD: Data,
    nonce: COSENonce,
    requireProtectedAlgorithm: Bool,
    context: COSEStructure.EncryptionContext,
    key: some COSEContentKey
  ) throws(COSEError) -> (headers: COSEHeaders, ciphertext: Data) {
    guard algorithm.contentKeyLength != nil else { throw .unsupportedAlgorithm(algorithm) }
    // Only a Partial IV needs the Base IV, so the key is not asked for it otherwise.
    let baseIV: Data? = if case .partialIV = nonce { key.baseIV } else { nil }
    let (headers, nonceBytes) = try sealingHeaders(
      algorithm: algorithm,
      protected: protected,
      unprotected: unprotected,
      nonce: nonce,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      baseIV: baseIV
    )
    let aad = COSEStructure.encryption(context: context, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
    return (headers, try key.encryptContent(plaintext, algorithm: algorithm, nonce: nonceBytes, additionalAuthenticatedData: aad))
  }

  /// Builds the headers that ``seal(_:algorithm:protected:unprotected:externalAAD:nonce:requireProtectedAlgorithm:context:key:)`` writes, with `nonce` in them.
  ///
  /// - Returns: The headers, and the nonce bytes, which a Partial IV XORs into `baseIV`.
  static func sealingHeaders(
    algorithm: COSEAlgorithm,
    protected: CBORMap,
    unprotected: CBORMap,
    nonce: COSENonce,
    requireProtectedAlgorithm: Bool,
    baseIV: Data?
  ) throws(COSEError) -> (headers: COSEHeaders, nonce: Data) {
    let ivLabel = COSELabel.iv.cborValue
    let partialIVLabel = COSELabel.partialIV.cborValue
    for label in [ivLabel, partialIVLabel] where protected[label] != nil || unprotected[label] != nil {
      throw .invalidFormat("encrypt writes the IV or Partial IV that its nonce argument gives")
    }
    var withNonce = unprotected
    let nonceBytes: Data
    switch nonce {
    case .random:
      nonceBytes = AES.GCM.Nonce().withUnsafeBytes { Data($0) }
      try withNonce.add(ivLabel, .bytes(nonceBytes))
    case .iv(let iv):
      nonceBytes = try self.nonce(iv: iv, partialIV: nil, baseIV: nil)
      try withNonce.add(ivLabel, .bytes(iv))
    case .partialIV(let partialIV):
      nonceBytes = try self.nonce(iv: nil, partialIV: partialIV, baseIV: baseIV)
      try withNonce.add(partialIVLabel, .bytes(partialIV))
    }
    return (try COSEParsing.headers(protected, withNonce, algorithm: algorithm, requireProtectedAlgorithm: requireProtectedAlgorithm), nonceBytes)
  }

  /// Runs the decryption of RFC 9052 §5.3 in a fixed order: `crit`, `alg`, the content `alg`, then `recipientStage`, then the nonce, the ciphertext and last the key.
  ///
  /// `recipientStage` gets the content `alg` and its key length, checks the recipients from public data only, and returns the key, which is not used before the nonce and the ciphertext have passed their checks.
  ///
  /// This function is ``openingAlgorithm(headers:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, then `recipientStage`, then ``open(headers:ciphertext:context:externalAAD:detachedCiphertext:algorithm:key:)``. A caller that already holds its key calls those two functions itself, so that the key is borrowed and not copied.
  static func open<Key: COSEContentKey>(
    headers: COSEHeaders,
    ciphertext: Data?,
    context: COSEStructure.EncryptionContext,
    externalAAD: Data,
    detachedCiphertext: Data?,
    requireProtectedAlgorithm: Bool,
    allowedAlgorithms: Set<COSEAlgorithm>?,
    understoodCriticalLabels: Set<COSELabel>,
    recipientStage: (_ algorithm: COSEAlgorithm, _ keyLength: Int) throws(COSEError) -> Key
  ) throws(COSEError) -> Data {
    let (algorithm, keyLength) = try openingAlgorithm(
      headers: headers,
      requireProtectedAlgorithm: requireProtectedAlgorithm,
      allowedAlgorithms: allowedAlgorithms,
      understoodCriticalLabels: understoodCriticalLabels
    )
    return try open(
      headers: headers,
      ciphertext: ciphertext,
      context: context,
      externalAAD: externalAAD,
      detachedCiphertext: detachedCiphertext,
      algorithm: algorithm,
      key: recipientStage(algorithm, keyLength)
    )
  }

  /// The first checks of ``open(headers:ciphertext:context:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:recipientStage:)``: `crit`, `alg` and the content `alg`.
  ///
  /// - Returns: The content `alg` and its key length.
  static func openingAlgorithm(
    headers: COSEHeaders,
    requireProtectedAlgorithm: Bool,
    allowedAlgorithms: Set<COSEAlgorithm>?,
    understoodCriticalLabels: Set<COSELabel>
  ) throws(COSEError) -> (algorithm: COSEAlgorithm, keyLength: Int) {
    try headers.requireUnderstood(understoodCriticalLabels.union([.iv, .partialIV]))
    let algorithm = try COSEParsing.algorithm(of: headers, requireProtected: requireProtectedAlgorithm, allowed: allowedAlgorithms)
    guard let keyLength = algorithm.contentKeyLength else { throw .unsupportedAlgorithm(algorithm) }
    return (algorithm, keyLength)
  }

  /// The last steps of ``open(headers:ciphertext:context:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:recipientStage:)``: the nonce, the ciphertext and last the key, under the `algorithm` that ``openingAlgorithm(headers:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` returned.
  static func open(
    headers: COSEHeaders,
    ciphertext: Data?,
    context: COSEStructure.EncryptionContext,
    externalAAD: Data,
    detachedCiphertext: Data?,
    algorithm: COSEAlgorithm,
    key: some COSEContentKey
  ) throws(COSEError) -> Data {
    let nonce = try nonce(iv: headers.iv, partialIV: headers.partialIV, baseIV: key.baseIV)
    let sealed: Data
    switch (ciphertext, detachedCiphertext) {
    case (let ciphertext?, nil): sealed = ciphertext
    case (nil, let detached?): sealed = detached
    case (nil, nil): throw .invalidFormat("The ciphertext is detached and none was given")
    case (_?, _?): throw .invalidFormat("A detached ciphertext was given for a message that carries one")
    }
    let aad = COSEStructure.encryption(context: context, protectedBytes: headers.signedProtectedBytes, externalAAD: externalAAD)
    return try key.decryptContent(sealed, algorithm: algorithm, nonce: nonce, additionalAuthenticatedData: aad)
  }

  /// The nonce (RFC 9052 §3.1): `iv` as it is, or `partialIV` left-padded with zeros and XORed with `baseIV`.
  static func nonce(iv: Data?, partialIV: Data?, baseIV: Data?) throws(COSEError) -> Data {
    if let iv {
      guard iv.count == nonceLength else { throw .invalidFormat("The IV must be \(nonceLength) bytes") }
      return iv
    }
    guard let partialIV else { throw .invalidFormat("Missing IV or Partial IV") }
    guard partialIV.count <= nonceLength else { throw .invalidFormat("The Partial IV is longer than \(nonceLength) bytes") }
    guard let baseIV, baseIV.count == nonceLength else {
      throw .invalidKey("A Partial IV needs a key with a Base IV of \(nonceLength) bytes")
    }
    let padded = Data(count: nonceLength - partialIV.count) + partialIV
    return Data(zip(baseIV, padded).map { $0 ^ $1 })
  }

  /// A direct recipient (RFC 9052 §8.5.1, RFC 9053 §6.1.1): `alg` -6, an empty protected header, an empty ciphertext and no recipients of its own.
  static func requireDirect(_ recipient: COSERecipient) throws(COSEError) {
    let algorithm = try recipient.headers.algorithm(requireProtected: false)
    guard algorithm == .direct else { throw .unsupportedAlgorithm(algorithm) }
    guard recipient.headers.protectedBytes.isEmpty, recipient.ciphertext?.isEmpty == true, recipient.recipients == nil else {
      throw .invalidFormat("A direct recipient has an empty protected header, an empty ciphertext and no recipients")
    }
  }
}
