import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Why a COSE call failed.
///
/// Branch on the case, never on text: the `String` a case carries and what
/// `String(describing:)` prints are messages for people, not API, and may change in any release.
///
/// A minor release may add cases, so a `switch` over this type outside the package needs
/// an `@unknown default`.
@nonexhaustive
public enum COSEError: Error, Hashable, Sendable {
  /// The input is not a valid COSE structure, header or key.
  ///
  /// Thrown by the `init(_:)` and `init(decoding:)` readers, by ``COSEHeaders`` and the message builders for headers they refuse, by `verify`, ``COSESign/verifySignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and `decrypt` when `alg` is missing or not protected, or when the payload or ciphertext is detached and none is passed, or one is passed for a message that carries its own, by ``COSESign/verifySignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` for an index with no signature, by `encrypt` and `decrypt` for an IV or Partial IV they refuse or a recipient that is not a well-formed direct one, and by the ``COSECountersignable`` calls for a countersignature header they refuse, an index with no countersignature, content that ``COSECountersignable/countersignedContent(detachedPayload:)`` refuses, or a countersignature `alg` that is missing or not protected.
  ///
  /// ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` throw it for an index with no recipient, a recipient with no `alg`, and a recipient its algorithm does not allow: a direct (-6) recipient beside one that is not direct, a direct+HKDF or direct ECDH recipient that is not the only one, a direct or key wrap recipient with a protected header (`h'A0'` included), a ciphertext other than `h''` (nil included) for direct, direct+HKDF and direct ECDH or not 8 bytes longer than the content or MAC key for key wrap, recipients of its own where the algorithm has none, a key distribution header (-1, -20 to -26) of the wrong type, a `kdfContext` that disagrees with those headers, neither a salt nor a PartyU nonce for direct+HKDF and ECDH-SS + HKDF (an empty byte string counts as none), and no ephemeral key for ECDH-ES. RFC 9052 §8.5.1 sets the `h''` ciphertext and the absent recipients for direct and direct+HKDF; §8.5.4 leaves both open for direct ECDH, and this package asks the same of it, as the cose-wg examples write it. ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` and ``COSEMac/authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` with a ``COSEKeyDistribution`` list throw it for an empty list, a direct, direct+HKDF or direct ECDH recipient that is not the only one, an ephemeral key (-1) the caller wrote, a key distribution header (-20 to -26) of the wrong type or that disagrees with the recipient's `kdfContext`, an empty `salt`, and an `alg` or `kid` header that clashes with the one the library writes.
  case invalidFormat(String)
  /// The verifier or key cannot use the algorithm, or `allowedAlgorithms` leaves it out.
  ///
  /// With `allowedAlgorithms` `nil`, MAC verification leaves out HMAC 256/64 unless the authenticator comes from a ``COSEKey`` whose `alg` is HMAC 256/64, and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` leaves out HMAC 256/64 and ECDH-ES: anyone with the recipient's public key can derive an ECDH-ES MAC key.
  ///
  /// Thrown by `verify`, ``COSESign/verifySignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, `authenticate`, `encrypt`, `decrypt`, ``COSECountersignable/verifyCountersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)``, ``COSECountersignable/verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSECountersignable/verifyAbbreviatedCountersignature(using:algorithm:externalAAD:detachedPayload:understoodCriticalLabels:)``, ``COSECountersignable/verifyV1Countersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)`` and ``COSECountersignable/verifyV1Countersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` before any signature, tag or ciphertext is computed (a ``COSEKey`` whose `alg` names another algorithm counts, unless it is an EC2 or OKP `alg` that does not fit the key, which ``COSEKey/verifier()`` refuses with ``invalidKey(_:)``), by `encrypt` and `decrypt` for an `alg` that is not one of their AEAD algorithms or a recipient that is not direct, by ``COSEKey/signer()`` and ``COSEKey/verifier()`` for an AKP `alg` other than ML-DSA-65 and ML-DSA-87 or an algorithm this platform lacks, and by ``COSEAlgorithm/digest(of:)`` for an algorithm that is not a hash.
  ///
  /// ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` throw it for a body `alg` that is not one of their AEAD or HMAC algorithms, before any recipient is read, and for a recipient `alg` that is not a key distribution algorithm of RFC 9053 §6, that `allowedAlgorithms` leaves out (the set holds the body's and the recipient's `alg` alike), or that is not ECDH-SS when `senderKey` is passed, or for a peer key whose `alg` names another algorithm. A ``COSERecipientKey`` throws it for an algorithm it refuses: a `SymmetricKey` refuses key agreement, and a key from ``COSEKey/recipientKey()`` refuses an algorithm other than its `alg`. ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` and ``COSEMac/authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` with a ``COSEKeyDistribution`` list throw it for a recipient whose algorithm is not of its family, and for an ECDH recipient key whose `alg` names another algorithm.
  case unsupportedAlgorithm(COSEAlgorithm)
  /// The signature or MAC tag does not match the message.
  ///
  /// Thrown by ``COSESign1/verify(using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSESign/verifySignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSEMac0/verify(using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSEMac/verify(using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, and by ``COSECountersignable/verifyCountersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)``, ``COSECountersignable/verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSECountersignable/verifyAbbreviatedCountersignature(using:algorithm:externalAAD:detachedPayload:understoodCriticalLabels:)``, ``COSECountersignable/verifyV1Countersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)`` and ``COSECountersignable/verifyV1Countersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, once the headers and `alg` have passed their checks.
  ///
  /// ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` throws it both for a key wrap recipient that does not unwrap and for a tag that does not match: the same case, so the error does not say which step failed. An unwrap failure returns before the tag is computed; that timing shows only whether the wrapped key was made under the key-encryption key, which no one without that key can do.
  case verificationFailed
  /// A key or key parameter cannot be used for the requested operation.
  ///
  /// Thrown by the ``COSEKey`` accessors, ``COSEKey/signer()``, ``COSEKey/verifier()``, ``COSEKey/authenticator()`` and ``COSEKey/contentKey()`` for a missing or mismatched parameter or a `key_ops` that forbids the operation (an authenticator or content key checks `key_ops` when it is used), by `authenticate` and `verify` for an HMAC key shorter than its algorithm needs, by `encrypt` and `decrypt` for a content key of the wrong size or a Partial IV whose key has no Base IV of the nonce length, and by ``COSESign1/sign(payload:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:using:)``, ``COSESign/sign(payload:protected:unprotected:externalAAD:detach:requireProtectedAlgorithm:signers:)``, ``COSECountersignable/countersigned(protected:unprotected:externalAAD:detachedPayload:requireProtectedAlgorithm:using:)`` and ``COSECountersignable/countersignedAbbreviated(externalAAD:detachedPayload:using:)`` when the key fails to sign.
  ///
  /// ``COSEKey/recipientKey()`` throws it for a `kty`, `crv` or `alg` that does not fit and for a key wrap key of the wrong length, and the key it returns throws it when its `key_ops` forbids the operation. ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` throw it for an ECDH-SS recipient without `senderKey`; a peer key (the ephemeral key or `senderKey`) with `d` or `key_ops`, a point off its curve, coordinates of the wrong length or another curve than the recipient key; a key-encryption key whose length does not fit A128KW, A192KW or A256KW; an empty direct+HKDF secret; a shared secret that is all zero or of the wrong length; and a Partial IV, since a key from a recipient has no Base IV. ``COSEEncrypt/encrypt(plaintext:algorithm:protected:unprotected:recipients:externalAAD:nonce:requireProtectedAlgorithm:)`` and ``COSEMac/authenticate(payload:algorithm:protected:unprotected:recipients:externalAAD:detach:requireProtectedAlgorithm:)`` with a ``COSEKeyDistribution`` list throw it for a `senderKey` with ECDH-ES or none with ECDH-SS; a static key (-2) with `d`; a recipient key with `d` or `key_ops`, a point off its curve, coordinates of the wrong length or another curve than `senderKey`; a key-encryption key whose length does not fit its algorithm; an empty direct+HKDF secret; a shared secret that is all zero or of the wrong length; and a ``COSENonce/partialIV(_:)`` nonce. Each of these throws it when swift-crypto fails.
  case invalidKey(String)
  /// A critical header parameter (RFC 9052 §3.1) that the caller did not say it understands.
  ///
  /// Thrown by `verify`, ``COSESign/verifySignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, `decrypt`, ``COSECountersignable/verifyCountersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)``, ``COSECountersignable/verifyCountersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSECountersignable/verifyAbbreviatedCountersignature(using:algorithm:externalAAD:detachedPayload:understoodCriticalLabels:)``, ``COSECountersignable/verifyV1Countersignature(at:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:options:)``, ``COSECountersignable/verifyV1Countersignature(_:using:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEHeaders/requireUnderstood(_:)``, and by ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEMac/verify(recipientAt:using:senderKey:kdfContext:externalAAD:detachedPayload:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` for the body's `crit` and for the chosen recipient's, where the labels its algorithm reads count as understood.
  case criticalHeaderNotUnderstood(COSELabel)
  /// The ciphertext does not decrypt: its tag does not verify under the key, nonce and additional authenticated data.
  ///
  /// It says no more, so that it cannot tell an attacker which part was wrong.
  ///
  /// Thrown by ``COSEEncrypt0/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)``, ``COSEEncrypt/decrypt(using:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` and ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` once the headers, `alg`, recipients and nonce have passed their checks, and by ``COSEContentKey/decryptContent(_:algorithm:nonce:additionalAuthenticatedData:)``. ``COSEEncrypt/decrypt(recipientAt:using:senderKey:kdfContext:externalAAD:detachedCiphertext:requireProtectedAlgorithm:allowedAlgorithms:understoodCriticalLabels:)`` throws it both for a key wrap recipient that does not unwrap and for a ciphertext that does not decrypt: the same case, so the error does not say which step failed. An unwrap failure returns before the content is decrypted; that timing shows only whether the wrapped key was made under the key-encryption key, which no one without that key can do.
  case decryptionFailed
}

extension COSEError {
  init(_ error: CBORError) {
    self = .invalidFormat("CBOR: \(error)")
  }
}

func decodeCBOR(_ data: Data, options: CBORDecodingOptions = CBORDecodingOptions()) throws(COSEError) -> CBORValue {
  do {
    return try CBORValue(decoding: data, options: options)
  } catch {
    throw COSEError(error)
  }
}

extension CBORMap {
  mutating func add(_ key: CBORValue, _ value: CBORValue) throws(COSEError) {
    do {
      try append(key, value)
    } catch {
      throw COSEError(error)
    }
  }
}
