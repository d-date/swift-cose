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
  /// Thrown by the `init(_:)` and `init(decoding:)` readers, by ``COSEHeaders`` and the
  /// message builders for headers they refuse, by `verify`, `verifySignature(at:)` and `decrypt`
  /// when `alg` is missing or not protected, or when the payload or ciphertext is detached and
  /// none is passed, or one is passed for a message that carries its own, by
  /// `verifySignature(at:)` for an index with no signature, by `encrypt` and `decrypt` for an
  /// IV or Partial IV they refuse or a recipient that is not a well-formed direct one, and by the
  /// ``COSECountersignable`` calls for a countersignature header they refuse, an index with no
  /// countersignature, content that ``COSECountersignable/countersignedContent(detachedPayload:)``
  /// refuses, or a countersignature `alg` that is missing or not protected.
  case invalidFormat(String)
  /// The verifier or key cannot use the algorithm, or `allowedAlgorithms` leaves it out.
  /// With `allowedAlgorithms` `nil`, MAC verification leaves out HMAC 256/64 unless the
  /// authenticator comes from a ``COSEKey`` whose `alg` is HMAC 256/64.
  ///
  /// Thrown by `verify`, `verifySignature(at:)`, `authenticate`, `encrypt`, `decrypt`,
  /// `verifyCountersignature`, `verifyAbbreviatedCountersignature` and `verifyV1Countersignature`
  /// before any signature, tag or ciphertext is computed (a ``COSEKey`` whose `alg` names another
  /// algorithm counts, unless it is an EC2 or OKP `alg` that does not fit the key, which
  /// ``COSEKey/verifier()`` refuses with ``invalidKey(_:)``), by `encrypt` and `decrypt` for an
  /// `alg` that is not one of their AEAD algorithms or a recipient that is not direct, by
  /// ``COSEKey/signer()`` and ``COSEKey/verifier()`` for an AKP `alg` other than ML-DSA-65 and
  /// ML-DSA-87 or an algorithm this platform lacks, and by ``COSEAlgorithm/digest(of:)`` for an
  /// algorithm that is not a hash.
  case unsupportedAlgorithm(COSEAlgorithm)
  /// The signature or MAC tag does not match the message.
  ///
  /// Thrown by `verify` and `verifySignature(at:)` of ``COSESign1``, ``COSESign``, ``COSEMac0``
  /// and ``COSEMac``, and by `verifyCountersignature`, `verifyAbbreviatedCountersignature` and
  /// `verifyV1Countersignature`, once the headers and `alg` have passed their checks.
  case verificationFailed
  /// A key or key parameter cannot be used for the requested operation.
  ///
  /// Thrown by the ``COSEKey`` accessors, ``COSEKey/signer()``, ``COSEKey/verifier()``,
  /// ``COSEKey/authenticator()`` and ``COSEKey/contentKey()`` for a missing or mismatched
  /// parameter or a `key_ops` that forbids the operation (an authenticator or content key checks
  /// `key_ops` when it is used), by `authenticate` and `verify` for an HMAC key shorter than its
  /// algorithm needs, by `encrypt` and `decrypt` for a content key of the wrong size or a Partial
  /// IV whose key has no Base IV of the nonce length, and by `sign`, `countersigned` and
  /// `countersignedAbbreviated` when the key fails to sign.
  case invalidKey(String)
  /// A critical header parameter (RFC 9052 §3.1) that the caller did not say it understands.
  ///
  /// Thrown by `verify`, `verifySignature(at:)`, `decrypt`, `verifyCountersignature`,
  /// `verifyAbbreviatedCountersignature`, `verifyV1Countersignature` and
  /// ``COSEHeaders/requireUnderstood(_:)``.
  case criticalHeaderNotUnderstood(COSELabel)
  /// The ciphertext does not decrypt: its tag does not verify under the key, nonce and
  /// additional authenticated data. It says no more, so that it cannot tell an attacker which
  /// part was wrong.
  ///
  /// Thrown by `decrypt` of ``COSEEncrypt0`` and ``COSEEncrypt`` once the headers, `alg`,
  /// recipients and nonce have passed their checks, and by
  /// ``COSEContentKey/decryptContent(_:algorithm:nonce:additionalAuthenticatedData:)``.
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
