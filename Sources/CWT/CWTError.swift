import COSE

/// Why a CWT call failed.
///
/// Branch on the case, never on text: the `String` a case carries and what `String(describing:)` prints are messages for people, not API, and may change in any release.
///
/// A minor release may add cases, so a `switch` over this type outside the package needs an `@unknown default`.
@nonexhaustive
public enum CWTError: Error, Hashable, Sendable {
  /// The input is not a valid CWT, Claims Set or claim.
  ///
  /// Thrown by the ``CWT``, ``CWTClaims`` and ``CWTContent`` readers, by ``CWTClaims/set(_:for:)`` for a registered claim of the wrong type, by ``CWT/verifiedContent(using:options:)``, ``CWT/validatedClaims(using:options:at:leeway:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)`` when the verified payload or decrypted plaintext is not a valid Claims Set or nested CWT, or a ``CWT/Verifier/layers(_:)`` verifier is empty or has more verifiers than the token has layers, by ``CWT/validatedClaims(using:options:at:leeway:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)`` for a nested CWT, and by ``CWTClaims/validateTime(at:leeway:)`` and those two for a time or `iat` that is not finite, or a leeway that is not finite or is negative.
  case invalidFormat(String)
  /// The COSE layer failed: a malformed message or header, a signature or MAC that does not match, or a ciphertext that does not decrypt.
  ///
  /// Thrown by the ``CWT`` readers for a malformed COSE message, by the ``CWTContent`` reader for a malformed nested one, by ``CWT/verifiedContent(using:options:)``, ``CWT/validatedClaims(using:options:at:leeway:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)`` when the COSE check or the decryption fails, the verifier does not fit its kind or the verified payload is a malformed nested message, and by ``CWT/signed(_:protected:unprotected:externalAAD:detach:using:)``, ``CWT/authenticated(_:algorithm:protected:unprotected:externalAAD:detach:using:)`` and the two `encrypted` builders, ``CWT/encrypted(_:algorithm:protected:unprotected:externalAAD:nonce:using:)`` and ``CWT/encrypted(_:algorithm:protected:unprotected:recipientKeyID:externalAAD:nonce:using:)``.
  case cose(COSEError)
  /// `exp` is not in the future of the time given to the check.
  ///
  /// Thrown by ``CWTClaims/validateTime(at:leeway:)``, ``CWT/validatedClaims(using:options:at:leeway:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``.
  case expired
  /// `nbf` is in the future of the time given to the check.
  ///
  /// Thrown by ``CWTClaims/validateTime(at:leeway:)``, ``CWT/validatedClaims(using:options:at:leeway:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``.
  case notYetValid
  /// `iss` is missing or is not the issuer the check expects.
  ///
  /// Thrown by ``CWTClaims/validateIssuer(_:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``.
  case issuerMismatch
  /// `aud` is missing, or is neither the audience the check expects nor an array that holds it.
  ///
  /// Thrown by ``CWTClaims/validateAudience(_:)`` and ``CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``.
  case audienceMismatch
}
