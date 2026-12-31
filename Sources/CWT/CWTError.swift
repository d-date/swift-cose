import COSE

public enum CWTError: Error, Hashable, Sendable {
  /// The input is not a valid CWT, Claims Set or claim.
  case invalidFormat(String)
  /// The COSE layer failed: a malformed message or header, or a signature or MAC that does not match.
  case cose(COSEError)
  /// `exp` is not in the future of the time given to the check.
  case expired
  /// `nbf` is in the future of the time given to the check.
  case notYetValid
}
