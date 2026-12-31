import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

public enum COSEError: Error, Hashable, Sendable {
  /// The input is not a valid COSE structure, header or key.
  case invalidFormat(String)
  /// The signer, verifier or key cannot use the algorithm.
  case unsupportedAlgorithm(COSEAlgorithm)
  /// The signature or MAC tag does not match the message.
  case verificationFailed
  /// A key or key parameter cannot be used for the requested operation.
  case invalidKey(String)
  /// A critical header parameter (RFC 9052 §3.1) that the caller did not say it understands.
  case criticalHeaderNotUnderstood(COSELabel)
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
