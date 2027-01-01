import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The byte strings that COSE signs, authenticates and encrypts over (RFC 9052 §4.4, §5.3, §6.3) and countersigns (RFC 9338 §3.3).
///
/// Each is written straight into one buffer, as the CBOR array the RFC describes, without building a `CBORValue` tree first.
public enum COSEStructure {
  /// `Sig_structure` for COSE_Sign1.
  ///
  /// - Parameters:
  ///   - protectedBytes: The protected header bytes of the COSE_Sign1.
  ///   - externalAAD: The externally supplied data; empty by default.
  ///   - payload: The payload.
  /// - Returns: The `Sig_structure` bytes.
  public static func signature1(protectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    Writer.build(count: 4, context: "Signature1", protectedBytes, externalAAD, payload)
  }

  /// `Sig_structure` for one COSE_Signature of a COSE_Sign.
  ///
  /// - Parameters:
  ///   - bodyProtectedBytes: The protected header bytes of the COSE_Sign body.
  ///   - signProtectedBytes: The protected header bytes of the COSE_Signature.
  ///   - externalAAD: The externally supplied data; empty by default.
  ///   - payload: The payload.
  /// - Returns: The `Sig_structure` bytes.
  public static func signature(bodyProtectedBytes: Data, signProtectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    Writer.build(count: 5, context: "Signature", bodyProtectedBytes, signProtectedBytes, externalAAD, payload)
  }

  /// `MAC_structure` for COSE_Mac0.
  ///
  /// - Parameters:
  ///   - protectedBytes: The protected header bytes of the COSE_Mac0.
  ///   - externalAAD: The externally supplied data; empty by default.
  ///   - payload: The payload.
  /// - Returns: The `MAC_structure` bytes.
  public static func mac0(protectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    Writer.build(count: 4, context: "MAC0", protectedBytes, externalAAD, payload)
  }

  /// `MAC_structure` for COSE_Mac.
  ///
  /// - Parameters:
  ///   - protectedBytes: The protected header bytes of the COSE_Mac.
  ///   - externalAAD: The externally supplied data; empty by default.
  ///   - payload: The payload.
  /// - Returns: The `MAC_structure` bytes.
  public static func mac(protectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    Writer.build(count: 4, context: "MAC", protectedBytes, externalAAD, payload)
  }

  /// The `context` string of an `Enc_structure` (RFC 9052 §5.3).
  public enum EncryptionContext: Sendable {
    /// `"Encrypt0"`, for the content of a COSE_Encrypt0.
    case encrypt0
    /// `"Encrypt"`, for the content of a COSE_Encrypt.
    case encrypt
    /// `"Enc_Recipient"`, for a recipient of a COSE_Encrypt that encrypts a key.
    case encryptRecipient
    /// `"Mac_Recipient"`, for a recipient of a COSE_Mac that encrypts a key.
    case macRecipient
    /// `"Rec_Recipient"`, for a recipient of a recipient that encrypts a key.
    case recipient

    fileprivate var name: StaticString {
      switch self {
      case .encrypt0: "Encrypt0"
      case .encrypt: "Encrypt"
      case .encryptRecipient: "Enc_Recipient"
      case .macRecipient: "Mac_Recipient"
      case .recipient: "Rec_Recipient"
      }
    }
  }

  /// `Enc_structure`, the additional authenticated data of an AEAD algorithm.
  ///
  /// - Parameters:
  ///   - context: The `context` string of the structure.
  ///   - protectedBytes: The protected header bytes of the structure that encrypts.
  ///   - externalAAD: The externally supplied data; empty by default.
  /// - Returns: The `Enc_structure` bytes.
  public static func encryption(context: EncryptionContext, protectedBytes: Data, externalAAD: Data = Data()) -> Data {
    Writer.build(count: 3, context: context.name, protectedBytes, externalAAD)
  }

  /// `Countersign_structure` (RFC 9338 §3.3).
  ///
  /// The context follows from the fields: `"CounterSignature"`, or `"CounterSignature0"` without `signProtectedBytes`, with `"V2"` appended when `otherFields` is not empty.
  ///
  /// - Parameters:
  ///   - bodyProtectedBytes: The protected header bytes of the structure countersigned.
  ///   - signProtectedBytes: The protected header bytes of the countersignature, or `nil` for an abbreviated one, which has no header of its own.
  ///   - externalAAD: The externally supplied data; empty by default.
  ///   - payload: The `payload` field: pass the one ``COSECountersignable/countersignedContent(detachedPayload:)`` returns.
  ///   - otherFields: The byte strings of the structure after its payload or ciphertext: pass the ones ``COSECountersignable/countersignedContent(detachedPayload:)`` returns. Leaving them out on a ``COSESign1``, ``COSEMac0`` or ``COSEMac`` gives the RFC 8152 structure, which does not cover the signature or tag.
  /// - Returns: The `Countersign_structure` bytes.
  public static func countersignature(
    bodyProtectedBytes: Data,
    signProtectedBytes: Data?,
    externalAAD: Data = Data(),
    payload: Data,
    otherFields: [Data]
  ) -> Data {
    let context: StaticString =
      switch (signProtectedBytes == nil, otherFields.isEmpty) {
      case (false, true): "CounterSignature"
      case (true, true): "CounterSignature0"
      case (false, false): "CounterSignatureV2"
      case (true, false): "CounterSignature0V2"
      }
    let count: UInt8 = (signProtectedBytes == nil ? 4 : 5) + (otherFields.isEmpty ? 0 : 1)
    guard let signProtectedBytes else {
      return Writer.build(count: count, context: context, bodyProtectedBytes, externalAAD, payload, array: otherFields)
    }
    return Writer.build(count: count, context: context, bodyProtectedBytes, signProtectedBytes, externalAAD, payload, array: otherFields)
  }

  /// Writes `[context, strings..., ? [array...]]` into one buffer of exactly the size it needs.
  private struct Writer {
    let base: UnsafeMutableRawPointer
    var offset = 0

    static func build(
      count: UInt8,
      context: StaticString,
      _ first: Data,
      _ second: Data,
      _ third: Data? = nil,
      _ fourth: Data? = nil,
      array: [Data] = []
    ) -> Data {
      var total = 1 + headSize(context.utf8CodeUnitCount) + context.utf8CodeUnitCount
      total += headSize(first.count) + first.count + headSize(second.count) + second.count
      if let third { total += headSize(third.count) + third.count }
      if let fourth { total += headSize(fourth.count) + fourth.count }
      if !array.isEmpty { total += headSize(array.count) }
      for item in array { total += headSize(item.count) + item.count }
      var data = Data(count: total)
      data.withUnsafeMutableBytes { buffer in
        var writer = Writer(base: buffer.baseAddress!)
        writer.put(0x80 | count)
        writer.head(3, UInt64(context.utf8CodeUnitCount))
        writer.copy(UnsafeRawPointer(context.utf8Start), context.utf8CodeUnitCount)
        writer.bytes(first)
        writer.bytes(second)
        if let third { writer.bytes(third) }
        if let fourth { writer.bytes(fourth) }
        if !array.isEmpty { writer.head(4, UInt64(array.count)) }
        for item in array { writer.bytes(item) }
        precondition(writer.offset == total)
      }
      return data
    }

    static func headSize(_ count: Int) -> Int {
      switch UInt64(count) {
      case ..<24: 1
      case ...0xFF: 2
      case ...0xFFFF: 3
      case ...0xFFFF_FFFF: 5
      default: 9
      }
    }

    mutating func put(_ byte: UInt8) {
      base.storeBytes(of: byte, toByteOffset: offset, as: UInt8.self)
      offset += 1
    }

    mutating func copy(_ source: UnsafeRawPointer, _ count: Int) {
      (base + offset).copyMemory(from: source, byteCount: count)
      offset += count
    }

    mutating func head(_ major: UInt8, _ argument: UInt64) {
      let type = major << 5
      switch argument {
      case ..<24:
        put(type | UInt8(argument))
      case ...0xFF:
        put(type | 24)
        put(UInt8(argument))
      case ...0xFFFF:
        put(type | 25)
        put(UInt8(argument >> 8))
        put(UInt8(truncatingIfNeeded: argument))
      case ...0xFFFF_FFFF:
        put(type | 26)
        for shift in stride(from: 24, through: 0, by: -8) { put(UInt8(truncatingIfNeeded: argument >> UInt64(shift))) }
      default:
        put(type | 27)
        for shift in stride(from: 56, through: 0, by: -8) { put(UInt8(truncatingIfNeeded: argument >> UInt64(shift))) }
      }
    }

    mutating func bytes(_ value: Data) {
      head(2, UInt64(value.count))
      value.withUnsafeBytes { source in
        if let start = source.baseAddress { copy(start, source.count) }
      }
    }
  }
}
