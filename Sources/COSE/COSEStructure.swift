import CBOR

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The byte strings that COSE signs, authenticates and encrypts over (RFC 9052
/// §4.4, §5.3, §6.3). Each is written straight into one buffer, as the CBOR
/// array the RFC describes, without building a `CBORValue` tree first.
public enum COSEStructure {
  /// `Sig_structure` for COSE_Sign1.
  public static func signature1(protectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    var writer = Writer(capacity: protectedBytes.count + externalAAD.count + payload.count + 32)
    writer.arrayHead(4)
    writer.text("Signature1")
    writer.bytes(protectedBytes)
    writer.bytes(externalAAD)
    writer.bytes(payload)
    return writer.data
  }

  /// `Sig_structure` for one COSE_Signature of a COSE_Sign.
  public static func signature(bodyProtectedBytes: Data, signProtectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    var writer = Writer(capacity: bodyProtectedBytes.count + signProtectedBytes.count + externalAAD.count + payload.count + 40)
    writer.arrayHead(5)
    writer.text("Signature")
    writer.bytes(bodyProtectedBytes)
    writer.bytes(signProtectedBytes)
    writer.bytes(externalAAD)
    writer.bytes(payload)
    return writer.data
  }

  /// `MAC_structure` for COSE_Mac0.
  public static func mac0(protectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    mac(context: "MAC0", protectedBytes: protectedBytes, externalAAD: externalAAD, payload: payload)
  }

  /// `MAC_structure` for COSE_Mac.
  public static func mac(protectedBytes: Data, externalAAD: Data = Data(), payload: Data) -> Data {
    mac(context: "MAC", protectedBytes: protectedBytes, externalAAD: externalAAD, payload: payload)
  }

  public enum EncryptionContext: Sendable {
    case encrypt0
    case encrypt
    case encryptRecipient
    case macRecipient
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
  public static func encryption(context: EncryptionContext, protectedBytes: Data, externalAAD: Data = Data()) -> Data {
    var writer = Writer(capacity: protectedBytes.count + externalAAD.count + 32)
    writer.arrayHead(3)
    writer.text(context.name)
    writer.bytes(protectedBytes)
    writer.bytes(externalAAD)
    return writer.data
  }

  private static func mac(context: StaticString, protectedBytes: Data, externalAAD: Data, payload: Data) -> Data {
    var writer = Writer(capacity: protectedBytes.count + externalAAD.count + payload.count + 32)
    writer.arrayHead(4)
    writer.text(context)
    writer.bytes(protectedBytes)
    writer.bytes(externalAAD)
    writer.bytes(payload)
    return writer.data
  }

  private struct Writer {
    var data = Data()

    init(capacity: Int) {
      data.reserveCapacity(capacity)
    }

    mutating func arrayHead(_ count: UInt8) {
      data.append(0x80 | count)
    }

    mutating func head(_ major: UInt8, _ argument: UInt64) {
      let type = major << 5
      switch argument {
      case ..<24:
        data.append(type | UInt8(argument))
      case ...0xFF:
        data.append(type | 24)
        data.append(UInt8(argument))
      case ...0xFFFF:
        data.append(type | 25)
        data.append(UInt8(argument >> 8))
        data.append(UInt8(truncatingIfNeeded: argument))
      case ...0xFFFF_FFFF:
        data.append(type | 26)
        for shift in stride(from: 24, through: 0, by: -8) { data.append(UInt8(truncatingIfNeeded: argument >> UInt64(shift))) }
      default:
        data.append(type | 27)
        for shift in stride(from: 56, through: 0, by: -8) { data.append(UInt8(truncatingIfNeeded: argument >> UInt64(shift))) }
      }
    }

    mutating func bytes(_ value: Data) {
      head(2, UInt64(value.count))
      data.append(value)
    }

    mutating func text(_ value: StaticString) {
      head(3, UInt64(value.utf8CodeUnitCount))
      data.append(contentsOf: UnsafeBufferPointer(start: value.utf8Start, count: value.utf8CodeUnitCount))
    }
  }
}
