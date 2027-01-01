import CBOR
import Crypto
import Foundation

@testable import COSE

func hex(_ string: String) -> Data {
  var data = Data()
  var high: UInt8?
  for character in string.utf8 {
    let nibble: UInt8
    switch character {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): nibble = character - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): nibble = character - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A")...UInt8(ascii: "F"): nibble = character - UInt8(ascii: "A") + 10
    default: continue
    }
    if let value = high {
      data.append(value << 4 | nibble)
      high = nil
    } else {
      high = nibble
    }
  }
  return data
}

func base64URL(_ string: String) -> Data {
  var text = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
  while text.count % 4 != 0 { text += "=" }
  return Data(base64Encoded: text)!
}

typealias JSON = [String: Any]

struct Vector {
  let name: String
  let folder: String
  let json: JSON
  var input: JSON { json["input"] as! JSON }
  var output: Data { hex((json["output"] as! JSON)["cbor"] as! String) }
  var intermediates: JSON { json["intermediates"] as? JSON ?? [:] }
  var isFailure: Bool { name.contains("fail") || (json["title"] as! String).contains("Incorrect Tag") }

  static func all(in folder: String) throws -> [Vector] {
    let directory = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "Vectors/\(folder)")
    let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
      .filter { $0.pathExtension == "json" }
      .sorted { $0.lastPathComponent < $1.lastPathComponent }
    return try files.map { file in
      Vector(name: file.lastPathComponent, folder: folder, json: try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! JSON)
    }
  }
}

func externalAAD(_ json: JSON) -> Data {
  (json["external"] as? String).map(hex) ?? Data()
}

func coseKey(fromJWK jwk: JSON) throws -> COSEKey {
  let id = (jwk["kid"] as? String).map { Data($0.utf8) }
  func bytes(_ name: String) -> Data? {
    (jwk[name] as? String).map(base64URL) ?? (jwk[name + "_hex"] as? String).map(hex)
  }
  let curves: [String: COSECurve] = ["P-256": .p256, "P-384": .p384, "P-521": .p521, "X25519": .x25519, "X448": .x448, "Ed25519": .ed25519, "Ed448": .ed448]
  switch jwk["kty"] as! String {
  case "EC":
    return try .ec2(curve: curves[jwk["crv"] as! String]!, x: bytes("x")!, y: .coordinate(bytes("y")!), d: bytes("d"), keyID: id)
  case "OKP":
    return try .okp(curve: curves[jwk["crv"] as! String]!, x: bytes("x")!, d: bytes("d"), keyID: id)
  default:
    return try .symmetric(SymmetricKey(data: bytes("k")!), keyID: id)
  }
}

struct Tally: CustomStringConvertible {
  var folder: String
  var used = 0
  var skipped: [String] = []
  var description: String {
    "\(folder): used \(used), skipped \(skipped.count)" + (skipped.isEmpty ? "" : " (" + skipped.joined(separator: "; ") + ")")
  }
}
