// Digests of the deterministic bytes of each fixture, and the first eight bytes of each hash of the
// seeded hash input. They pin what the workloads read, so that a change to the generator or to an
// algorithm cannot go unnoticed.
enum Expectations {
  static let issuerAuth: UInt64 = 11_456_884_983_484_290_217
  static let deviceMac: UInt64 = 6_322_030_670_630_929_541
  static let deviceSignature: UInt64 = 5_263_966_978_959_578_519
  static let ed25519: UInt64 = 11_299_836_891_075_629_166
  static let mldsa65: UInt64 = 1_454_099_776_549_307_823
  static let key: UInt64 = 3_868_486_588_850_078_641
  static let keySet: UInt64 = 10_874_799_970_177_920_052
  static let cwt: UInt64 = 733_119_492_695_007_148
}

enum HashExpectations {
  static let sha512t256: [String: UInt64] = [
    "1KiB": 2_680_690_911_416_479_368,
    "1MiB": 17_675_932_685_902_577_615,
  ]
  static let shake128: [String: UInt64] = [
    "1KiB": 10_144_425_771_246_976_460,
    "1MiB": 16_848_345_089_295_792_619,
  ]
  static let shake256: [String: UInt64] = [
    "1KiB": 3_472_034_917_966_980_847,
    "1MiB": 9_902_606_816_595_865_244,
  ]
  static let sha256: [String: UInt64] = [
    "1KiB": 706_747_222_204_841_344,
    "1MiB": 1_978_473_867_561_930_947,
  ]
  static let sha512: [String: UInt64] = [
    "1KiB": 16_633_191_304_748_421_768,
    "1MiB": 2_802_457_621_681_719_240,
  ]
}
