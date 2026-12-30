// ponytail: pure Swift because swift-crypto ships SHA-512/256 only in CryptoExtras (BoringSSL on Apple);
// swap to the platform API once one exists.
enum SHA512t256 {
  static let outputLength = 32

  private static let initialState: [UInt64] = [
    0x2231_2194_FC2B_F72C, 0x9F55_5FA3_C84C_64C2, 0x2393_B86B_6F53_B151, 0x9638_7719_5940_EABD,
    0x9628_3EE2_A88E_FFE3, 0xBE5E_1E25_5386_3992, 0x2B01_99FC_2C85_B8AA, 0x0EB7_2DDC_81C5_2CA2,
  ]

  private static let roundConstants: [UInt64] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
  ]

  /// The digest of `input`: 32 bytes.
  static func hash(_ input: UnsafeRawBufferPointer) -> [UInt8] {
    // 8 state words, 80 schedule words and a 256-byte tail block pair, all on the stack.
    roundConstants.withUnsafeBufferPointer { constants in
      withUnsafeTemporaryAllocation(of: UInt64.self, capacity: 8 + 80 + 32) { scratch in
        let k = constants.baseAddress!
        let words = scratch.baseAddress!
        let state = words
        let schedule = words + 8
        let tail = UnsafeMutableRawPointer(words + 88)
        for i in 0..<8 { state[i] = initialState[i] }

        let full = input.count & ~127
        var offset = 0
        while offset < full {
          compress(state, schedule, k, input.baseAddress! + offset)
          offset += 128
        }

        let remainder = input.count - full
        tail.initializeMemory(as: UInt8.self, repeating: 0, count: 256)
        if remainder > 0 { tail.copyMemory(from: input.baseAddress! + full, byteCount: remainder) }
        tail.storeBytes(of: 0x80, toByteOffset: remainder, as: UInt8.self)
        let blocks = remainder < 112 ? 1 : 2
        tail.storeBytes(of: (UInt64(input.count) &<< 3).bigEndian, toByteOffset: blocks * 128 - 8, as: UInt64.self)
        for block in 0..<blocks { compress(state, schedule, k, UnsafeRawPointer(tail) + block * 128) }

        var out = [UInt8](repeating: 0, count: outputLength)
        for i in 0..<outputLength {
          out[i] = UInt8(truncatingIfNeeded: state[i >> 3] >> UInt64(56 - 8 * (i & 7)))
        }
        return out
      }
    }
  }

  @inline(__always)
  private static func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 { x &>> n | x &<< (64 - n) }

  /// One round on the working variables, written for the names to rotate by position so that
  /// the eight-round body below needs no register moves.
  @inline(__always)
  private static func round(
    _ a: UInt64,
    _ b: UInt64,
    _ c: UInt64,
    _ d: inout UInt64,
    _ e: UInt64,
    _ f: UInt64,
    _ g: UInt64,
    _ h: inout UInt64,
    _ kw: UInt64
  ) {
    let t1 = h &+ (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) &+ (g ^ (e & (f ^ g))) &+ kw
    d = d &+ t1
    h = t1 &+ (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) &+ ((a & b) | (c & (a | b)))
  }

  @inline(__always)
  private static func expand(_ w: UnsafeMutablePointer<UInt64>, _ i: Int) -> UInt64 {
    let w15 = w[(i + 1) & 15]
    let w2 = w[(i + 14) & 15]
    let s0 = rotr(w15, 1) ^ rotr(w15, 8) ^ (w15 &>> 7)
    let s1 = rotr(w2, 19) ^ rotr(w2, 61) ^ (w2 &>> 6)
    let value = w[i] &+ s0 &+ w[(i + 9) & 15] &+ s1
    w[i] = value
    return value
  }

  /// Sixteen schedule words rolling through `w` while the rounds run, so that the schedule's own
  /// dependency chain overlaps the rounds' instead of finishing first.
  private static func compress(
    _ state: UnsafeMutablePointer<UInt64>,
    _ w: UnsafeMutablePointer<UInt64>,
    _ k: UnsafePointer<UInt64>,
    _ block: UnsafeRawPointer
  ) {
    for i in 0..<16 {
      w[i] = UInt64(bigEndian: block.loadUnaligned(fromByteOffset: i * 8, as: UInt64.self))
    }
    var a = state[0]
    var b = state[1]
    var c = state[2]
    var d = state[3]
    var e = state[4]
    var f = state[5]
    var g = state[6]
    var h = state[7]
    round(a, b, c, &d, e, f, g, &h, k[0] &+ w[0])
    round(h, a, b, &c, d, e, f, &g, k[1] &+ w[1])
    round(g, h, a, &b, c, d, e, &f, k[2] &+ w[2])
    round(f, g, h, &a, b, c, d, &e, k[3] &+ w[3])
    round(e, f, g, &h, a, b, c, &d, k[4] &+ w[4])
    round(d, e, f, &g, h, a, b, &c, k[5] &+ w[5])
    round(c, d, e, &f, g, h, a, &b, k[6] &+ w[6])
    round(b, c, d, &e, f, g, h, &a, k[7] &+ w[7])
    round(a, b, c, &d, e, f, g, &h, k[8] &+ w[8])
    round(h, a, b, &c, d, e, f, &g, k[9] &+ w[9])
    round(g, h, a, &b, c, d, e, &f, k[10] &+ w[10])
    round(f, g, h, &a, b, c, d, &e, k[11] &+ w[11])
    round(e, f, g, &h, a, b, c, &d, k[12] &+ w[12])
    round(d, e, f, &g, h, a, b, &c, k[13] &+ w[13])
    round(c, d, e, &f, g, h, a, &b, k[14] &+ w[14])
    round(b, c, d, &e, f, g, h, &a, k[15] &+ w[15])
    var t = 16
    while t < 80 {
      round(a, b, c, &d, e, f, g, &h, k[t + 0] &+ expand(w, 0))
      round(h, a, b, &c, d, e, f, &g, k[t + 1] &+ expand(w, 1))
      round(g, h, a, &b, c, d, e, &f, k[t + 2] &+ expand(w, 2))
      round(f, g, h, &a, b, c, d, &e, k[t + 3] &+ expand(w, 3))
      round(e, f, g, &h, a, b, c, &d, k[t + 4] &+ expand(w, 4))
      round(d, e, f, &g, h, a, b, &c, k[t + 5] &+ expand(w, 5))
      round(c, d, e, &f, g, h, a, &b, k[t + 6] &+ expand(w, 6))
      round(b, c, d, &e, f, g, h, &a, k[t + 7] &+ expand(w, 7))
      round(a, b, c, &d, e, f, g, &h, k[t + 8] &+ expand(w, 8))
      round(h, a, b, &c, d, e, f, &g, k[t + 9] &+ expand(w, 9))
      round(g, h, a, &b, c, d, e, &f, k[t + 10] &+ expand(w, 10))
      round(f, g, h, &a, b, c, d, &e, k[t + 11] &+ expand(w, 11))
      round(e, f, g, &h, a, b, c, &d, k[t + 12] &+ expand(w, 12))
      round(d, e, f, &g, h, a, b, &c, k[t + 13] &+ expand(w, 13))
      round(c, d, e, &f, g, h, a, &b, k[t + 14] &+ expand(w, 14))
      round(b, c, d, &e, f, g, h, &a, k[t + 15] &+ expand(w, 15))
      t += 16
    }
    state[0] &+= a
    state[1] &+= b
    state[2] &+= c
    state[3] &+= d
    state[4] &+= e
    state[5] &+= f
    state[6] &+= g
    state[7] &+= h
  }
}
