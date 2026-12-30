// ponytail: pure Swift because swift-crypto keeps SHAKE internal; swap to the platform API once one exists.
enum Keccak {
  private static let roundConstants: [UInt64] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a,
    0x8000_0000_8000_8000, 0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009, 0x0000_0000_0000_008a,
    0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089,
    0x8000_0000_0000_8003, 0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a, 0x8000_0000_8000_8081,
    0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
  ]

  /// SHAKE128 with a 32-byte output.
  static func shake128(_ input: UnsafeRawBufferPointer) -> [UInt8] { shake(input, rate: 168, outputLength: 32) }

  /// SHAKE256 with a 64-byte output.
  static func shake256(_ input: UnsafeRawBufferPointer) -> [UInt8] { shake(input, rate: 136, outputLength: 64) }

  /// `outputLength` must not exceed `rate`, so one squeeze covers it.
  private static func shake(_ input: UnsafeRawBufferPointer, rate: Int, outputLength: Int) -> [UInt8] {
    // 25 state lanes and a zero-padded tail block, all on the stack.
    withUnsafeTemporaryAllocation(of: UInt64.self, capacity: 25 + 21) { scratch in
      let state = scratch.baseAddress!
      let tail = UnsafeMutableRawPointer(state + 25)
      state.initialize(repeating: 0, count: 25)

      let full = input.count - input.count % rate
      var offset = 0
      while offset < full {
        absorb(state, input.baseAddress! + offset, rate)
        offset += rate
      }

      let remainder = input.count - full
      tail.initializeMemory(as: UInt8.self, repeating: 0, count: rate)
      if remainder > 0 { tail.copyMemory(from: input.baseAddress! + full, byteCount: remainder) }
      tail.storeBytes(of: 0x1F, toByteOffset: remainder, as: UInt8.self)
      tail.storeBytes(of: tail.load(fromByteOffset: rate - 1, as: UInt8.self) | 0x80, toByteOffset: rate - 1, as: UInt8.self)
      absorb(state, UnsafeRawPointer(tail), rate)

      var out = [UInt8](repeating: 0, count: outputLength)
      for i in 0..<outputLength {
        out[i] = UInt8(truncatingIfNeeded: state[i >> 3] >> UInt64(8 * (i & 7)))
      }
      return out
    }
  }

  @inline(__always)
  private static func absorb(_ state: UnsafeMutablePointer<UInt64>, _ block: UnsafeRawPointer, _ rate: Int) {
    for i in 0..<rate / 8 {
      state[i] ^= UInt64(littleEndian: block.loadUnaligned(fromByteOffset: i * 8, as: UInt64.self))
    }
    permute(state)
  }

  @inline(__always)
  private static func rotl(_ x: UInt64, _ n: UInt64) -> UInt64 { x &<< n | x &>> (64 - n) }

  private static func permute(_ s: UnsafeMutablePointer<UInt64>) {
    var a0 = s[0]
    var a1 = s[1]
    var a2 = s[2]
    var a3 = s[3]
    var a4 = s[4]
    var a5 = s[5]
    var a6 = s[6]
    var a7 = s[7]
    var a8 = s[8]
    var a9 = s[9]
    var a10 = s[10]
    var a11 = s[11]
    var a12 = s[12]
    var a13 = s[13]
    var a14 = s[14]
    var a15 = s[15]
    var a16 = s[16]
    var a17 = s[17]
    var a18 = s[18]
    var a19 = s[19]
    var a20 = s[20]
    var a21 = s[21]
    var a22 = s[22]
    var a23 = s[23]
    var a24 = s[24]
    roundConstants.withUnsafeBufferPointer { roundConstants in
      for round in 0..<24 {
        let c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20
        let c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21
        let c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22
        let c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23
        let c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24
        let d0 = c4 ^ rotl(c1, 1)
        let d1 = c0 ^ rotl(c2, 1)
        let d2 = c1 ^ rotl(c3, 1)
        let d3 = c2 ^ rotl(c4, 1)
        let d4 = c3 ^ rotl(c0, 1)
        let b0 = (a0 ^ d0)
        let b1 = rotl((a6 ^ d1), 44)
        let b2 = rotl((a12 ^ d2), 43)
        let b3 = rotl((a18 ^ d3), 21)
        let b4 = rotl((a24 ^ d4), 14)
        let b5 = rotl((a3 ^ d3), 28)
        let b6 = rotl((a9 ^ d4), 20)
        let b7 = rotl((a10 ^ d0), 3)
        let b8 = rotl((a16 ^ d1), 45)
        let b9 = rotl((a22 ^ d2), 61)
        let b10 = rotl((a1 ^ d1), 1)
        let b11 = rotl((a7 ^ d2), 6)
        let b12 = rotl((a13 ^ d3), 25)
        let b13 = rotl((a19 ^ d4), 8)
        let b14 = rotl((a20 ^ d0), 18)
        let b15 = rotl((a4 ^ d4), 27)
        let b16 = rotl((a5 ^ d0), 36)
        let b17 = rotl((a11 ^ d1), 10)
        let b18 = rotl((a17 ^ d2), 15)
        let b19 = rotl((a23 ^ d3), 56)
        let b20 = rotl((a2 ^ d2), 62)
        let b21 = rotl((a8 ^ d3), 55)
        let b22 = rotl((a14 ^ d4), 39)
        let b23 = rotl((a15 ^ d0), 41)
        let b24 = rotl((a21 ^ d1), 2)
        a0 = b0 ^ (~b1 & b2)
        a1 = b1 ^ (~b2 & b3)
        a2 = b2 ^ (~b3 & b4)
        a3 = b3 ^ (~b4 & b0)
        a4 = b4 ^ (~b0 & b1)
        a5 = b5 ^ (~b6 & b7)
        a6 = b6 ^ (~b7 & b8)
        a7 = b7 ^ (~b8 & b9)
        a8 = b8 ^ (~b9 & b5)
        a9 = b9 ^ (~b5 & b6)
        a10 = b10 ^ (~b11 & b12)
        a11 = b11 ^ (~b12 & b13)
        a12 = b12 ^ (~b13 & b14)
        a13 = b13 ^ (~b14 & b10)
        a14 = b14 ^ (~b10 & b11)
        a15 = b15 ^ (~b16 & b17)
        a16 = b16 ^ (~b17 & b18)
        a17 = b17 ^ (~b18 & b19)
        a18 = b18 ^ (~b19 & b15)
        a19 = b19 ^ (~b15 & b16)
        a20 = b20 ^ (~b21 & b22)
        a21 = b21 ^ (~b22 & b23)
        a22 = b22 ^ (~b23 & b24)
        a23 = b23 ^ (~b24 & b20)
        a24 = b24 ^ (~b20 & b21)
        a0 ^= roundConstants[round]

      }
    }
    s[0] = a0
    s[1] = a1
    s[2] = a2
    s[3] = a3
    s[4] = a4
    s[5] = a5
    s[6] = a6
    s[7] = a7
    s[8] = a8
    s[9] = a9
    s[10] = a10
    s[11] = a11
    s[12] = a12
    s[13] = a13
    s[14] = a14
    s[15] = a15
    s[16] = a16
    s[17] = a17
    s[18] = a18
    s[19] = a19
    s[20] = a20
    s[21] = a21
    s[22] = a22
    s[23] = a23
    s[24] = a24
  }
}
