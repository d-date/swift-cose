import Foundation
import Testing

@testable import COSE

/// Known answers for the RFC 9054 hashes. The patterned rows are the bytes
/// `(i * 7 + 3) & 0xFF`, with digests from Python's hashlib at block-size edges.
@Suite struct HashTests {
  static func pattern(_ count: Int) -> Data {
    Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 3) })
  }

  static let patterned: [(COSEAlgorithm, Int, String)] = [
    (.sha512Truncated256, 0, "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"),
    (.sha512Truncated256, 1, "05b577a248fe933b7c4cdaf4a50e9d61eb8cba9f86c4ad546ac25a0341128ed6"),
    (.sha512Truncated256, 111, "32889a63b00e93a91df09b4292875c8e9ea2d30e482b2f5ab713396275e9378b"),
    (.sha512Truncated256, 112, "468a00c6f938065156bfddf56b22592f569052587264673bc893e92cd1953953"),
    (.sha512Truncated256, 113, "0a4f8ecb061610ba8fa2bf8ad1e8928dd76c18d1bfde92d2a9ce469e4d5cc973"),
    (.sha512Truncated256, 127, "b7c1bcb3d1d523364187e023ee03210674ee05a8fd54d40aad07ecf6bdfe4c8c"),
    (.sha512Truncated256, 128, "5e14bd0208397b56f5f1b3afb8e48bfcce3c7312684a46bbe9b210503680e547"),
    (.sha512Truncated256, 129, "6c92b5cdba34ee8137d902ba15d4f6246bb2a07c0fef5a0fa536bc8d8db0390f"),
    (.sha512Truncated256, 239, "a532f50742de4eeb13a3cf3f57e1bb0419b808f98dab375663370328f155a7db"),
    (.sha512Truncated256, 240, "50bf285d854644fdb23f955a2f6b19ee739082647901b3355c2f57815d9a6af6"),
    (.sha512Truncated256, 255, "faab43ae0726ce1520bc06f2b50fa5844d546985059b8db7141fe7f22e4a7b86"),
    (.sha512Truncated256, 256, "5d6e635d08163e8321c1d7fb565fe1d422f1fd851200f9ad16f90edb1c0b84aa"),
    (.sha512Truncated256, 257, "85c0aa4e7dfee3ec7f5c8b73b95696e93d5e7f798a82505bc91668b34082a9fe"),
    (.sha512Truncated256, 1000, "14271b3d36ca983ae2da2693d995fe68412c0bd5394ec2f05b763586db6e24fd"),
    (.sha512Truncated256, 4099, "c8b9846c83396002853830b176537559cb076c397618dc4df0466e44701b8a0a"),
    (.shake128, 0, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
    (.shake128, 1, "776915233d1e79097718e09db209efa466affa24d35c78e7a1f80cf4ebb6c28b"),
    (.shake128, 135, "c46af4f9a43a25a3f21d90f6a131ff3ed6944306e8c29a7c03f7e237e42c7e0c"),
    (.shake128, 136, "c9b065cf999862c0c15d02ffa9450e5bf9b57d8457e3a366700de35043f450b4"),
    (.shake128, 137, "4bd0a672017e58746a1d4c98e2474ce03edf72679bb40f9613070cff215ae1b7"),
    (.shake128, 167, "bb961bb015521037905f9baf69ce60dd3ba73f6ead09a559c8d8a85e10753bca"),
    (.shake128, 168, "d4f73f3b6c4b72d05f45ed1f80b5774409f9cf336fc202bffa42ac38a6d3fbee"),
    (.shake128, 169, "30454dd0f630ab1bb8fada554060d54012efdbb8e782d013f83a16af1282ca81"),
    (.shake128, 335, "d7b9f9df93b966dae4b874b4ba7c8199f5bddf5cbad40fd713ad555f7596ced7"),
    (.shake128, 336, "bcac93c8c1c863cf4dde7427a5ff18bab6095ee9ef873057365539a4b34d9f23"),
    (.shake128, 337, "a8953cbd0a39b255b0ce239fc3ff819ce3928cf0d1bd40f04df4b2a4d32cebae"),
    (.shake128, 1000, "e666e4224e1a10753e9267e04c93764c4380baad17313529724720d9fca679af"),
    (.shake128, 4099, "cb04de0dd4bfe59fa61cb0be406a677f2e6776c4ae9a33aaba3f9bb56fd2926c"),
    (.shake256, 0, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"),
    (.shake256, 1, "db4252337900d8ab7f609d170135d459a6798945d5a574d4a9db7b623c754d078fb2239762994969a1f372801817bb304f5b549a6bb5cb7c69950c5f439caf19"),
    (.shake256, 135, "0213fc98352f009fafdf8ee1ea36391485a85aa6f6c07a5cd81266d21eb17f9af3e3a6aa4a5e03793be3a4da4ba01c438b689164fc6bebb290eb372bfecd569d"),
    (.shake256, 136, "c00f43811e5b4a38e14e3c06d8a5ce34115a19cd604ce5bac6c3823b76046d5c6b149f173bef3089dbfe66774f9723bc344ecbaa7e9674df4ceb8558811423c5"),
    (.shake256, 137, "3c983983487bcbe74feba53b35bb1e05812379cb4116d9761f78d2ce3177866edc88e750bfaf43bd31ccd052078d97406fbfca21145c09c8d9bd1e81cd443e31"),
    (.shake256, 167, "89a2450c9785e8a01d1baca6b7023479d3a0de33c757a9a584ec84714894c3b774b2960a6ae3a2f5f6e277b9b01f5b1a3ec0499d93b7d76d0b856e0d53fc1ad0"),
    (.shake256, 168, "8e824d0df5f99be40bd0c4ee530e2b409a7c7713aba1ee96c56fb7f35729504e05dc6f8adb84b7e89d9b7de9c8e87f491c4c35e7d16173e4a986d26992d9c196"),
    (.shake256, 169, "e76eaecce9983b4be8a8b9cd8b5a457e9b6995449ad142af68a83a0e171e52bb638feadda7d5732e1596f07e6a05e58b8668c23733ebf58ae88f783f6bbef4eb"),
    (.shake256, 271, "bcb97927f18cf6a655d69f2eae4345f8899213b35283d8fc5bca40dca12fdc1cc00f04a8fd4d28b0945e3351b3be2acd1253a60cb82178b40879f431bb9a6481"),
    (.shake256, 272, "fbb7df100461f5db3224c3b715603b5a52f92bd0f761d9361d4aa0613d47033bc8d8f05b01b30fe0cb993f1d67031226e657bcd1ac47b91c40cbbe31818a1f0d"),
    (.shake256, 273, "d01f8849ec840a934bacdae9e04bde8a676d6fbe4751deb78ac32ba288476271c500b6f7baca49003283565e8ff2df6f9e5e23e6152f706fb3d57b767e193861"),
    (.shake256, 1000, "980bf59987a720e516297296f92a27bba960e48a40bd01a0415b2e5dee26313d0a3f3ce47abe9e0f73cf74dc4fe68a5d51259bda988fa50fe68735dcda7edc52"),
    (.shake256, 4099, "0cab7cd950486c875fb1b3df3bf0398e6f6e68d4a601fbc36a76645c0e744cbcc933b500736e3664e981739d4d5a29f604c749131554ae68586384c2b5f43a44"),
  ]

  @Test(arguments: patterned)
  func patternedInputs(algorithm: COSEAlgorithm, length: Int, expected: String) throws {
    #expect(try algorithm.digest(of: Self.pattern(length)) == hex(expected), "\(algorithm) over \(length) bytes")
  }

  static let known: [(COSEAlgorithm, Data, String)] = [
    (.sha1, Data("abc".utf8), "a9993e364706816aba3e25717850c26c9cd0d89d"),
    (.sha256, Data("abc".utf8), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (.sha256Truncated64, Data("abc".utf8), "ba7816bf8f01cfea"),
    (.sha384, Data("abc".utf8), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    (.sha512, Data("abc".utf8), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    (.sha512Truncated256, Data("abc".utf8), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"),
    (.shake128, Data("abc".utf8), "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
    (.shake256, Data("abc".utf8), "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"),
    (.shake128, Data(repeating: 0xA3, count: 200), "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037"),
    (.shake256, Data(repeating: 0xA3, count: 200), "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b"),
  ]

  @Test(arguments: known)
  func knownAnswers(algorithm: COSEAlgorithm, input: Data, expected: String) throws {
    #expect(try algorithm.digest(of: input) == hex(expected), "\(algorithm)")
  }

  @Test func emptyInputOnTheSwiftCryptoHashes() throws {
    #expect(try COSEAlgorithm.sha1.digest(of: Data()) == hex("da39a3ee5e6b4b0d3255bfef95601890afd80709"))
    #expect(try COSEAlgorithm.sha256.digest(of: Data()) == hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
  }

  @Test func digestLengthsMatchTheOutputs() throws {
    for algorithm: COSEAlgorithm in [.sha1, .sha256Truncated64, .sha256, .sha512Truncated256, .shake128, .sha384, .sha512, .shake256] {
      #expect(algorithm.isHash)
      #expect(try algorithm.digest(of: Data("x".utf8)).count == algorithm.digestLength)
    }
  }

  @Test func onlySHA1AndSHA256Truncated64AreFilterOnly() {
    #expect(COSEAlgorithm.sha1.isFilterOnly)
    #expect(COSEAlgorithm.sha256Truncated64.isFilterOnly)
    for algorithm: COSEAlgorithm in [.sha256, .sha512Truncated256, .shake128, .sha384, .sha512, .shake256] {
      #expect(!algorithm.isFilterOnly, "\(algorithm)")
    }
  }

  @Test func otherAlgorithmsAreUnsupported() {
    for algorithm: COSEAlgorithm in [.es256, .hmacSHA256, "SHA-256", 0] {
      #expect(!algorithm.isHash)
      #expect(throws: COSEError.unsupportedAlgorithm(algorithm)) { try algorithm.digest(of: Data()) }
    }
  }
}
