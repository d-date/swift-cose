import Benchmark
import COSE
import Crypto

import Foundation
import Synchronization

/// Work and error counts of one benchmark, printed to stderr once it has run so that a benchmark that does nothing, or fails, shows.
final class Tally: Sendable {
  let runs = Atomic(0)
  let work = Atomic(0)
  let errors = Atomic(0)

  func report(_ name: String) {
    let counts = "runs=\(runs.load(ordering: .relaxed)) sum=\(work.load(ordering: .relaxed)) errors=\(errors.load(ordering: .relaxed))"
    FileHandle.standardError.write(Data("work \(name) \(counts)\n".utf8))
  }
}

func fail(_ message: String) -> Never {
  FileHandle.standardError.write(Data((message + "\n").utf8))
  exit(1)
}

/// Builds a case on first use, inside the benchmark, so that listing benchmarks costs nothing and a process that runs one benchmark holds the data of that one workload only. Before the first timed run it checks that the fixture is the one expected, that the workload returns the work expected, and that a tampered message is refused.
final class Lazy {
  let name: String
  let build: () -> Case
  let expectedDigest: UInt64
  private var built: Case?

  init(_ name: String, expectedDigest: UInt64, build: @escaping () -> Case) {
    self.name = name
    self.expectedDigest = expectedDigest
    self.build = build
  }

  func get() -> Case {
    if let built { return built }
    let made = build()
    if made.digest != expectedDigest { fail("\(name): fixture digest \(made.digest), expected \(expectedDigest)") }
    do {
      let work = try made.verify()
      if work != made.expectedWork { fail("\(name): verify returned \(work), expected \(made.expectedWork)") }
      if try made.bare() != made.expectedWork { fail("\(name): bare returned a different work than verify") }
      if let null = made.nullCrypto, try null() != made.expectedWork { fail("\(name): null-crypto verify returned a different work") }
    } catch { fail("\(name): \(error)") }
    if let tampered = made.tampered, (try? tampered()) != nil { fail("\(name): a tampered message was accepted") }
    built = made
    return made
  }
}

/// Whether this process only counts retains, releases and object allocations, which `COSE_BENCH_ARC` asks for; the runtime hooks that count them slow every retain and release, so a process that counts them measures nothing else.
let countsARC = ProcessInfo.processInfo.environment["COSE_BENCH_ARC"] != nil

let metrics: [BenchmarkMetric] =
  countsARC
  ? [.retainCount, .releaseCount, .objectAllocCount]
  : [.wallClock, .mallocCountTotal, .mallocBytesCount, .peakMemoryResident, .instructions]

/// Workloads that also run as `<name>-k`, 1000 calls per measurement, so that a change of a few instructions or nanoseconds per call shows; every metric of a `-k` row covers the 1000 calls.
let batched: Set<String> = [
  "8a-encrypt0/verify", "8a-encrypt0/null", "8b-encrypt-direct/verify", "8b-encrypt-direct/null", "9b-cwt-encrypt0/verify", "9b-cwt-encrypt0/null",
  "10a-cwt-encrypt/verify", "10a-cwt-encrypt/null", "11-encrypt0-baseiv/verify", "11-encrypt0-baseiv/null", "11-encrypt0-baseiv/sealnull",
  "12-encrypt0-partialiv/verify", "12-encrypt0-partialiv/null",
]

func register(_ name: String, _ body: @escaping () throws -> Int) {
  register(name, scalingFactor: .one, body)
  if batched.contains(name) { register(name + "-k", scalingFactor: .kilo, body) }
}

private func register(_ name: String, scalingFactor: BenchmarkScalingFactor, _ body: @escaping () throws -> Int) {
  let tally = Tally()
  Benchmark(
    name,
    configuration: .init(
      metrics: metrics,
      warmupIterations: 3,
      scalingFactor: scalingFactor,
      maxDuration: countsARC ? .milliseconds(300) : .seconds(2),
      maxIterations: countsARC ? 500 : 10_000
    )
  ) { benchmark in
    for _ in benchmark.scaledIterations {
      do {
        let result = try body()
        tally.runs.wrappingAdd(1, ordering: .relaxed)
        tally.work.wrappingAdd(result, ordering: .relaxed)
        blackHole(result)
      } catch {
        tally.errors.wrappingAdd(1, ordering: .relaxed)
      }
    }
  } teardown: {
    tally.report(name)
  }
}

func registerCase(_ name: String, digest: UInt64, null: Bool = true, build: @escaping () -> Case) {
  let lazy = Lazy(name, expectedDigest: digest, build: build)
  register("\(name)/verify") { try lazy.get().verify() }
  register("\(name)/bare") { try lazy.get().bare() }
  register("\(name)/parse") { try lazy.get().parse() }
  register("\(name)/cbor") { try lazy.get().decode() }
  if null { register("\(name)/null") { try lazy.get().nullCrypto!() } }
}

func head(_ digest: Data) -> UInt64 {
  digest.prefix(8).reduce(0) { $0 << 8 | UInt64($1) }
}

func registerHash(_ size: Int, _ label: String) {
  let sizeName = "7-hash-\(label)"
  let hashes: [(String, UInt64, @Sendable ([UInt8]) throws -> Data)] = [
    ("sha512-256", HashExpectations.sha512t256[label]!, { try COSEAlgorithm.sha512Truncated256.digest(of: $0) }),
    ("shake128", HashExpectations.shake128[label]!, { try COSEAlgorithm.shake128.digest(of: $0) }),
    ("shake256", HashExpectations.shake256[label]!, { try COSEAlgorithm.shake256.digest(of: $0) }),
    ("crypto-sha256", HashExpectations.sha256[label]!, { Data(SHA256.hash(data: $0)) }),
    ("crypto-sha512", HashExpectations.sha512[label]!, { Data(SHA512.hash(data: $0)) }),
  ]
  for (name, expected, run) in hashes {
    let full = "\(sizeName)/\(name)"
    final class Input { var bytes: [UInt8]? }
    let input = Input()
    register(full) {
      if input.bytes == nil {
        var rng = SplitMix64(state: 0x4A5_0000 &+ UInt64(size))
        input.bytes = Array(rng.bytes(size))
        if head(try run(input.bytes!)) != expected { fail("\(full): digest \(head(try run(input.bytes!))), expected \(expected)") }
      }
      return Int(truncatingIfNeeded: head(try run(input.bytes!)))
    }
  }
}

let benchmarks: @Sendable () -> Void = {
  registerCase("1-issuerauth", digest: Expectations.issuerAuth) { Fixtures.issuerAuth() }
  registerCase("2-devicemac", digest: Expectations.deviceMac) { Fixtures.deviceMac() }
  registerCase("3-devicesignature", digest: Expectations.deviceSignature) { Fixtures.deviceSignature() }
  registerCase("4a-ed25519", digest: Expectations.ed25519) { Fixtures.ed25519() }
  if #available(macOS 26, *) {
    registerCase("4b-mldsa65", digest: Expectations.mldsa65) { Fixtures.mldsa65() }
  }
  registerCase("5a-key", digest: Expectations.key, null: false) { Fixtures.key() }
  registerCase("5b-keyset", digest: Expectations.keySet, null: false) { Fixtures.keySet() }
  registerCase("6-cwt", digest: Expectations.cwt) { Fixtures.cwt() }
  registerHash(1024, "1KiB")
  registerHash(1 << 20, "1MiB")
  registerEncryption()
}
