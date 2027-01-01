import Foundation
import Testing

@testable import FuzzCOSE

@Suite struct FuzzCOSEReplayTests {
  static let corpus: [URL] = {
    let directory = URL(filePath: #filePath)
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .appending(path: "Fuzz/Corpus/FuzzCOSE")
    let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
    let seeds = files.filter { !$0.lastPathComponent.hasPrefix(".") }.sorted { $0.path < $1.path }
    // An empty list would pass without replaying anything; the directory fails to read.
    return seeds.isEmpty ? [directory] : seeds
  }()

  /// Runs on a thread with the main thread's stack size, as under libFuzzer.
  /// Under WASI it runs on the main stack, since wasip1 has no threads.
  @Test(arguments: corpus)
  func replay(_ input: URL) async throws {
    let bytes = [UInt8](try Data(contentsOf: input))
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
      let thread = Thread {
        _ = bytes.withUnsafeBufferPointer { buffer in
          fuzzCOSE(buffer.baseAddress ?? UnsafePointer(bitPattern: 1)!, buffer.count)
        }
        continuation.resume()
      }
      thread.stackSize = 8 << 20
      #if os(WASI)
        thread.main()
      #else
        thread.start()
      #endif
    }
  }
}
