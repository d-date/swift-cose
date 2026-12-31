// swift-tools-version: 6.4
import Foundation
import PackageDescription

// SwiftPM names a path dependency after its directory, which differs between checkouts.
let cosePackage = URL(fileURLWithPath: Context.packageDirectory).deletingLastPathComponent().lastPathComponent

let package = Package(
  name: "swift-cose-benchmarks",
  platforms: [.macOS(.v15)],
  dependencies: [
    .package(path: ".."),
    .package(url: "https://github.com/d-date/swift-cbor.git", revision: "c0850e6df6313c992106e0104283026177959812"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.0"),
    .package(url: "https://github.com/ordo-one/benchmark.git", from: "1.47.1"),
  ],
  targets: [
    .executableTarget(
      name: "COSEBenchmarks",
      dependencies: [
        .product(name: "COSE", package: cosePackage),
        .product(name: "CWT", package: cosePackage),
        .product(name: "CBOR", package: "swift-cbor"),
        .product(name: "Crypto", package: "swift-crypto"),
        .product(name: "Benchmark", package: "benchmark"),
      ],
      path: "Benchmarks/COSEBenchmarks",
      plugins: [.plugin(name: "BenchmarkPlugin", package: "benchmark")]
    )
  ]
)
