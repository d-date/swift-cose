// swift-tools-version: 6.4
import PackageDescription

let package = Package(
  name: "swift-cose",
  platforms: [
    .iOS(.v16),
    .macOS(.v13),
    .tvOS(.v16),
    .watchOS(.v9),
    .visionOS(.v1),
  ],
  products: [
    .library(name: "COSE", targets: ["COSE"]),
    .library(name: "CWT", targets: ["CWT"]),
  ],
  dependencies: [
    .package(url: "https://github.com/d-date/swift-cbor.git", revision: "c0850e6df6313c992106e0104283026177959812"),
    .package(url: "https://github.com/apple/swift-crypto.git", from: "5.0.0"),
  ],
  targets: [
    .target(
      name: "COSE",
      dependencies: [
        .product(name: "CBOR", package: "swift-cbor"),
        .product(name: "Crypto", package: "swift-crypto"),
      ]
    ),
    .target(
      name: "CWT",
      dependencies: [
        "COSE",
        .product(name: "CBOR", package: "swift-cbor"),
      ]
    ),
    .testTarget(name: "COSETests", dependencies: ["COSE"], exclude: ["Vectors"]),
    .testTarget(
      name: "CWTTests",
      dependencies: ["CWT", "COSE", .product(name: "CBOR", package: "swift-cbor"), .product(name: "Crypto", package: "swift-crypto")],
      exclude: ["Vectors"]
    ),
    .executableTarget(name: "FuzzCOSE", dependencies: ["COSE", "CWT", .product(name: "Crypto", package: "swift-crypto")]),
    .testTarget(name: "FuzzCOSETests", dependencies: ["FuzzCOSE"]),
  ]
)
