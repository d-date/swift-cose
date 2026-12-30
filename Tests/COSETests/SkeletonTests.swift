import Testing

@testable import COSE

@Suite struct SkeletonTests {
  @Test func moduleBuilds() {
    _ = COSE.self
  }
}
