import Foundation
import MartletCatalogers
import MartletCrypto
import MartletModel
import Testing

// A minimal detector that accepts files by extension and returns a fixed asset.
private struct FakeDetector: CryptoDetector {
  let name: String
  let ext: String
  let asset: CryptoAsset

  func accepts(_ path: RelativePath) -> Bool { path.lastComponent.hasSuffix(".\(ext)") }
  func detect(_ file: InputFile) -> CryptoDetection { CryptoDetection(assets: [asset]) }
}

@Suite struct CryptoScannerTests {
  private let aesSpec = Algorithms.aes(bits: 256, mode: .gcm)
  private let ed25519Spec = Algorithms.eddsa(curve: .ed25519)

  @Test func detectsAssetsAcrossFiles() async {
    // Two files, same asset → merged to one with two occurrences.
    let asset1 = aesSpec.asset(
      [.encrypt], at: CryptoOccurrence(path: RelativePath("a.swift"), line: 1),
      provider: Providers.swiftCrypto)
    let asset2 = aesSpec.asset(
      [.decrypt], at: CryptoOccurrence(path: RelativePath("b.swift"), line: 2),
      provider: Providers.cryptoKit)
    let det = FakeDetector(name: "fake", ext: "swift", asset: asset1)
    let det2 = FakeDetector(name: "fake2", ext: "swift", asset: asset2)
    let fs = InMemoryFileSystem(["a.swift": "code", "b.swift": "code"])
    let files = [RelativePath("a.swift"), RelativePath("b.swift")]
    let result = await CryptoScanner.scan(files: files, fileSystem: fs, detectors: [det, det2])
    let merged = result.inventory.assets[.algorithm("AES-256-GCM")]
    #expect(merged != nil)
    #expect(merged?.occurrences.count == 2)
    #expect(result.diagnostics.isEmpty)
  }

  @Test func skipsFilesAboveSizeLimit() async {
    let bigData = Data(repeating: 0, count: CryptoScanner.maxFileBytes + 1)
    let asset = aesSpec.asset([], at: CryptoOccurrence(path: RelativePath("big.swift")))
    let det = FakeDetector(name: "swift", ext: "swift", asset: asset)
    let fs = InMemoryFileSystem(["big.swift": String(repeating: "x", count: 10)])
    // Override with a file system that returns oversize data.
    let largefs = LargeFileSystem(data: bigData)
    let result = await CryptoScanner.scan(
      files: [RelativePath("big.swift")], fileSystem: largefs, detectors: [det])
    #expect(result.inventory.assets.isEmpty)
    #expect(result.diagnostics.count == 1)
    #expect(result.diagnostics[0].severity == .note)
    #expect(result.diagnostics[0].message.contains("MiB"))
  }

  @Test func noDetectorAcceptsFile() async {
    let asset = aesSpec.asset([], at: CryptoOccurrence(path: RelativePath("readme.md")))
    let det = FakeDetector(name: "swift", ext: "swift", asset: asset)
    let fs = InMemoryFileSystem(["readme.md": "# Readme"])
    let result = await CryptoScanner.scan(
      files: [RelativePath("readme.md")], fileSystem: fs, detectors: [det])
    #expect(result.inventory.assets.isEmpty)
    #expect(result.diagnostics.isEmpty)
  }

  @Test func deterministic() async {
    let asset = aesSpec.asset(
      [.encrypt], at: CryptoOccurrence(path: RelativePath("a.swift"), line: 1))
    let det = FakeDetector(name: "swift", ext: "swift", asset: asset)
    let fs = InMemoryFileSystem(["a.swift": "code", "b.swift": "other"])
    let files = [RelativePath("a.swift"), RelativePath("b.swift")]
    let r1 = await CryptoScanner.scan(files: files, fileSystem: fs, detectors: [det])
    let r2 = await CryptoScanner.scan(files: files, fileSystem: fs, detectors: [det])
    #expect(r1.inventory == r2.inventory)
    #expect(r1.diagnostics == r2.diagnostics)
  }
}

// A file system that always returns a fixed (oversize) Data regardless of path.
private struct LargeFileSystem: ReadOnlyFileSystem {
  let data: Data

  func read(_ p: RelativePath) throws -> Data { data }
  func exists(_ p: RelativePath) -> Bool { true }
  func walk(excluding: ExcludeRules) throws -> WalkResult { WalkResult(files: []) }
}

// Fails every unbounded `read`; serves the bounded `readRegularFile` (or throws, if `fail`).
private struct TestError: Error {}

private struct BoundedOnlyFileSystem: ReadOnlyFileSystem {
  let data: Data
  let fail: Bool

  func read(_ p: RelativePath) throws -> Data { throw TestError() }
  func readRegularFile(_ p: RelativePath, maxBytes: Int) throws -> Data {
    if fail { throw TestError() }
    return data
  }
  func exists(_ p: RelativePath) -> Bool { true }
  func walk(excluding: ExcludeRules) throws -> WalkResult { WalkResult(files: []) }
}

// Honours `maxBytes` the way the real disk-backed file system does.
private struct LimitEnforcingFileSystem: ReadOnlyFileSystem {
  let data: Data

  func read(_ p: RelativePath) throws -> Data { throw TestError() }
  func readRegularFile(_ p: RelativePath, maxBytes: Int) throws -> Data {
    guard data.count <= maxBytes else {
      throw FileSystemError(message: "Larger than \(maxBytes) bytes", isTooLarge: true)
    }
    return data
  }
  func exists(_ p: RelativePath) -> Bool { true }
  func walk(excluding: ExcludeRules) throws -> WalkResult { WalkResult(files: []) }
}

@Suite struct CryptoScannerReadTests {
  private let asset = Algorithms.aes(bits: 256, mode: .gcm).asset(
    [], at: CryptoOccurrence(path: RelativePath("a.swift")))

  @Test func readFailureIsAWarning() async {
    let det = FakeDetector(name: "swift", ext: "swift", asset: asset)
    let result = await CryptoScanner.scan(
      files: [RelativePath("a.swift")], fileSystem: BoundedOnlyFileSystem(data: Data(), fail: true),
      detectors: [det])
    #expect(result.inventory.assets.isEmpty)
    #expect(result.diagnostics.count == 1)
    #expect(result.diagnostics[0].severity == .warning)
    #expect(result.diagnostics[0].source == RelativePath("a.swift"))
  }

  @Test func readsThroughTheBoundedHelper() async {
    let det = FakeDetector(name: "swift", ext: "swift", asset: asset)
    let result = await CryptoScanner.scan(
      files: [RelativePath("a.swift")],
      fileSystem: BoundedOnlyFileSystem(data: Data("code".utf8), fail: false), detectors: [det])
    #expect(result.inventory.assets.count == 1)
    #expect(result.diagnostics.isEmpty)
  }

  @Test func fileFarAboveLimitIsASizeNoteNotAReadWarning() async {
    let det = FakeDetector(name: "swift", ext: "swift", asset: asset)
    let big = Data(repeating: 0, count: CryptoScanner.maxFileBytes + 2)
    let result = await CryptoScanner.scan(
      files: [RelativePath("a.swift")], fileSystem: LimitEnforcingFileSystem(data: big), detectors: [det])
    #expect(result.diagnostics.count == 1)
    #expect(result.diagnostics[0].severity == .note)
    #expect(result.diagnostics[0].message.contains("MiB"))
  }
}
