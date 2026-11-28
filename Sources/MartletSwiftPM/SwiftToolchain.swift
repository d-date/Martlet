import Foundation

public struct SwiftVersion: Comparable, Sendable, CustomStringConvertible {
  public let major: Int
  public let minor: Int
  public let patch: Int

  public init(major: Int, minor: Int, patch: Int) {
    self.major = major
    self.minor = minor
    self.patch = patch
  }

  public var description: String { "\(major).\(minor).\(patch)" }

  public static func < (lhs: SwiftVersion, rhs: SwiftVersion) -> Bool {
    (lhs.major, lhs.minor, lhs.patch) < (rhs.major, rhs.minor, rhs.patch)
  }
}

public struct SwiftToolchain {
  /// The version reported by `swift --version`, or nil when `swift` is missing, fails, or prints
  /// nothing of the form `Swift version X.Y(.Z)`.
  /// - Parameter cwd: Where to run it; toolchain managers such as swiftly choose the toolchain by
  ///   directory, so pass the directory later `swift` commands run in.
  public static func detect(
    runner: some ToolRunner,
    cwd: URL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
  ) async -> SwiftVersion? {
    guard let output = try? await runner.run("swift", ["--version"], cwd: cwd), output.status == 0 else {
      return nil
    }
    return parse(String(decoding: output.stdout + output.stderr, as: UTF8.self))
  }

  static func parse(_ text: String) -> SwiftVersion? {
    guard let marker = text.firstRange(of: "Swift version ") else { return nil }
    let numbers = text[marker.upperBound...].prefix { $0.isNumber || $0 == "." }
      .split(separator: ".", omittingEmptySubsequences: false).prefix(3).map { Int($0) }
    guard numbers.count >= 2, let major = numbers[0], let minor = numbers[1] else { return nil }
    let patch = numbers.count == 3 ? numbers[2] : 0
    guard let patch else { return nil }
    return SwiftVersion(major: major, minor: minor, patch: patch)
  }
}
