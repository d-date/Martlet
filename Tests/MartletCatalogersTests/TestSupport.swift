import Foundation

/// Loads a file from `Tests/Fixtures/<name>`. Located via `#filePath` so it works without test resources
/// on every platform; later tasks reuse it with paths such as `npm/package-lock-v3.json`.
func fixture(_ name: String, filePath: String = #filePath) throws -> Data {
  let fixtures = URL(fileURLWithPath: filePath)
    .deletingLastPathComponent().deletingLastPathComponent()
    .appendingPathComponent("Fixtures", isDirectory: true)
  return try Data(contentsOf: fixtures.appendingPathComponent(name))
}
