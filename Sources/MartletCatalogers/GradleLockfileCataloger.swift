import Foundation
import MartletModel

/// Reads `gradle.lockfile` (Gradle's project-level dependency lock file) into a flat component list.
///
/// Each `group:artifact:version=configurations` line becomes one Maven-purl component.
/// The file has no dependency graph, so every component is a root and completeness is incomplete.
public struct GradleLockfileCataloger: Cataloger {
  public init() {}

  public var ecosystem: Ecosystem { .gradle }

  public func accepts(_ path: RelativePath) -> Bool {
    path.lastComponent == "gradle.lockfile"
  }

  public func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    guard let content = String(data: file.data, encoding: .utf8) else {
      throw CatalogerError.malformed("gradle.lockfile: not valid UTF-8")
    }

    var components: [ComponentID: Component] = [:]

    for rawLine in content.split(separator: "\n", omittingEmptySubsequences: false) {
      let line = rawLine.trimmingCharacters(in: .whitespaces)
      if line.isEmpty || line.hasPrefix("#") { continue }
      // `empty=configs` marks configurations with no locked dependencies — not a component.
      if line.hasPrefix("empty=") { continue }

      guard let eqIndex = line.firstIndex(of: "=") else {
        throw CatalogerError.malformed("gradle.lockfile: malformed line '\(line)'")
      }

      let coordinate = String(line[..<eqIndex])
      let configsString = String(line[line.index(after: eqIndex)...])

      // group:artifact:version — split at the first two colons.
      let parts = coordinate.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false)
        .map(String.init)
      guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty }) else {
        throw CatalogerError.malformed("gradle.lockfile: malformed line '\(line)'")
      }
      let (group, artifact, version) = (parts[0], parts[1], parts[2])

      let configs = configsString.isEmpty ? [] : configsString.split(separator: ",").map(String.init)
      // A component present in at least one non-test configuration is required.
      let scope: Scope = !configs.isEmpty && configs.allSatisfy(Self.isTestConfiguration) ? .optional : .required

      let purl = PackageURL.maven(group: group, artifact: artifact, version: version)
      let id = ComponentID.purl(purl)
      // Duplicate coordinates in the same file are unexpected; first occurrence wins.
      if components[id] == nil {
        components[id] = Component(
          id: id, purl: purl, name: artifact, version: version,
          scope: scope, foundIn: [file.path])
      }
    }

    let sorted = components.values.sorted { $0.id < $1.id }
    return CatalogResult(
      ecosystem: .gradle, source: file.path, roots: sorted.map(\.id),
      components: sorted, edges: [:],
      completeness: .incomplete(reason: "gradle.lockfile has no dependency graph"))
  }
}

// MARK: - Test configuration detection

extension GradleLockfileCataloger {
  /// Returns true when `name` is a Gradle or AGP test-only configuration.
  ///
  /// Covered names (Gradle Java plugin and AGP):
  /// - `test*`: testCompileClasspath, testRuntimeClasspath, testImplementation, testRuntimeOnly,
  ///   testAnnotationProcessor, testCompileOnly, testFixturesCompileClasspath, …
  /// - `androidTest*`: androidTestImplementation, androidTestRuntimeOnly, …
  /// - `*UnitTest*`: debugUnitTestRuntimeClasspath, releaseUnitTestCompileClasspath, …
  /// - `*AndroidTest*`: debugAndroidTestCompileClasspath, debugAndroidTestRuntimeClasspath, …
  public static func isTestConfiguration(_ name: String) -> Bool {
    name.hasPrefix("test") || name.hasPrefix("androidTest")
      || name.contains("UnitTest") || name.contains("AndroidTest")
  }
}
