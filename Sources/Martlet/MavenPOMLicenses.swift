import Foundation
import MartletCatalogers
import MartletLicenses
import MartletModel

/// Declares Maven components' licenses from the POMs Gradle keeps in its cache. Nothing is downloaded.
public enum MavenPOMLicenses {
  /// Largest POM read; a larger one is reported and not used.
  public static let maxPOMBytes = 1_048_576

  /// `r` with a declared license on each Maven component of a Gradle result that declares none, read from
  /// `caches/modules-2/files-2.1/<group>/<artifact>/<version>/*/<artifact>-<version>.pom` in
  /// `gradleUserHome`. A POM without `<license>` entries takes its parent's, looked up in the cache the
  /// same way. The license is the one SPDX ID `LicenseReference` gives every entry; any other set of
  /// entries declares nothing. Every cached copy of a POM must give the same result, and each entry of the
  /// version directory is a copy. A POM or parent not in the cache adds nothing. A copy that cannot be
  /// read (an entry that is not one ASCII path segment or not a directory Martlet can list, or a POM that is
  /// not read), or copies that declare different licenses, add a note.
  public static func enrich(_ r: CatalogResult, gradleUserHome: LocalFileSystem?) -> CatalogResult {
    guard let gradleUserHome, r.ecosystem == .gradle else { return r }
    var cache = Cache(home: gradleUserHome, source: r.source)
    var changed = false
    let components = r.components.map { c in
      guard c.license?.declared == nil, let purl = c.purl, purl.type == .maven,
        let coordinate = Coordinate(group: purl.namespace, artifact: purl.name, version: purl.version),
        let declared = cache.license(coordinate)
      else { return c }
      var enriched = c
      enriched.license = LicenseInfo(
        declared: declared, concluded: c.license?.concluded, inconclusive: c.license?.inconclusive ?? false)
      changed = true
      return enriched
    }
    guard changed || !cache.notes.isEmpty else { return r }
    return r.replacing(components: components).adding(diagnostics: cache.notes)
  }

  /// The one SPDX ID every entry names, or nil.
  static func declared(_ licenses: [MavenPOM.License]) -> String? {
    let ids = Set(licenses.map { LicenseReference.spdxID(name: $0.name, url: $0.url) })
    return ids.count == 1 ? ids.first! : nil
  }
}

/// `group:artifact:version`, each part one ASCII path segment, so it cannot leave the cache directory, nor
/// reach another coordinate's directory when paths are read in NFC.
struct Coordinate: Hashable, CustomStringConvertible {
  let group: String
  let artifact: String
  let version: String

  init?(group: String?, artifact: String?, version: String?) {
    guard let group, let artifact, let version, [group, artifact, version].allSatisfy(Self.isSegment) else {
      return nil
    }
    self.group = group
    self.artifact = artifact
    self.version = version
  }

  static func isSegment(_ s: String) -> Bool {
    !s.isEmpty && s != "." && s != ".." && s.unicodeScalars.allSatisfy(\.isASCII) && !s.contains { "/\\:\0".contains($0) }
  }

  var description: String { "\(group):\(artifact):\(version)" }
}

/// Each coordinate's declared license, read once per result.
private struct Cache {
  let home: LocalFileSystem
  let source: RelativePath
  var notes: [Diagnostic] = []
  private var known: [Coordinate: String?] = [:]
  /// Coordinates being read, so a parent cycle ends.
  private var reading: Set<Coordinate> = []

  init(home: LocalFileSystem, source: RelativePath) {
    self.home = home
    self.source = source
  }

  mutating func license(_ c: Coordinate) -> String? {
    if let license = known[c] { return license }
    guard reading.insert(c).inserted else { return nil }
    defer { reading.remove(c) }
    let name = "\(c.artifact)-\(c.version).pom"
    let dir = RelativePath("caches/modules-2/files-2.1/\(c.group)/\(c.artifact)/\(c.version)")
    var copies: Set<String?> = []
    for copy in home.entryNames(in: dir) {
      do {
        guard Coordinate.isSegment(copy) else { throw FileSystemError(message: "Unsafe path: \(dir.string)/\(copy)") }
        guard try home.directoryEntryNames(in: dir.appending(copy)).contains(name) else { continue }
        let data = try home.readRegularFile(dir.appending(copy).appending(name), maxBytes: MavenPOMLicenses.maxPOMBytes)
        let pom = try MavenPOM(parsing: data)
        copies.insert(
          pom.licenses.isEmpty
            ? pom.parent.flatMap { Coordinate(group: $0.groupID, artifact: $0.artifactID, version: $0.version) }
              .flatMap { license($0) }
            : MavenPOMLicenses.declared(pom.licenses))
      } catch {
        copies.insert(nil)
        let reason = (error as? FileSystemError)?.message ?? "\(dir.string)/\(copy)/\(name): \(plainDescription(error))"
        notes.append(Diagnostic(severity: .note, source: source, message: "POM not read in the Gradle cache: \(reason)"))
      }
    }
    let licenses = copies.compactMap { $0 }.sorted()
    if licenses.count > 1 {
      notes.append(
        Diagnostic(
          severity: .note, source: source,
          message: "Cached POMs of \(c) declare different licenses: " + licenses.joined(separator: ", ")))
    }
    let license = copies.count == 1 ? copies.first! : nil
    known[c] = .some(license)
    return license
  }
}
