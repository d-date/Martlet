import Foundation
import MartletCatalogers
import MartletLicenses
import MartletModel

/// Concludes components' licenses from the license files in their package directories.
public enum LicenseEnricher {
  /// Largest license file read; a larger one is reported and not matched.
  public static let maxLicenseFileBytes = 1_048_576

  /// Largest installed npm package.json read.
  public static let maxPackageJSONBytes = 1_048_576

  /// `r` with a concluded license on each component whose package directories hold license files that
  /// all match the same SPDX template. Files are read from `fs` for `.scan` locations and from
  /// `sourcePackages` for `.sourcePackages` ones (none when it is nil). A candidate that cannot be read
  /// (a symlink, too large, unreadable) adds a note and leaves that component without a conclusion;
  /// a missing or unmatched file adds nothing. An npm install is used only when its package.json names
  /// the component's name and version, since a stale `node_modules` may hold another release; otherwise
  /// it adds a note and the component gets no conclusion. Installs whose files conclude different
  /// licenses add a note too. A component with candidates that conclude nothing is marked inconclusive,
  /// so a copy elsewhere cannot conclude it when results are merged.
  public static func enrich(_ r: CatalogResult, in fs: LocalFileSystem, sourcePackages: LocalFileSystem?)
    -> CatalogResult
  {
    var concluded: [ComponentID: String] = [:]
    var inconclusive: Set<ComponentID> = []
    var notes: [Diagnostic] = []
    let npmComponents =
      r.ecosystem == .npm ? Dictionary(r.components.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a }) : [:]
    for (id, locations) in r.packageDirectories.sorted(by: { $0.key < $1.key }) {
      var installs: [Set<String?>] = []
      for location in locations {
        let (files, dir): (LocalFileSystem?, RelativePath) =
          switch location {
          case .scan(let dir): (fs, dir)
          case .sourcePackages(let dir): (sourcePackages, dir)
          }
        guard let files else { continue }
        let candidates = files.entryNames(in: dir).filter(isCandidate)
        guard !candidates.isEmpty else { continue }
        if let c = npmComponents[id], let problem = installMismatch(c, in: files, dir: dir) {
          installs.append([nil])
          notes.append(
            note(dir.appending("package.json"), location: location, source: r.source, "License files not used", problem))
          continue
        }
        var expressions: Set<String?> = []
        for name in candidates {
          let path = dir.appending(name)
          do {
            let data = try files.readRegularFile(path, maxBytes: maxLicenseFileBytes)
            expressions.insert(LicenseMatcher.identify(data))
          } catch {
            expressions.insert(nil)
            notes.append(note(path, location: location, source: r.source, "License file not read", reason(error)))
          }
        }
        installs.append(expressions)
      }
      let all = installs.reduce(into: Set<String?>()) { $0.formUnion($1) }
      if all.count == 1, let expression = all.first ?? nil {
        concluded[id] = expression
      } else if !installs.isEmpty {
        inconclusive.insert(id)
      }
      let licenses = all.compactMap { $0 }.sorted()
      if Set(installs).count > 1 && licenses.count > 1 {
        notes.append(
          Diagnostic(
            severity: .note, source: r.source,
            message: "Installs of \(id.rawValue) have license files that conclude different licenses: "
              + licenses.joined(separator: ", ")))
      }
    }
    guard !concluded.isEmpty || !inconclusive.isEmpty else { return r }
    let components = r.components.map { c in
      let expression = concluded[c.id]
      guard expression != nil || inconclusive.contains(c.id) else { return c }
      var enriched = c
      enriched.license = LicenseInfo(
        declared: c.license?.declared, concluded: expression, inconclusive: expression == nil)
      return enriched
    }
    return r.replacing(components: components).adding(diagnostics: notes)
  }

  /// R8: `license`, `licence`, `copying` or `unlicense`, or a name starting with `license-` or `licence-`,
  /// ignoring case and an extension of `.txt`, `.md`, `.markdown` or `.rst`.
  static func isCandidate(_ name: String) -> Bool {
    var stem = name.lowercased()
    for ext in [".txt", ".md", ".markdown", ".rst"] where stem.hasSuffix(ext) {
      stem.removeLast(ext.count)
      break
    }
    return ["license", "licence", "copying", "unlicense"].contains(stem) || stem.hasPrefix("license-")
      || stem.hasPrefix("licence-")
  }

  /// Why the npm install in `dir` is not `c`: `c` comes from git, or its package.json is missing or
  /// unreadable, or names another package or version. `nil` when it is `c`.
  private static func installMismatch(_ c: Component, in files: LocalFileSystem, dir: RelativePath) -> String? {
    // package.json keeps the same version across git revisions, so it cannot show the pinned one.
    if c.vcs != nil { return "an install of a git dependency cannot be matched to its pinned revision" }
    let data: Data
    do {
      data = try files.readRegularFile(dir.appending("package.json"), maxBytes: maxPackageJSONBytes)
    } catch {
      return reason(error)
    }
    guard let manifest = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
      return "package.json is not a JSON object"
    }
    let name = manifest["name"] as? String
    let version = manifest["version"] as? String
    guard name != c.name || version != c.version else { return nil }
    return "package.json is \(name ?? "unnamed")@\(version ?? "unversioned"), "
      + "not \(c.name)@\(c.version ?? "unversioned")"
  }

  private static func reason(_ error: any Error) -> String {
    (error as? FileSystemError)?.message ?? plainDescription(error)
  }

  /// A file below the scan root is the note's source. One in the SourcePackages directory is not a path
  /// below the root, so the note names it in the message and takes the result's source instead.
  private static func note(
    _ path: RelativePath, location: PackageLocation, source: RelativePath, _ what: String, _ reason: String
  ) -> Diagnostic {
    switch location {
    case .scan: Diagnostic(severity: .note, source: path, message: "\(what): \(reason)")
    case .sourcePackages:
      Diagnostic(severity: .note, source: source, message: "\(what) in --source-packages: \(reason)")
    }
  }
}
