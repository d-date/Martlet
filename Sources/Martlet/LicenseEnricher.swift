import Foundation
import MartletCatalogers
import MartletLicenses
import MartletModel

/// Concludes components' licenses from the license files in their package directories.
public enum LicenseEnricher {
  /// Largest license file read; a larger one is reported and not matched.
  public static let maxLicenseFileBytes = 1_048_576

  /// `r` with a concluded license on each component whose package directory holds license files that
  /// all match the same SPDX template. Files are read from `fs` for `.scan` locations and from
  /// `sourcePackages` for `.sourcePackages` ones (none when it is nil). A candidate that cannot be read
  /// (a symlink, too large, unreadable) adds a note and leaves that component without a conclusion;
  /// a missing or unmatched file adds nothing.
  public static func enrich(_ r: CatalogResult, in fs: LocalFileSystem, sourcePackages: LocalFileSystem?)
    -> CatalogResult
  {
    var concluded: [ComponentID: String] = [:]
    var notes: [Diagnostic] = []
    for (id, location) in r.packageDirectories.sorted(by: { $0.key < $1.key }) {
      let (files, dir): (LocalFileSystem?, RelativePath) =
        switch location {
        case .scan(let dir): (fs, dir)
        case .sourcePackages(let dir): (sourcePackages, dir)
        }
      guard let files else { continue }
      var expressions: Set<String?> = []
      for name in files.entryNames(in: dir) where isCandidate(name) {
        let path = dir.appending(name)
        do {
          expressions.insert(LicenseMatcher.identify(try files.readRegularFile(path, maxBytes: maxLicenseFileBytes)))
        } catch {
          expressions.insert(nil)
          notes.append(note(path, location: location, source: r.source, error: error))
        }
      }
      if expressions.count == 1, let expression = expressions.first ?? nil { concluded[id] = expression }
    }
    guard !concluded.isEmpty || !notes.isEmpty else { return r }
    let components = r.components.map { c in
      guard let expression = concluded[c.id] else { return c }
      var enriched = c
      enriched.license = LicenseInfo(declared: c.license?.declared, concluded: expression)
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

  /// A file below the scan root is the note's source. One in the SourcePackages directory is not a path
  /// below the root, so the note names it in the message and takes the result's source instead.
  private static func note(_ path: RelativePath, location: PackageLocation, source: RelativePath, error: any Error)
    -> Diagnostic
  {
    let reason = (error as? FileSystemError)?.message ?? plainDescription(error)
    return switch location {
    case .scan: Diagnostic(severity: .note, source: path, message: "License file not read: \(reason)")
    case .sourcePackages:
      Diagnostic(
        severity: .note, source: source, message: "License file not read in --source-packages: \(reason)")
    }
  }
}
