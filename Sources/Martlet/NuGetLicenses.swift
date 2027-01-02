import Foundation
import MartletCatalogers
import MartletLicenses
import MartletModel

#if canImport(FoundationXML)
  import FoundationXML
#endif

/// Reads NuGet packages' licenses from their nuspec files in the NuGet global packages folder.
public enum NuGetLicenses {
  /// Largest nuspec or `.nupkg.metadata` read.
  static let maxManifestBytes = 1_048_576

  /// `r` with the license of each locked package whose `<id>/<version>` directory in `packages` (both
  /// lowercased, as NuGet writes them) has a `.nupkg.metadata` recording the one contentHash the lock file
  /// pins for it. The nuspec's `<license type="expression">` is declared; the file `<license type="file">`
  /// names concludes a license when it matches a bundled template; `<licenseUrl>` is not read. A package not
  /// in `packages` adds nothing. One whose directory or files cannot be read, or that is not the pinned
  /// package, adds a note and no license.
  /// Other results, and every result when `packages` is nil, are returned as is.
  public static func enrich(_ r: CatalogResult, packages: LocalFileSystem?) -> CatalogResult {
    guard r.ecosystem == .nuget, let packages else { return r }
    var notes: [Diagnostic] = []
    let components = r.components.map { c in
      guard c.purl != nil, let version = c.version, let dir = packageDirectory(c.name, version), packages.exists(dir)
      else { return c }
      do {
        var enriched = c
        enriched.license = try license(of: c, in: dir, packages: packages)
        return enriched
      } catch {
        notes.append(
          Diagnostic(
            severity: .note, source: r.source,
            message: "License not read in the NuGet packages folder: \(reason(error))"))
        return c
      }
    }
    return r.replacing(components: components).adding(diagnostics: notes)
  }

  /// `<id>/<version>`, lowercased, when both are one path segment that stays below the folder.
  private static func packageDirectory(_ id: String, _ version: String) -> RelativePath? {
    let segments = [id.lowercased(), version.lowercased()]
    guard
      segments.allSatisfy({ s in !s.isEmpty && s != "." && s != ".." && !s.contains { "/\\:".contains($0) } })
    else { return nil }
    return RelativePath(segments.joined(separator: "/"))
  }

  private static func license(of c: Component, in dir: RelativePath, packages: LocalFileSystem) throws
    -> LicenseInfo?
  {
    let metadataPath = dir.appending(".nupkg.metadata")
    let metadata = try packages.readRegularFile(metadataPath, maxBytes: maxManifestBytes)
    guard let recorded = try? JSONDecoder().decode(Metadata.self, from: metadata),
      let hash = NuGetPackagesLockCataloger.contentHash(recorded.contentHash), c.hashes == [hash]
    else {
      throw FileSystemError(message: "\(metadataPath.string) does not record the contentHash the lock file pins")
    }

    let nuspecPath = dir.appending(dir.directory.string + ".nuspec")
    let nuspec = try packages.readRegularFile(nuspecPath, maxBytes: maxManifestBytes)
    guard let element = LicenseElement.read(nuspec) else {
      throw FileSystemError(message: "\(nuspecPath.string) is not a nuspec")
    }
    let value = element.text.trimmingCharacters(in: .whitespacesAndNewlines)
    switch element.type?.lowercased() {
    case "expression" where !value.isEmpty:
      return LicenseInfo(declared: value)
    case "file" where !value.isEmpty:
      let file = dir.appending(value)
      guard !RelativePath.isAbsolute(value), file.string.hasPrefix(dir.string + "/") else {
        throw FileSystemError(message: "\(nuspecPath.string) names a license file outside the package: \(value)")
      }
      let data = try packages.readRegularFile(file, maxBytes: LicenseEnricher.maxLicenseFileBytes)
      return LicenseMatcher.identify(data).map { LicenseInfo(concluded: $0) }
    default:
      return nil
    }
  }

  private static func reason(_ error: any Error) -> String {
    (error as? FileSystemError)?.message ?? plainDescription(error)
  }

  private struct Metadata: Decodable {
    let contentHash: String
  }
}

/// The nuspec's `package/metadata/license` element: its `type` attribute and text, empty when absent.
/// Elements are matched by local name, so a prefixed nuspec (`<n:package>`) reads the same.
private final class LicenseElement: NSObject, XMLParserDelegate {
  private static let metadata = ["package", "metadata"]
  private static let path = metadata + ["license"]
  private var open: [String] = []
  private(set) var type: String?
  private(set) var text = ""
  private var found = false
  private var hasMetadata = false

  /// nil when `data` is not well-formed XML or has no `package/metadata` element.
  static func read(_ data: Data) -> LicenseElement? {
    let element = LicenseElement()
    let parser = XMLParser(data: data)
    parser.shouldProcessNamespaces = true
    parser.delegate = element
    return parser.parse() && element.hasMetadata ? element : nil
  }

  func parser(
    _ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
    attributes: [String: String] = [:]
  ) {
    open.append(name)
    if open == Self.metadata { hasMetadata = true }
    if open == Self.path && !found { type = attributes["type"] }
  }

  func parser(_ parser: XMLParser, foundCharacters string: String) {
    if open == Self.path && !found { text += string }
  }

  func parser(_ parser: XMLParser, foundCDATA block: Data) {
    if open == Self.path && !found { text += String(decoding: block, as: UTF8.self) }
  }

  func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
    if open == Self.path { found = true }
    open.removeLast()
  }
}
