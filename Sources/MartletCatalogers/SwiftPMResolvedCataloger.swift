import Foundation
import MartletModel

/// Reads `Package.resolved` (schema v1, v2 and v3) from SwiftPM packages and Xcode projects.
///
/// The file lists pins only, so every pin is a root and the graph is reported as incomplete.
public struct SwiftPMResolvedCataloger: Cataloger {
  public init() {}

  public var ecosystem: Ecosystem { .swiftpm }

  public func accepts(_ path: RelativePath) -> Bool {
    path.string.split(separator: "/").last == "Package.resolved"
  }

  /// The project directory a resolved file belongs to: the parent of the enclosing `.xcodeproj` or
  /// `.xcworkspace`, or the file's own directory for a plain SwiftPM package.
  public static func projectDirectory(of path: RelativePath) -> RelativePath {
    let parts = path.string.split(separator: "/")
    if let i = parts.firstIndex(where: { $0.hasSuffix(".xcodeproj") || $0.hasSuffix(".xcworkspace") }) {
      return RelativePath(parts[..<i].joined(separator: "/"))
    }
    return path.directory
  }

  public func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    let isXcode = Self.isXcode(file.path)
    let pins = try Self.decodePins(file.data)

    var components: [ComponentID: Component] = [:]
    var diagnostics: [Diagnostic] = []
    func warn(_ message: String) {
      diagnostics.append(Diagnostic(severity: .warning, source: file.path, message: message))
    }

    for pin in pins {
      switch Self.component(for: pin, foundIn: file.path) {
      case .success(let component):
        components[component.id] = components[component.id] ?? component
      case .failure(let skip):
        warn("Skipped pin '\(pin.identity)': \(skip.reason)")
      }
    }

    let sorted = components.values.sorted { $0.id < $1.id }
    return CatalogResult(
      ecosystem: isXcode ? .xcode : .swiftpm, source: file.path, roots: sorted.map(\.id),
      components: sorted, edges: [:],
      completeness: .incomplete(reason: "Package.resolved has no dependency graph"),
      diagnostics: diagnostics, project: isXcode ? Self.projectDirectory(of: file.path) : nil)
  }

  public func unknownResult(for path: RelativePath, diagnostic: Diagnostic) -> CatalogResult {
    let isXcode = Self.isXcode(path)
    return CatalogResult(
      ecosystem: isXcode ? .xcode : .swiftpm, source: path, roots: [], components: [], edges: [:],
      completeness: .unknown, diagnostics: [diagnostic], project: isXcode ? Self.projectDirectory(of: path) : nil)
  }

  private static func isXcode(_ path: RelativePath) -> Bool {
    path.string.split(separator: "/").dropLast().contains {
      $0.hasSuffix(".xcodeproj") || $0.hasSuffix(".xcworkspace")
    }
  }
}

// MARK: - Pins

private struct Pin {
  enum Kind { case remote, local, registry }

  let identity: String
  /// `nil` when the file names a kind this cataloger does not know.
  let kind: Kind?
  let rawKind: String
  let location: String
  let version: String?
  let revision: String?
}

private struct Skip: Error { let reason: String }

extension SwiftPMResolvedCataloger {
  private struct Envelope: Decodable { let version: Int }

  private struct State: Decodable {
    let version: String?
    let revision: String?
  }

  private struct V1: Decodable {
    struct Pin: Decodable {
      let package: String
      let repositoryURL: String
      let state: State
    }
    struct Object: Decodable { let pins: [Pin] }
    let object: Object
  }

  private struct V2: Decodable {
    struct Pin: Decodable {
      let identity: String
      let kind: String
      let location: String
      let state: State
    }
    let pins: [Pin]
  }

  fileprivate static func decodePins(_ data: Data) throws -> [Pin] {
    let decoder = JSONDecoder()
    do {
      let version = try decoder.decode(Envelope.self, from: data).version
      switch version {
      case 1:
        return try decoder.decode(V1.self, from: data).object.pins.map {
          Pin(
            identity: $0.package, kind: looksLocal($0.repositoryURL) ? .local : .remote, rawKind: "v1",
            location: $0.repositoryURL, version: $0.state.version, revision: $0.state.revision)
        }
      case 2, 3:
        return try decoder.decode(V2.self, from: data).pins.map {
          Pin(
            identity: $0.identity, kind: kind($0.kind), rawKind: $0.kind, location: $0.location,
            version: $0.state.version, revision: $0.state.revision)
        }
      default:
        throw CatalogerError.unsupportedFormat("Package.resolved version \(version)")
      }
    } catch let error as CatalogerError {
      throw error
    } catch {
      throw CatalogerError.malformed("Package.resolved: \(plainDescription(error))")
    }
  }

  private static func kind(_ raw: String) -> Pin.Kind? {
    switch raw {
    case "remoteSourceControl": return .remote
    case "localSourceControl": return .local
    case "registry": return .registry
    default: return nil
    }
  }

  /// v1 has no `kind`; a location without a URL scheme or scp-style host (`user@host:path`, or
  /// `host:path` with a dotted host) is a filesystem path.
  private static func looksLocal(_ location: String) -> Bool {
    if location.hasPrefix("/") || location.hasPrefix("file://") || location.hasPrefix(".") { return true }
    if let colon = location.firstIndex(of: ":") {
      let host = location[..<colon]
      if host.contains("."), !host.contains("/") { return false }
    }
    return !location.contains("://") && !location.contains("@")
  }

  fileprivate static func component(for pin: Pin, foundIn path: RelativePath) -> Result<Component, Skip> {
    guard let kind = pin.kind else { return .failure(Skip(reason: "unknown kind '\(pin.rawKind)'")) }
    let version = pin.version ?? pin.revision
    guard version != nil else { return .failure(Skip(reason: "no version or revision")) }
    switch kind {
    case .remote:
      guard let purl = PackageURL.swift(gitURL: pin.location, version: version) else {
        return .failure(Skip(reason: "cannot derive a package URL from '\(removingUserinfo(pin.location))'"))
      }
      return .success(
        Component(
          id: .purl(purl), purl: purl, name: purl.name, version: version,
          vcs: VCSReference(url: pin.location, revision: pin.revision), foundIn: [path]))

    case .registry:
      guard let dot = pin.identity.firstIndex(of: "."), dot != pin.identity.startIndex,
        pin.identity.index(after: dot) != pin.identity.endIndex
      else { return .failure(Skip(reason: "registry identity is not 'scope.name'")) }
      let purl = PackageURL.swiftRegistry(
        scope: String(pin.identity[..<dot]), name: String(pin.identity[pin.identity.index(after: dot)...]),
        version: version)
      return .success(
        Component(id: .purl(purl), purl: purl, name: purl.name, version: version, foundIn: [path]))

    case .local:
      // Absolute locations are machine-specific and cannot be made relative to the scan root here.
      let isAbsolute =
        pin.location.hasPrefix("/") || pin.location.hasPrefix("\\") || pin.location.hasPrefix("file://")
        || isDriveLetterPath(pin.location)
      guard !isAbsolute else {
        return .failure(Skip(reason: "local package at an absolute path '\(removingUserinfo(pin.location))'"))
      }
      // Locations are relative to the package directory; component IDs are relative to the scan root.
      let local = projectDirectory(of: path).appending(RelativePath(pin.location))
      // A `../` ID would depend on where the scan root is checked out, as in NativeSBOMReader.
      guard local.string != "..", !local.string.hasPrefix("../") else {
        return .failure(Skip(reason: "local path '\(pin.location)' is outside the scan root"))
      }
      return .success(
        Component(
          id: .local(local), name: local.string.split(separator: "/").last.map(String.init) ?? pin.identity,
          version: version, vcs: VCSReference(url: pin.location, revision: pin.revision), foundIn: [path]))
    }
  }

  private static func isDriveLetterPath(_ location: String) -> Bool {
    let c = Array(location.prefix(3))
    return c.count == 3 && c[0].isASCII && c[0].isLetter && c[1] == ":" && (c[2] == "/" || c[2] == "\\")
  }
}
