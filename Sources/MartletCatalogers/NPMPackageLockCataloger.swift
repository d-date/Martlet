import Foundation
import MartletModel

/// Reads `package-lock.json` and `npm-shrinkwrap.json` (lockfileVersion 1, 2 and 3) into a full graph.
///
/// v2 and v3 are read from the flat `packages` map; v1 (and a v2 file without `packages`) is flattened
/// from its nested `dependencies` tree into the same shape, so one resolver serves every version.
public struct NPMPackageLockCataloger: Cataloger {
  public init() {}

  public var ecosystem: Ecosystem { .npm }

  public func accepts(_ path: RelativePath) -> Bool {
    guard let name = path.string.split(separator: "/").last else { return false }
    return name == "package-lock.json" || name == "npm-shrinkwrap.json"
  }

  public func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    let fileName = file.path.string.split(separator: "/").last.map(String.init) ?? "package-lock.json"
    let lock: Lock
    do {
      lock = try JSONDecoder().decode(Lock.self, from: file.data)
    } catch {
      throw CatalogerError.malformed("\(fileName): \(plainDescription(error))")
    }
    guard let version = lock.lockfileVersion else {
      throw CatalogerError.malformed("\(fileName): missing lockfileVersion")
    }
    guard (1...3).contains(version) else {
      throw CatalogerError.unsupportedFormat("\(fileName) lockfileVersion \(version)")
    }

    var diagnostics: [Diagnostic] = []
    func warn(_ message: String) {
      diagnostics.append(Diagnostic(severity: .warning, source: file.path, message: message))
    }

    var entries: [String: Entry] = [:]
    let isLegacy: Bool
    if let packages = lock.packages {
      isLegacy = false
      for key in packages.keys.sorted() {
        if let value = packages[key]?.value {
          entries[key] = value
        } else {
          warn("Skipped '\(key)': not an object")
        }
      }
    } else if let tree = lock.dependencies {
      isLegacy = true
      Self.flatten(tree, prefix: "", into: &entries, warn: warn)
    } else if version == 1 {
      // A v1 lock without dependencies is an empty project.
      isLegacy = true
    } else {
      throw CatalogerError.malformed("\(fileName): missing packages")
    }

    // v1 does not record the project's own dependencies; they come from the sibling package.json.
    var legacyRoot: Entry?
    if isLegacy {
      let manifest = file.path.directory.appending(RelativePath("package.json"))
      legacyRoot = (try? fs.read(manifest)).flatMap { try? JSONDecoder().decode(Entry.self, from: $0) }
    }
    var graph = Graph(
      entries: entries, isLegacy: isLegacy, legacyRoot: legacyRoot, source: file.path, diagnostics: diagnostics)
    return graph.result()
  }
}

// MARK: - Lock file schema

/// Decodes `T` or yields `nil`, so one malformed entry cannot fail the whole file.
private struct Lenient<T: Decodable>: Decodable {
  let value: T?
  init(from decoder: Decoder) throws { value = try? T(from: decoder) }
}

private struct Lock: Decodable {
  let lockfileVersion: Int?
  let packages: [String: Lenient<Entry>]?
  let dependencies: [String: Lenient<LegacyEntry>]?

  private enum Keys: String, CodingKey { case lockfileVersion, packages, dependencies }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    lockfileVersion = try? c.decodeIfPresent(Int.self, forKey: .lockfileVersion)
    packages = try? c.decodeIfPresent([String: Lenient<Entry>].self, forKey: .packages)
    dependencies = try? c.decodeIfPresent([String: Lenient<LegacyEntry>].self, forKey: .dependencies)
  }
}

/// One `packages` entry (v2/v3), or a v1 entry converted to the same shape.
private struct Entry: Decodable {
  var name: String?
  var version: String?
  var resolved: String?
  var integrity: String?
  var link = false
  var dev = false
  var optional = false
  var license: String?
  var dependencies: [String: String] = [:]
  var optionalDependencies: [String: String] = [:]
  var peerDependencies: [String: String] = [:]
  var devDependencies: [String: String] = [:]

  private enum Keys: String, CodingKey {
    case name, version, resolved, integrity, link, dev, optional, license
    case dependencies, optionalDependencies, peerDependencies, devDependencies
  }

  init() {}

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    func get<V: Decodable>(_ key: Keys, _ type: V.Type) -> V? {
      (try? c.decodeIfPresent(type, forKey: key)) ?? nil
    }
    name = get(.name, String.self)
    version = get(.version, String.self)
    resolved = get(.resolved, String.self)
    integrity = get(.integrity, String.self)
    link = get(.link, Bool.self) ?? false
    dev = get(.dev, Bool.self) ?? false
    optional = get(.optional, Bool.self) ?? false
    // Old locks may carry an object or array here; only SPDX-style strings are kept.
    license = get(.license, String.self).flatMap { $0.isEmpty ? nil : $0 }
    dependencies = get(.dependencies, [String: String].self) ?? [:]
    optionalDependencies = get(.optionalDependencies, [String: String].self) ?? [:]
    peerDependencies = get(.peerDependencies, [String: String].self) ?? [:]
    devDependencies = get(.devDependencies, [String: String].self) ?? [:]
  }
}

/// A v1 `dependencies` node: its own fields plus a nested tree of installs below it.
private struct LegacyEntry: Decodable {
  var version: String?
  var resolved: String?
  var integrity: String?
  var dev = false
  var optional = false
  var requires: [String: String] = [:]
  var dependencies: [String: Lenient<LegacyEntry>] = [:]

  private enum Keys: String, CodingKey {
    case version, resolved, integrity, dev, optional, requires, dependencies
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    func get<V: Decodable>(_ key: Keys, _ type: V.Type) -> V? {
      (try? c.decodeIfPresent(type, forKey: key)) ?? nil
    }
    version = get(.version, String.self)
    resolved = get(.resolved, String.self)
    integrity = get(.integrity, String.self)
    dev = get(.dev, Bool.self) ?? false
    optional = get(.optional, Bool.self) ?? false
    requires = get(.requires, [String: String].self) ?? [:]
    dependencies = get(.dependencies, [String: Lenient<LegacyEntry>].self) ?? [:]
  }
}

extension NPMPackageLockCataloger {
  /// Turns the v1 nested tree into `packages`-style keys: `a/node_modules/b` for `b` nested under `a`.
  fileprivate static func flatten(
    _ tree: [String: Lenient<LegacyEntry>], prefix: String, into entries: inout [String: Entry],
    warn: (String) -> Void
  ) {
    for name in tree.keys.sorted() {
      let node = tree[name]!
      let key = prefix + "node_modules/" + name
      guard let legacy = node.value else {
        warn("Skipped '\(key)': not an object")
        continue
      }
      var entry = Entry()
      entry.version = legacy.version
      entry.resolved = legacy.resolved
      entry.integrity = legacy.integrity
      entry.dev = legacy.dev
      entry.optional = legacy.optional
      entry.dependencies = legacy.requires
      entries[key] = entry
      flatten(legacy.dependencies, prefix: key + "/", into: &entries, warn: warn)
    }
  }
}

// MARK: - Graph

private struct Graph {
  let entries: [String: Entry]
  let isLegacy: Bool
  /// The project's own manifest for v1 locks; `nil` when package.json is missing or malformed.
  let legacyRoot: Entry?
  let source: RelativePath
  var diagnostics: [Diagnostic]

  private var components: [ComponentID: Component] = [:]
  private var keyToID: [String: ComponentID] = [:]
  private var edges: [ComponentID: Set<ComponentID>] = [:]
  private var unresolved: Set<String> = []

  init(
    entries: [String: Entry], isLegacy: Bool, legacyRoot: Entry?, source: RelativePath,
    diagnostics: [Diagnostic]
  ) {
    self.entries = entries
    self.isLegacy = isLegacy
    self.legacyRoot = legacyRoot
    self.source = source
    self.diagnostics = diagnostics
  }

  private mutating func warn(_ message: String) {
    diagnostics.append(Diagnostic(severity: .warning, source: source, message: message))
  }

  mutating func result() -> CatalogResult {
    let keys = entries.keys.sorted()
    for key in keys where key != "" && entries[key]?.link != true {
      addComponent(key: key, entry: entries[key]!)
    }

    var roots: Set<ComponentID> = []
    var incompleteReasons: [String] = []
    let root = isLegacy ? legacyRoot : entries[""]
    if let root {
      addRoots(of: root, from: "", owner: "the project", reportMissing: true, into: &roots)
    } else if !isLegacy {
      warn("No root package entry ('') in the lock file")
      incompleteReasons.append("no root package entry")
    }
    // Workspace members (entries outside node_modules) are project code: their dependencies are roots too.
    for key in keys where key != "" && entries[key]?.link != true && Self.isProject(key) {
      // A member with a component reports its unresolved dependencies with its edges below.
      addRoots(
        of: entries[key]!, from: key, owner: "'\(key)'", reportMissing: keyToID[key] == nil, into: &roots)
    }

    for key in keys where entries[key]?.link != true && keyToID[key] != nil {
      let entry = entries[key]!
      let from = keyToID[key]!
      // Dev dependencies are installed only for the project and its workspace members.
      let isRegistryInstall = key.contains("node_modules/")
      let required = entry.dependencies.keys.sorted() + (isRegistryInstall ? [] : entry.devDependencies.keys.sorted())
      let soft = entry.optionalDependencies.keys.sorted() + entry.peerDependencies.keys.sorted()
      for (name, isRequired) in required.map({ ($0, true) }) + soft.filter({ !required.contains($0) }).map({ ($0, false) }) {
        if let to = connect(name, from: key, owner: "'\(key)'", required: isRequired), to != from {
          edges[from, default: []].insert(to)
        }
      }
    }

    if isLegacy && legacyRoot == nil {
      // Without package.json, a top-level install that nothing else requires is the best stand-in.
      warn("No package.json beside the v1 lock file: direct dependencies are guessed")
      incompleteReasons.append("v1 lockfile without package.json: direct dependencies guessed")
      let required = Set(edges.values.flatMap { $0 })
      let topLevel = keys.filter { $0.hasPrefix("node_modules/") && !$0.dropFirst(13).contains("node_modules/") }
      let topIDs = topLevel.compactMap { keyToID[$0] }
      let unreferenced = topIDs.filter { !required.contains($0) }
      roots = Set(unreferenced.isEmpty ? topIDs : unreferenced)
    }

    if !unresolved.isEmpty {
      incompleteReasons.append("unresolved: " + unresolved.sorted().joined(separator: ", "))
    }
    return CatalogResult(
      ecosystem: .npm, source: source, roots: roots.sorted(),
      components: components.values.sorted { $0.id < $1.id }, edges: edges,
      completeness: incompleteReasons.isEmpty ? .complete : .incomplete(reason: incompleteReasons.joined(separator: "; ")),
      diagnostics: diagnostics)
  }

  private mutating func addRoots(
    of root: Entry, from key: String, owner: String, reportMissing: Bool, into roots: inout Set<ComponentID>
  ) {
    let direct = root.dependencies.merging(root.optionalDependencies) { a, _ in a }
      .merging(root.devDependencies) { a, _ in a }
    for name in direct.keys.sorted() {
      if let id = connect(name, from: key, owner: owner, required: reportMissing) { roots.insert(id) }
    }
    for name in root.peerDependencies.keys.sorted() where direct[name] == nil {
      if let id = connect(name, from: key, owner: owner, required: false) { roots.insert(id) }
    }
  }

  /// The project itself or a workspace member: anything installed outside `node_modules`.
  private static func isProject(_ key: String) -> Bool { !key.contains("node_modules/") }

  // MARK: Components

  private mutating func addComponent(key: String, entry: Entry) {
    guard let version = entry.version, !version.isEmpty else {
      // A workspace member without a version is project-side and has no component.
      if Self.isProject(key) { return }
      return warn("Skipped '\(key)': no version")
    }
    var name = entry.name ?? Self.name(fromKey: key)
    var actualVersion = version
    // `npm:real@1.2.3` is how npm records an alias; v1 puts it in `version`.
    if version.hasPrefix("npm:") {
      let spec = version.dropFirst(4)
      guard let at = spec.lastIndex(of: "@"), at != spec.startIndex else {
        return warn("Skipped '\(key)': unparseable alias version '\(version)'")
      }
      name = String(spec[..<at])
      actualVersion = String(spec[spec.index(after: at)...])
    }
    guard let name, !name.isEmpty else { return warn("Skipped '\(key)': no package name") }
    // git, file and URL specs in `version` (v1) are not versions.
    guard !actualVersion.contains(":"), !actualVersion.contains("/") else {
      return warn("Skipped '\(key)': version '\(actualVersion)' is not a registry version")
    }
    // v2/v3 keep the package.json version for those specs and record the source in `resolved`.
    if let resolved = entry.resolved, !resolved.isEmpty, !Self.isRegistryTarball(resolved) {
      return warn("Skipped '\(key)': resolved '\(resolved)' is not a registry source")
    }

    let purl = PackageURL.npm(name: name, version: actualVersion)
    let id = ComponentID.purl(purl)
    keyToID[key] = id

    var hashes: Set<Hash> = []
    if let integrity = entry.integrity {
      let (parsed, malformed) = Self.hashes(from: integrity)
      hashes = parsed
      if malformed { warn("Ignored malformed integrity of '\(key)'") }
    }
    let incoming = Component(
      id: id, purl: purl, name: name, version: actualVersion,
      // `devOptional` packages are also optional dependencies of production code, so
      // `npm install --omit=dev` installs them; only `dev` is dev-only.
      scope: entry.dev ? .optional : .required, hashes: hashes,
      license: entry.license.map { LicenseInfo(declared: $0) }, foundIn: [source])

    if var existing = components[id] {
      existing.scope = max(existing.scope, incoming.scope)
      existing.hashes.formUnion(incoming.hashes)
      existing.license = existing.license ?? incoming.license
      components[id] = existing
    } else {
      components[id] = incoming
    }
  }

  /// npm registries, public or private, serve tarballs at `<registry>/<name>/-/<file>.tgz`.
  /// git, `file:` and plain tarball URLs do not have that shape.
  private static func isRegistryTarball(_ resolved: String) -> Bool {
    guard let url = URL(string: resolved), let scheme = url.scheme?.lowercased(),
      scheme == "https" || scheme == "http"
    else { return false }
    return url.path.contains("/-/")
  }

  /// The package name for a `…/node_modules/<name>` key.
  private static func name(fromKey key: String) -> String? {
    guard let range = key.range(of: "node_modules/", options: .backwards),
      range.lowerBound == key.startIndex || key[key.index(before: range.lowerBound)] == "/"
    else { return nil }
    let name = String(key[range.upperBound...])
    return name.isEmpty ? nil : name
  }

  /// Converts SRI `<algorithm>-<base64>` tokens to lowercase hex. Algorithms Martlet has no
  /// `Hash` for are ignored silently; invalid digests are reported through `malformed`.
  private static func hashes(from integrity: String) -> (Set<Hash>, malformed: Bool) {
    var result: Set<Hash> = []
    var malformed = false
    for token in integrity.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" }) {
      let parts = token.split(separator: "-", maxSplits: 1)
      guard parts.count == 2 else {
        malformed = true
        continue
      }
      let algorithm: (Hash.Algorithm, Int)
      switch parts[0].lowercased() {
      case "sha1": algorithm = (.sha1, 20)
      case "sha256": algorithm = (.sha256, 32)
      case "sha512": algorithm = (.sha512, 64)
      default: continue
      }
      // Strip SRI options (`?foo=bar`) after the digest.
      let base64 = parts[1].split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0]
      guard let data = Data(base64Encoded: String(base64)), data.count == algorithm.1 else {
        malformed = true
        continue
      }
      result.insert(Hash(algorithm: algorithm.0, hex: data.map { String(format: "%02x", $0) }.joined()))
    }
    return (result, malformed)
  }

  // MARK: Resolution

  /// Resolves `name` as Node does for the package at `key`: `<key>/node_modules/<name>`, then each
  /// enclosing `node_modules`, ending at the top-level `node_modules/<name>`. Links resolve to their target.
  private func lookup(_ name: String, from key: String) -> String? {
    var base = key
    while true {
      let candidate = (base.isEmpty ? "" : base + "/") + "node_modules/" + name
      if entries[candidate] != nil { return target(of: candidate) }
      if let range = base.range(of: "/node_modules/", options: .backwards) {
        base = String(base[..<range.lowerBound])
      } else if base.isEmpty {
        return nil
      } else {
        // A top-level install or a workspace directory: only the root `node_modules` is left.
        base = ""
      }
    }
  }

  private func target(of key: String) -> String? {
    var current = key
    for _ in 0..<8 {
      guard let entry = entries[current] else { return nil }
      guard entry.link, let next = entry.resolved else { return entry.link ? nil : current }
      current = next
    }
    return nil
  }

  /// Resolves one dependency to its component ID; otherwise records it as unresolved when
  /// `required`. Missing optional and peer dependencies are normal in a lock file.
  private mutating func connect(_ name: String, from key: String, owner: String, required: Bool) -> ComponentID? {
    if let resolved = lookup(name, from: key) {
      if let id = keyToID[resolved] { return id }
      // A link to a version-less workspace member points at the project itself.
      if Self.isProject(resolved) && entries[resolved]?.version == nil { return nil }
    }
    if required {
      unresolved.insert(name)
      warn("Unresolved dependency '\(name)' of \(owner)")
    }
    return nil
  }
}
