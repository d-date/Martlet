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
    let name = path.lastComponent
    return name == "package-lock.json" || name == "npm-shrinkwrap.json"
  }

  public func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult {
    let fileName = file.path.lastComponent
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
    var skipped: Set<String> = []
    func skip(_ key: String) {
      warn("Skipped '\(key)': not an object")
      skipped.insert(key)
    }
    if let key = lock.malformedKey { throw CatalogerError.malformed("\(fileName): \(key) is not an object") }
    let isLegacy: Bool
    if let packages = lock.packages {
      isLegacy = false
      for key in packages.keys.sorted() {
        if let value = packages[key]?.value {
          entries[key] = value
        } else {
          skip(key)
        }
      }
    } else if let tree = lock.dependencies {
      isLegacy = true
      Self.flatten(tree, prefix: "", into: &entries, skip: skip)
    } else if version == 1 {
      // A v1 lock without dependencies is an empty project.
      isLegacy = true
    } else {
      throw CatalogerError.malformed("\(fileName): missing packages")
    }

    // v1 does not record the project's own dependencies; they come from the sibling package.json.
    var legacyRoot: Entry?
    var legacyRootProblem = "No package.json beside the v1 lock file"
    let manifest = file.path.directory.appending("package.json")
    if isLegacy, fs.exists(manifest) {
      if let data = try? fs.read(manifest) {
        do {
          legacyRoot = try JSONDecoder().decode(Entry.self, from: data)
        } catch {
          legacyRootProblem = "package.json beside the v1 lock file is malformed: \(plainDescription(error))"
        }
      } else {
        legacyRootProblem = "package.json beside the v1 lock file cannot be read"
      }
    }
    var graph = Graph(
      entries: entries, isLegacy: isLegacy, legacyRoot: legacyRoot, legacyRootProblem: legacyRootProblem,
      source: file.path, diagnostics: diagnostics, skipped: skipped)
    return graph.result()
  }
}

/// The install directory segment of a lock key, with its separator.
private let nodeModules = "node_modules/"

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
  /// `packages`, or without it `dependencies`, when it is present but not an object of entries.
  let malformedKey: String?

  private enum Keys: String, CodingKey { case lockfileVersion, packages, dependencies }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: Keys.self)
    lockfileVersion = try? c.decodeIfPresent(Int.self, forKey: .lockfileVersion)
    packages = try? c.decodeIfPresent([String: Lenient<Entry>].self, forKey: .packages)
    dependencies = try? c.decodeIfPresent([String: Lenient<LegacyEntry>].self, forKey: .dependencies)
    func isMalformed(_ key: Keys) -> Bool { c.contains(key) && (try? c.decodeNil(forKey: key)) == false }
    malformedKey = packages == nil && isMalformed(.packages) ? "packages"
      : packages == nil && dependencies == nil && isMalformed(.dependencies) ? "dependencies" : nil
  }
}

/// The `[name: spec]` map at `key`; one that is present and not null but not an object of strings is
/// empty and its key is added to `malformed`.
private func dependencyMap<K: CodingKey>(
  _ c: KeyedDecodingContainer<K>, _ key: K, malformed: inout [String]
) -> [String: String] {
  guard c.contains(key), (try? c.decodeNil(forKey: key)) == false else { return [:] }
  guard let map = try? c.decode([String: String].self, forKey: key) else {
    malformed.append(key.stringValue)
    return [:]
  }
  return map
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
  /// Workspace globs, relative to the lock file's directory; only the root entry has them.
  var workspaces: [String] = []
  /// Dependency maps that are present but not objects of strings, by their key in the file; their
  /// dependencies are unknown.
  var malformedMaps: [String] = []

  private enum Keys: String, CodingKey {
    case name, version, resolved, integrity, link, dev, optional, license
    case dependencies, optionalDependencies, peerDependencies, devDependencies, workspaces
  }

  /// The `{"packages": [...]}` form of `workspaces`.
  private struct WorkspaceObject: Decodable { var packages: [String]? }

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
    var malformed: [String] = []
    dependencies = dependencyMap(c, .dependencies, malformed: &malformed)
    optionalDependencies = dependencyMap(c, .optionalDependencies, malformed: &malformed)
    peerDependencies = dependencyMap(c, .peerDependencies, malformed: &malformed)
    devDependencies = dependencyMap(c, .devDependencies, malformed: &malformed)
    malformedMaps = malformed
    workspaces = get(.workspaces, [String].self) ?? get(.workspaces, WorkspaceObject.self)?.packages ?? []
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
  /// `["requires"]` when it is present but not an object of strings.
  var malformedMaps: [String] = []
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
    requires = dependencyMap(c, .requires, malformed: &malformedMaps)
    dependencies = get(.dependencies, [String: Lenient<LegacyEntry>].self) ?? [:]
  }
}

extension NPMPackageLockCataloger {
  /// Turns the v1 nested tree into `packages`-style keys: `a/node_modules/b` for `b` nested under `a`.
  fileprivate static func flatten(
    _ tree: [String: Lenient<LegacyEntry>], prefix: String, into entries: inout [String: Entry],
    skip: (_ key: String) -> Void
  ) {
    for name in tree.keys.sorted() {
      let node = tree[name]!
      let key = prefix + nodeModules + name
      guard let legacy = node.value else {
        skip(key)
        continue
      }
      var entry = Entry()
      entry.version = legacy.version
      entry.resolved = legacy.resolved
      entry.integrity = legacy.integrity
      entry.dev = legacy.dev
      entry.optional = legacy.optional
      entry.dependencies = legacy.requires
      entry.malformedMaps = legacy.malformedMaps
      entries[key] = entry
      flatten(legacy.dependencies, prefix: key + "/", into: &entries, skip: skip)
    }
  }
}

// MARK: - Graph

private struct Graph {
  let entries: [String: Entry]
  let isLegacy: Bool
  /// The project's own entry: the `""` entry, or package.json for v1 locks; `nil` when it is missing (for
  /// v1, when package.json is missing, unreadable or malformed).
  let root: Entry?
  /// Why a v1 lock's `root` is `nil`.
  let legacyRootProblem: String
  /// The root's `workspaces` globs, as path segments.
  private let workspacePatterns: [[String]]
  let source: RelativePath
  var diagnostics: [Diagnostic]
  /// Keys of installs that have no component: not an object, or skipped with a warning when cataloged.
  /// A dependency that resolves to one is unresolved even when it is optional.
  private var skipped: Set<String>

  private var components: [ComponentID: Component] = [:]
  private var keyToID: [String: ComponentID] = [:]
  private var edges: [ComponentID: Set<ComponentID>] = [:]
  private var unresolved: Set<String> = []
  /// "<owner>\u{0}<name>" pairs already warned about: a member's dependencies are seen both as
  /// project roots and as its own edges.
  private var warnedUnresolved: Set<String> = []
  private var outsideScanRoot: [String] = []

  init(
    entries: [String: Entry], isLegacy: Bool, legacyRoot: Entry?, legacyRootProblem: String, source: RelativePath,
    diagnostics: [Diagnostic], skipped: Set<String>
  ) {
    self.entries = entries
    self.skipped = skipped
    self.isLegacy = isLegacy
    let root = isLegacy ? legacyRoot : entries[""]
    self.root = root
    self.legacyRootProblem = legacyRootProblem
    workspacePatterns = (root?.workspaces ?? []).map { RelativePath($0).string.split(separator: "/").map(String.init) }
    self.source = source
    self.diagnostics = diagnostics
  }

  private mutating func warn(_ message: String) {
    diagnostics.append(Diagnostic(severity: .warning, source: source, message: message))
  }

  private mutating func skip(_ key: String, _ reason: String) {
    skipped.insert(key)
    warn("Skipped '\(key)': \(reason)")
  }

  mutating func result() -> CatalogResult {
    let keys = entries.keys.sorted()
    for key in keys where key != "" && entries[key]?.link != true {
      addComponent(key: key, entry: entries[key]!)
    }

    var roots: Set<ComponentID> = []
    var incompleteReasons: [String] = []
    if let root {
      addRoots(of: root, from: "", owner: "the project", reportMissing: true, into: &roots)
    } else if !isLegacy {
      warn("No root package entry ('') in the lock file")
      incompleteReasons.append("no root package entry")
    }
    // Declared workspace members are project code: their dependencies are roots too. Other entries
    // outside node_modules are `file:` link targets, ordinary local packages.
    for key in keys where key != "" && entries[key]?.link != true && isMember(key) {
      // A member with a component reports its unresolved dependencies with its edges below.
      addRoots(
        of: entries[key]!, from: key, owner: "'\(key)'", reportMissing: keyToID[key] == nil, into: &roots)
    }

    for key in keys where entries[key]?.link != true && keyToID[key] != nil {
      let from = keyToID[key]!
      // Dev dependencies are installed only for the project and its workspace members.
      for (name, isRequired) in Self.declared(entries[key]!, includeDev: Self.isProject(key)) {
        if let to = connect(name, from: key, owner: "'\(key)'", required: isRequired), to != from {
          edges[from, default: []].insert(to)
        }
      }
    }

    if isLegacy && root == nil {
      // Without package.json, a top-level install that nothing else requires is the best stand-in.
      warn("\(legacyRootProblem): direct dependencies are guessed")
      incompleteReasons.append("v1 lockfile without a usable package.json: direct dependencies guessed")
      let required = Set(edges.values.flatMap { $0 })
      let topLevel = keys.filter { $0.hasPrefix(nodeModules) && Self.isProject(String($0.dropFirst(nodeModules.count))) }
      let topIDs = topLevel.compactMap { keyToID[$0] }
      let unreferenced = topIDs.filter { !required.contains($0) }
      roots = Set(unreferenced.isEmpty ? topIDs : unreferenced)
    }

    // Every map the graph above read: dev dependencies count for project entries only.
    var unknownMaps: [String] = []
    func checkMaps(_ entry: Entry, owner: String, isProject: Bool) {
      for map in entry.malformedMaps where map != "devDependencies" || isProject {
        unknownMaps.append("'\(map)' of \(owner)")
      }
    }
    if let root { checkMaps(root, owner: "the project", isProject: true) }
    for key in keys where key != "" && entries[key]?.link != true && (keyToID[key] != nil || isMember(key)) {
      checkMaps(entries[key]!, owner: "'\(key)'", isProject: Self.isProject(key))
    }
    for map in unknownMaps { warn("Ignored \(map): not an object of version strings, so its dependencies are unknown") }
    if !unknownMaps.isEmpty {
      incompleteReasons.append("dependencies unknown: " + unknownMaps.joined(separator: ", "))
    }
    if !outsideScanRoot.isEmpty {
      incompleteReasons.append("outside the scan root: " + outsideScanRoot.joined(separator: ", "))
    }
    if !unresolved.isEmpty {
      incompleteReasons.append("unresolved: " + unresolved.sorted().joined(separator: ", "))
    }
    // Each component's install directory; a link's component is its target's. A package installed at
    // several places keeps the smallest path, so the choice does not depend on dictionary order.
    var directories: [ComponentID: RelativePath] = [:]
    for (key, id) in keyToID {
      let location = source.directory.appending(key)
      directories[id] = min(directories[id] ?? location, location)
    }
    return CatalogResult(
      ecosystem: .npm, source: source, roots: roots.sorted(),
      components: components.values.sorted { $0.id < $1.id }, edges: edges,
      completeness: incompleteReasons.isEmpty ? .complete : .incomplete(reason: incompleteReasons.joined(separator: "; ")),
      diagnostics: diagnostics, packageDirectories: directories.mapValues(PackageLocation.scan))
  }

  private mutating func addRoots(
    of root: Entry, from key: String, owner: String, reportMissing: Bool, into roots: inout Set<ComponentID>
  ) {
    for (name, isRequired) in Self.declared(root, includeDev: true) {
      if let id = connect(name, from: key, owner: owner, required: isRequired && reportMissing) { roots.insert(id) }
    }
  }

  /// The dependencies `entry` declares, sorted, required ones first. npm leaves out optional and peer
  /// dependencies it could not install, so a missing one is not unresolved; one also declared as required
  /// is required.
  private static func declared(_ entry: Entry, includeDev: Bool) -> [(name: String, required: Bool)] {
    let direct = includeDev ? entry.dependencies.merging(entry.devDependencies) { a, _ in a } : entry.dependencies
    let soft = entry.optionalDependencies.merging(entry.peerDependencies) { a, _ in a }.keys.filter { direct[$0] == nil }
    return direct.keys.sorted().map { ($0, true) } + soft.sorted().map { ($0, false) }
  }

  /// Installed outside `node_modules`: the project, a workspace member or a `file:` link target.
  /// Only a whole `node_modules` path segment counts: `x_node_modules/` is an ordinary folder.
  private static func isProject(_ key: String) -> Bool {
    !key.hasPrefix(nodeModules) && !key.contains("/" + nodeModules)
  }

  /// A workspace member: a key outside `node_modules` matching the root's `workspaces` globs.
  private func isMember(_ key: String) -> Bool {
    guard Self.isProject(key) else { return false }
    let segments = RelativePath(key).string.split(separator: "/").map(String.init)
    return workspacePatterns.contains { Glob.matches(pattern: $0, segments: segments) }
  }

  // MARK: Components

  private mutating func addComponent(key: String, entry: Entry) {
    let location = source.directory.appending(key)
    // A `../` ID would depend on where the scan root is checked out, as in NativeSBOMReader; installs
    // under such a directory belong to code outside the scan, so they are skipped too.
    if location.escapesRoot {
      outsideScanRoot.append(key)
      return warn("Skipped '\(key)': local path is outside the scan root")
    }
    let version: String
    if let v = entry.version, !v.isEmpty {
      version = v
    } else if isMember(key) {
      // A workspace member without a version is project-side and has no component.
      return
    } else if Self.isProject(key) {
      // A `file:` link target without a version is still a local package.
      let name = entry.name ?? location.lastComponent
      keyToID[key] = .local(location)
      components[.local(location)] = Component(
        id: .local(location), name: name, scope: entry.dev ? .optional : .required,
        license: entry.license.map { LicenseInfo(declared: $0) }, foundIn: [source])
      return
    } else {
      return skip(key, "no version")
    }
    // npm omits `name` when it equals the folder name; outside node_modules that folder is the location.
    var name = entry.name
      ?? (Self.isProject(key) ? location.lastComponent : Self.name(fromKey: key))
    var actualVersion = version
    // `npm:real@1.2.3` is how npm records an alias; v1 puts it in `version`.
    if version.hasPrefix("npm:") {
      let spec = version.dropFirst(4)
      guard let at = spec.lastIndex(of: "@"), at != spec.startIndex else {
        return skip(key, "unparseable alias version '\(version)'")
      }
      name = String(spec[..<at])
      actualVersion = String(spec[spec.index(after: at)...])
    }
    guard let name, !name.isEmpty else { return skip(key, "no package name") }
    // v2/v3 keep the package.json version and record the source in `resolved`; v1 puts git, file and
    // URL specs in `version` instead, and then the version itself is unknown.
    let isSpec = actualVersion.contains(":") || actualVersion.contains("/")
    guard let packageSource = Self.source(of: isSpec ? actualVersion : entry.resolved) else {
      let spec = removingUserinfo(isSpec ? actualVersion : entry.resolved ?? "")
      return skip(key, "'\(spec)' is not a known source")
    }
    let componentVersion = isSpec ? nil : actualVersion

    // git, file and non-registry tarball sources, workspace members and v1 specs are not (or not provably)
    // the registry package of the same name, so a registry purl would invite false vulnerability matches. They are
    // identified by their location instead.
    var purl: PackageURL?
    var vcs: VCSReference?
    switch packageSource {
    case .registry where Self.isProject(key) || isSpec, .local: break
    case .registry: purl = PackageURL.npm(name: name, version: componentVersion)
    case .git(let reference): vcs = reference
    }
    let id = purl.map(ComponentID.purl) ?? .local(location)
    keyToID[key] = id

    var hashes: Set<Hash> = []
    if let integrity = entry.integrity {
      let (parsed, malformed) = Self.hashes(from: integrity)
      hashes = parsed
      if malformed { warn("Ignored malformed integrity of '\(key)'") }
    }
    let incoming = Component(
      id: id, purl: purl, name: name, version: componentVersion,
      // `devOptional` packages are also optional dependencies of production code, so
      // `npm install --omit=dev` installs them; only `dev` is dev-only.
      scope: entry.dev ? .optional : .required, hashes: hashes,
      license: entry.license.map { LicenseInfo(declared: $0) }, vcs: vcs, foundIn: [source])

    if var existing = components[id] {
      existing.scope = max(existing.scope, incoming.scope)
      existing.hashes.formUnion(incoming.hashes)
      existing.license = existing.license ?? incoming.license
      components[id] = existing
    } else {
      components[id] = incoming
    }
  }

  private enum Source {
    case registry, git(VCSReference), local
  }

  /// Classifies a `resolved` URL or v1 version spec. A missing one is a registry install, and so is an
  /// http(s) URL with the registry tarball shape (`/-/` in its path) or from GitHub Packages, whose
  /// tarballs have no `/-/`. Any other tarball URL may hold any code, so it is local like a `file:` one.
  /// `nil` means an unknown spec.
  private static func source(of spec: String?) -> Source? {
    guard let spec, !spec.isEmpty else { return .registry }
    let lower = spec.lowercased()
    if lower.hasPrefix("file:") { return .local }
    if lower.hasPrefix("github:") {
      let (path, revision) = splitFragment(String(spec.dropFirst("github:".count)))
      return .git(VCSReference(url: "https://github.com/\(path).git", revision: revision))
    }
    if lower.hasPrefix("git+") || lower.hasPrefix("git:") {
      let (url, revision) = splitFragment(lower.hasPrefix("git+") ? String(spec.dropFirst(4)) : spec)
      return .git(VCSReference(url: url, revision: revision))
    }
    guard let url = URL(string: spec), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http"
    else { return nil }
    // https://codeload.github.com/<owner>/<repo>/tar.gz/<revision>
    if url.host?.lowercased() == "codeload.github.com" {
      let parts = url.path.split(separator: "/")
      guard parts.count >= 2 else { return nil }
      return .git(
        VCSReference(url: "https://github.com/\(parts[0])/\(parts[1])", revision: parts.count >= 4 ? String(parts[3]) : nil))
    }
    return url.path.contains("/-/") || url.host?.lowercased() == "npm.pkg.github.com" ? .registry : .local
  }

  /// `url#fragment` into the URL and the fragment (a commit for git specs).
  private static func splitFragment(_ spec: String) -> (String, String?) {
    guard let hash = spec.firstIndex(of: "#") else { return (spec, nil) }
    let fragment = String(spec[spec.index(after: hash)...])
    return (String(spec[..<hash]), fragment.isEmpty ? nil : fragment)
  }

  /// The package name for a `…/node_modules/<name>` key.
  private static func name(fromKey key: String) -> String? {
    let start: String.Index
    if let range = key.range(of: "/node_modules/", options: .backwards) {
      start = range.upperBound
    } else if key.hasPrefix(nodeModules) {
      start = key.index(key.startIndex, offsetBy: nodeModules.count)
    } else {
      return nil
    }
    let name = String(key[start...])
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

  /// Resolves `name` as Node does for the package at `key`: `<key>/node_modules/<name>`, then the
  /// `node_modules` of each real ancestor directory. Links resolve to their target. The lock directory's
  /// `node_modules` is an ancestor of every key except a `../` link target, which walks up to `..` only.
  private func lookup(_ name: String, from key: String) -> String? {
    var base = key
    while true {
      let candidate = (base.isEmpty ? "" : base + "/") + nodeModules + name
      if entries[candidate] != nil { return target(of: candidate) }
      if skipped.contains(candidate) { return candidate }
      if let range = base.range(of: "/node_modules/", options: .backwards) {
        base = String(base[..<range.lowerBound])
      } else if base.isEmpty || base == ".." || base.hasSuffix("/..") {
        return nil
      } else if base.hasPrefix(nodeModules) {
        // A top-level install: only the root `node_modules` is left.
        base = ""
      } else {
        // A project directory: continue in its parent.
        base = base.lastIndex(of: "/").map { String(base[..<$0]) } ?? ""
      }
    }
  }

  private func target(of key: String) -> String? {
    var current = key
    for _ in 0..<8 {
      guard let entry = entries[current] else { return skipped.contains(current) ? current : nil }
      guard entry.link, let next = entry.resolved else { return entry.link ? nil : current }
      current = next
    }
    return nil
  }

  /// Resolves one dependency to its component ID; otherwise records it as unresolved when
  /// `required` or when it resolves to a skipped install. Missing optional and peer dependencies are
  /// normal in a lock file.
  private mutating func connect(_ name: String, from key: String, owner: String, required: Bool) -> ComponentID? {
    var required = required
    if let resolved = lookup(name, from: key) {
      if let id = keyToID[resolved] { return id }
      // Already reported as outside the scan root.
      if outsideScanRoot.contains(resolved) { return nil }
      // A link to a version-less workspace member points at the project itself.
      if isMember(resolved) && (entries[resolved]?.version ?? "").isEmpty { return nil }
      if skipped.contains(resolved) { required = true }
    }
    if required {
      unresolved.insert(name)
      if warnedUnresolved.insert("\(owner)\u{0}\(name)").inserted {
        warn("Unresolved dependency '\(name)' of \(owner)")
      }
    }
    return nil
  }
}
