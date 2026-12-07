import Foundation
import Testing

@testable import MartletCatalogers
@testable import MartletModel

private func run(
  _ data: Data, path: String = "package-lock.json", files: [String: String] = [:]
) throws -> CatalogResult {
  try NPMPackageLockCataloger().catalog(
    InputFile(path: RelativePath(path), data: data), in: InMemoryFileSystem(files))
}

private func run(
  json: String, path: String = "package-lock.json", files: [String: String] = [:]
) throws -> CatalogResult {
  try run(Data(json.utf8), path: path, files: files)
}

private func id(_ name: String, _ version: String) -> ComponentID {
  .purl(PackageURL.npm(name: name, version: version))
}

private func component(_ r: CatalogResult, _ id: ComponentID) throws -> Component {
  try #require(r.components.first { $0.id == id })
}

private func edges(_ r: CatalogResult, from: ComponentID) -> Set<ComponentID> { r.edges[from] ?? [] }

@Test func acceptsLockfileNames() {
  let c = NPMPackageLockCataloger()
  #expect(c.accepts(RelativePath("package-lock.json")))
  #expect(c.accepts(RelativePath("web/npm-shrinkwrap.json")))
  #expect(!c.accepts(RelativePath("package.json")))
  #expect(!c.accepts(RelativePath("yarn.lock")))
  #expect(c.ecosystem == .npm)
}

@Test func readsV3Graph() throws {
  let r = try run(try fixture("npm/lock-v3.json"))
  #expect(r.ecosystem == .npm)
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
  // The project itself (commander@15.1.0) has no component.
  #expect(!r.components.contains { $0.name == "commander" })
  #expect(r.components.count == 214)
  #expect(r.components.map(\.id) == r.components.map(\.id).sorted())
  // roots are the project's devDependencies.
  #expect(r.roots.count == 10)
  #expect(r.roots.contains(id("typescript", "6.0.3")))
  #expect(r.roots.contains(id("@types/node", try #require(version(of: "@types/node", in: r)))))
  // Transitive edges.
  #expect(
    edges(r, from: id("@babel/code-frame", "7.29.7"))
      == [
        id("@babel/helper-validator-identifier", "7.29.7"), id("js-tokens", "4.0.0"),
        id("picocolors", "1.1.1"),
      ])
  let first = try component(r, id("js-tokens", "4.0.0"))
  #expect(first.name == "js-tokens" && first.version == "4.0.0" && first.kind == .library)
  #expect(first.purl?.description == "pkg:npm/js-tokens@4.0.0")
  #expect(first.foundIn == [RelativePath("package-lock.json")])
  #expect(try component(r, id("@babel/code-frame", "7.29.7")).purl?.description == "pkg:npm/%40babel/code-frame@7.29.7")
  #expect(try component(r, id("@babel/code-frame", "7.29.7")).name == "@babel/code-frame")
  #expect(try component(r, id("@babel/code-frame", "7.29.7")).license == LicenseInfo(declared: "MIT"))
}

private func version(of name: String, in r: CatalogResult) -> String? {
  r.components.first { $0.name == name }?.version
}

@Test func convertsIntegrityToHex() throws {
  let r = try run(try fixture("npm/lock-v3.json"))
  let hashes = try component(r, id("js-tokens", "4.0.0")).hashes
  let hex =
    "45d2547e5704ddc5332a232a420b02bb4e853eef5474824ed1b7986cf84737893a6a9809b627dca02b53f5b7313a9601b690f690233a49bce0e026aeb16fcf29"
  #expect(hex.count == 128)
  #expect(hashes == [Hash(algorithm: .sha512, hex: hex)])

  // sha1 from a v1 lockfile.
  let v1 = try run(try fixture("npm/lock-v1.json"))
  #expect(
    try component(v1, id("requires-port", "1.0.0")).hashes
      == [Hash(algorithm: .sha1, hex: "925d2601d39ac485e091cf0da5c6e694dc3dcaff")])
}

@Test func keepsEveryHashOfAMultiHashIntegrity() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0",
          "integrity": "sha1-kl0mAdOaxIXgkc8NpcbmlNw9yv8= sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="}
      }}
      """)
  let hashes = try component(r, id("a", "1.0.0")).hashes
  #expect(hashes.count == 2)
  #expect(hashes.contains(Hash(algorithm: .sha1, hex: "925d2601d39ac485e091cf0da5c6e694dc3dcaff")))
  #expect(Set(hashes.map(\.algorithm)) == [.sha1, .sha512])
}

@Test func ignoresMalformedIntegrityWithWarning() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "integrity": "sha512-!!!not-base64!!!"}
      }}
      """)
  #expect(try component(r, id("a", "1.0.0")).hashes.isEmpty)
  #expect(r.diagnostics.count == 1)
  #expect(r.diagnostics[0].severity == .warning)
  #expect(r.completeness == .complete)
}

@Test func marksDevAsOptional() throws {
  let r = try run(try fixture("npm/lock-v3.json"))
  // Everything in this lock is a dev dependency.
  #expect(r.components.allSatisfy { $0.scope == .optional })

  let mixed = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "1.0.0", "c": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"},
        "node_modules/b": {"version": "1.0.0", "dev": true},
        "node_modules/c": {"version": "1.0.0", "dev": true, "optional": true}
      }}
      """)
  #expect(try component(mixed, id("a", "1.0.0")).scope == .required)
  #expect(try component(mixed, id("b", "1.0.0")).scope == .optional)
  // An optional dependency of a dev dependency is still dev-only.
  #expect(try component(mixed, id("c", "1.0.0")).scope == .optional)
}

@Test func devOptionalIsInstalledWithoutDevAndStaysRequired() throws {
  // npm sets devOptional when a package is a dev dependency and also an optional dependency of a
  // non-dev package; `npm install --omit=dev` still installs it.
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}, "devDependencies": {"c": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "optionalDependencies": {"c": "1.0.0"}},
        "node_modules/c": {"version": "1.0.0", "devOptional": true}
      }}
      """)
  #expect(try component(r, id("c", "1.0.0")).scope == .required)
}

@Test func optionalAloneStaysRequired() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "optional": true}
      }}
      """)
  #expect(try component(r, id("a", "1.0.0")).scope == .required)
  let v1 = try run(
    json: """
      {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "optional": true}}}
      """,
    files: ["package.json": #"{"dependencies": {"a": "1.0.0"}}"#])
  #expect(try component(v1, id("a", "1.0.0")).scope == .required)
  #expect(v1.completeness == .complete)
}

@Test func workspaceMembersContributeRootsEvenWhenNotListedAtTheRoot() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"]},
        "node_modules/m": {"resolved": "pkgs/m", "link": true},
        "pkgs/m": {"name": "m", "version": "1.0.0", "dependencies": {"a": "1.0.0"}, "devDependencies": {"b": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"},
        "node_modules/b": {"version": "1.0.0", "dev": true}
      }}
      """)
  #expect(Set(r.roots) == [id("a", "1.0.0"), id("b", "1.0.0")])
  #expect(edges(r, from: .local(RelativePath("pkgs/m"))) == [id("a", "1.0.0"), id("b", "1.0.0")])
  #expect(r.completeness == .complete)
}

@Test func versionedWorkspaceMemberHasNoRegistryPurl() throws {
  // A workspace member is local code, not the registry package of the same name.
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"utils": "*"}},
        "node_modules/utils": {"resolved": "pkgs/utils", "link": true},
        "pkgs/utils": {"name": "utils", "version": "1.0.0", "dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"}
      }}
      """,
    path: "web/package-lock.json")
  let member = ComponentID.local(RelativePath("web/pkgs/utils"))
  let c = try component(r, member)
  #expect(c.purl == nil)
  #expect(c.name == "utils" && c.version == "1.0.0")
  #expect(Set(r.roots) == [member, id("a", "1.0.0")])
  #expect(edges(r, from: member) == [id("a", "1.0.0")])
  #expect(r.completeness == .complete)
}

@Test func versionlessWorkspaceMemberIsProjectSide() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"m": "*"}},
        "node_modules/m": {"resolved": "pkgs/m", "link": true},
        "pkgs/m": {"name": "m", "dependencies": {"a": "1.0.0", "missing": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"}
      }}
      """)
  // No component for the member; its link is not unresolved; its dependencies are roots.
  #expect(r.components.map(\.id) == [id("a", "1.0.0")])
  #expect(r.roots == [id("a", "1.0.0")])
  // Its genuinely missing dependency is still reported, once.
  #expect(r.completeness == .incomplete(reason: "unresolved: missing"))
  #expect(r.diagnostics.count == 1)
}

/// A `file:` link target that is not a declared workspace member is an ordinary local package.
@Test func fileLinkTargetIsALocalPackageNotProjectCode() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"shared": "file:../shared"}},
        "node_modules/shared": {"resolved": "../shared", "link": true},
        "../shared": {"name": "shared", "dependencies": {"a": "1.0.0"}},
        "../shared/node_modules/a": {"version": "1.0.0"}
      }}
      """,
    path: "web/package-lock.json")
  let shared = ComponentID.local(RelativePath("shared"))
  let c = try component(r, shared)
  #expect(c.purl == nil && c.name == "shared" && c.version == nil)
  #expect(r.roots == [shared])
  #expect(edges(r, from: shared) == [id("a", "1.0.0")])
  #expect(r.completeness == .complete)
}

/// Node resolves a dependency of `../shared` from `shared/node_modules` and its real ancestors; the
/// lock directory's `node_modules` is not one of them.
@Test func linkTargetOutsideTheLockDirectoryDoesNotResolveFromTheLockDirectory() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"shared": "file:../shared", "lodash": "^4"}},
        "node_modules/shared": {"resolved": "../shared", "link": true},
        "../shared": {"name": "shared", "dependencies": {"lodash": "^3"}},
        "node_modules/lodash": {"version": "4.17.21"}
      }}
      """,
    path: "web/package-lock.json")
  let shared = ComponentID.local(RelativePath("shared"))
  #expect(edges(r, from: shared).isEmpty)
  #expect(r.completeness == .incomplete(reason: "unresolved: lodash"))
  #expect(r.diagnostics.map(\.message) == ["Unresolved dependency 'lodash' of '../shared'"])
}

@Test func linkTargetOutsideTheLockDirectoryResolvesFromItsOwnAncestors() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"shared": "file:../libs/shared"}},
        "node_modules/shared": {"resolved": "../libs/shared", "link": true},
        "../libs/shared": {"name": "shared", "dependencies": {"a": "^1", "b": "^1", "c": "^1"}},
        "../libs/shared/node_modules/a": {"version": "1.0.0"},
        "../libs/node_modules/b": {"version": "1.0.0"},
        "../node_modules/c": {"version": "1.0.0"},
        "node_modules/a": {"version": "2.0.0"},
        "node_modules/b": {"version": "2.0.0"},
        "node_modules/c": {"version": "2.0.0"}
      }}
      """,
    path: "web/package-lock.json")
  let shared = ComponentID.local(RelativePath("libs/shared"))
  #expect(edges(r, from: shared) == [id("a", "1.0.0"), id("b", "1.0.0"), id("c", "1.0.0")])
  #expect(r.completeness == .complete)
}

@Test func workspaceMemberResolvesFromEveryAncestorBeforeTheLockDirectory() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"m": "*"}},
        "node_modules/m": {"resolved": "pkgs/m", "link": true},
        "pkgs/m": {"version": "1.0.0", "dependencies": {"a": "^1"}},
        "pkgs/node_modules/a": {"version": "1.0.0"},
        "node_modules/a": {"version": "2.0.0"}
      }}
      """)
  #expect(edges(r, from: .local(RelativePath("pkgs/m"))) == [id("a", "1.0.0")])
  #expect(r.completeness == .complete)
}

@Test func linkTargetOutsideTheScanRootIsSkipped() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"shared": "file:../../shared"}},
        "node_modules/shared": {"resolved": "../../shared", "link": true},
        "../../shared": {"name": "shared", "version": "1.0.0", "dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"}
      }}
      """,
    path: "web/package-lock.json")
  #expect(!r.components.contains { $0.id.rawValue.hasPrefix("file:..") })
  #expect(!r.roots.contains(id("a", "1.0.0")))
  #expect(r.diagnostics.contains { $0.message.contains("'../../shared'") && $0.message.contains("outside the scan root") })
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
}

@Test func installsBelowALinkTargetOutsideTheScanRootAreSkipped() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"shared": "file:../../shared"}},
        "node_modules/shared": {"resolved": "../../shared", "link": true},
        "../../shared": {"name": "shared", "version": "1.0.0", "dependencies": {"b": "1.0.0"}},
        "../../shared/node_modules/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz"},
        "../../shared/node_modules/c": {"version": "1.0.0", "resolved": "git+https://example.com/c.git#abc"}
      }}
      """,
    path: "web/package-lock.json")
  // They are installed for code outside the scan, so they are not this project's packages.
  #expect(r.components.isEmpty)
  #expect(r.roots.isEmpty)
  for key in ["../../shared/node_modules/b", "../../shared/node_modules/c"] {
    #expect(r.diagnostics.contains { $0.message.contains("'\(key)'") && $0.message.contains("outside the scan root") })
  }
  guard case .incomplete(let reason) = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(reason.contains("../../shared/node_modules/b"))
}

@Test func dependencyOnALinkTargetOutsideTheScanRootIsNotAlsoUnresolved() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"shared": "file:../../shared", "gone": "1.0.0"}},
        "node_modules/shared": {"resolved": "../../shared", "link": true},
        "../../shared": {"name": "shared", "version": "1.0.0"}
      }}
      """,
    path: "web/package-lock.json")
  #expect(r.diagnostics.map(\.message).filter { $0.hasPrefix("Unresolved") } == ["Unresolved dependency 'gone' of the project"])
  guard case .incomplete(let reason) = r.completeness else {
    Issue.record("expected incomplete, got \(r.completeness)")
    return
  }
  #expect(reason == "outside the scan root: ../../shared; unresolved: gone")
}

@Test func installsBelowTheLockDirectoryInsideTheScanRootAreKept() throws {
  // `..` relative to a nested lock file is still inside the scan root.
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"b": "1.0.0"}},
        "../node_modules/b": {"version": "1.0.0"}
      }}
      """,
    path: "web/app/package-lock.json")
  #expect(r.components.map(\.id) == [id("b", "1.0.0")])
  #expect(!r.diagnostics.contains { $0.message.contains("outside the scan root") })
}

/// npm omits `name` from a lock entry when it equals the folder name, also for versioned entries.
@Test func versionedLocalPackageWithoutNameIsNamedAfterItsFolder() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"utils": "*", "shared": "file:../shared"}},
        "node_modules/utils": {"resolved": "pkgs/utils", "link": true},
        "pkgs/utils": {"version": "1.0.0", "dependencies": {"a": "1.0.0"}},
        "node_modules/shared": {"resolved": "../shared", "link": true},
        "../shared": {"version": "2.0.0"},
        "node_modules/a": {"version": "1.0.0"}
      }}
      """,
    path: "web/package-lock.json")
  let member = ComponentID.local(RelativePath("web/pkgs/utils"))
  let shared = ComponentID.local(RelativePath("shared"))
  #expect(try component(r, member).name == "utils")
  #expect(try component(r, shared).name == "shared")
  #expect(Set(r.roots) == [member, shared, id("a", "1.0.0")])
  #expect(edges(r, from: member) == [id("a", "1.0.0")])
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
}

/// An empty `version` is version-less, both for the component and for links that point at it.
@Test func workspaceMemberWithEmptyVersionIsProjectSide() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"m": "*"}},
        "node_modules/m": {"resolved": "pkgs/m", "link": true},
        "pkgs/m": {"name": "m", "version": "", "dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"}
      }}
      """)
  #expect(r.components.map(\.id) == [id("a", "1.0.0")])
  #expect(r.roots == [id("a", "1.0.0")])
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
}

@Test func resolvesWorkspaceLinks() throws {
  let r = try run(try fixture("npm/lock-v3-workspaces.json"))
  // Workspace members are identified by location, not a registry purl.
  let everything = ComponentID.local(RelativePath("src/everything"))
  let filesystem = ComponentID.local(RelativePath("src/filesystem"))
  // Links resolve to their target workspace; the link entry itself is not a component.
  #expect(r.components.filter { $0.name == "@modelcontextprotocol/server-everything" }.count == 1)
  #expect(try component(r, everything).version == "2.3.1")
  #expect(r.roots.contains(everything) && r.roots.contains(filesystem))
  #expect(r.roots.contains(.local(RelativePath("src/memory"))))
  #expect(try component(r, everything).purl == nil)
  // The workspace's own dependencies hang off the linked component.
  #expect(edges(r, from: filesystem).contains(id("minimatch", try #require(version(of: "minimatch", in: r)))))
  #expect(!r.components.contains { $0.name == "@modelcontextprotocol/servers" })
  #expect(r.completeness == .complete)
}

@Test func keepsMultipleVersions() throws {
  let r = try run(try fixture("npm/lock-v3-workspaces.json"))
  // `semver` is installed at 7.8.4 at the top level and at 5.7.2 under execa.
  #expect(r.components.contains { $0.id == id("semver", "7.8.4") })
  #expect(r.components.contains { $0.id == id("semver", "5.7.2") })
  #expect(r.components.filter { $0.name == "semver" }.count == 2)
  // Nested resolution: execa's cross-spawn@6 uses execa's nested semver, not the hoisted one.
  let nested = edges(r, from: id("cross-spawn", "6.0.6"))
  #expect(nested.contains(id("semver", "5.7.2")))
  #expect(!nested.contains(id("semver", "7.8.4")))
  #expect(edges(r, from: id("cross-spawn", "7.0.6")).contains(id("which", "2.0.2")))
  #expect(nested.contains(id("which", "1.3.1")))
}

@Test func recordsInstallDirectories() throws {
  let r = try run(try fixture("npm/lock-v3-workspaces.json"), path: "apps/x/package-lock.json")
  // Top-level install, a nested install of another version, and a workspace member.
  #expect(r.packageDirectories[id("ajv", "8.20.0")] == [.scan(RelativePath("apps/x/node_modules/ajv"))])
  #expect(r.packageDirectories[id("ajv", "6.15.0")] == [.scan(RelativePath("apps/x/node_modules/eslint/node_modules/ajv"))])
  #expect(
    r.packageDirectories[.local(RelativePath("apps/x/src/memory"))] == [.scan(RelativePath("apps/x/src/memory"))])
  // Every component has its directory, and nothing else does.
  #expect(Set(r.packageDirectories.keys) == Set(r.components.map(\.id)))
}

@Test func linkResolvesToTargetDirectory() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"lib": "file:lib", "a": "*"}},
        "node_modules/lib": {"resolved": "lib", "link": true},
        "lib": {"name": "lib", "version": "1.0.0"},
        "node_modules/a": {"version": "1.0.0"},
        "lib/node_modules/a": {"version": "1.0.0"}
      }}
      """, path: "web/package-lock.json")
  #expect(r.packageDirectories[.local(RelativePath("web/lib"))] == [.scan(RelativePath("web/lib"))])
  // The same package installed twice: both paths, sorted, so each copy's license is read.
  #expect(
    r.packageDirectories[id("a", "1.0.0")] == [
      .scan(RelativePath("web/lib/node_modules/a")), .scan(RelativePath("web/node_modules/a")),
    ])
  #expect(r.packageDirectories.count == 2)
}

@Test func npmReadsV2() throws {
  let r = try run(try fixture("npm/lock-v2.json"))
  #expect(r.completeness == .complete)
  #expect(r.components.count == 66)  // aliased *-cjs installs fold into their real package
  #expect(r.roots.contains(id("typescript", "5.8.3")))
  #expect(r.roots.count == 4)
  // Optional platform packages are optional.
  #expect(try component(r, id("@esbuild/aix-ppc64", "0.23.1")).scope == .optional)
}

private func v1Manifest() throws -> String {
  String(decoding: try fixture("npm/lock-v1.package.json"), as: UTF8.self)
}

@Test func npmReadsV1() throws {
  let r = try run(try fixture("npm/lock-v1.json"), files: ["package.json": try v1Manifest()])
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
  #expect(r.components.count == 223)
  #expect(r.components.contains { $0.id == id("source-map", "0.5.7") })
  // Roots come from the sibling package.json (dependencies and devDependencies).
  let rootNames = Set(r.roots.compactMap { rid in r.components.first { $0.id == rid }?.name })
  #expect(
    rootNames == [
      "eventemitter3", "follow-redirects", "requires-port", "async", "auto-changelog", "concat-stream",
      "expect.js", "mocha", "nyc", "semver", "socket.io", "socket.io-client", "sse", "ws",
    ])
  #expect(r.roots.contains(id("ws", "3.3.3")))
  #expect(edges(r, from: id("follow-redirects", "1.9.0")) == [id("debug", "3.2.6")])
  #expect(edges(r, from: id("debug", "3.2.6")) == [id("ms", "2.1.2")])
  // Nested tree: @babel/generator@7.6.0 has its own source-map@0.5.7.
  #expect(edges(r, from: id("@babel/generator", "7.6.0")).contains(id("source-map", "0.5.7")))
}

@Test func v1ManifestIsReadBesideTheLock() throws {
  let r = try run(
    try fixture("npm/lock-v1.json"), path: "web/package-lock.json",
    files: ["web/package.json": try v1Manifest()])
  #expect(r.completeness == .complete)
  #expect(r.roots.count == 14)
}

@Test func v1WithoutManifestGuessesRootsAndIsIncomplete() throws {
  let expected = Completeness.incomplete(
    reason: "v1 lockfile without a usable package.json: direct dependencies guessed")
  for files in [[String: String](), ["package.json": "{ not json"]] {
    let r = try run(try fixture("npm/lock-v1.json"), files: files)
    #expect(r.completeness == expected)
    #expect(r.diagnostics.count == 1 && r.diagnostics[0].severity == .warning)
    // A malformed package.json is told apart from a missing one, with the decode error.
    let message = r.diagnostics.first?.message ?? ""
    if files.isEmpty {
      #expect(message == "No package.json beside the v1 lock file: direct dependencies are guessed")
    } else {
      #expect(message.hasPrefix("package.json beside the v1 lock file is malformed: "))
      #expect(message.hasSuffix(": direct dependencies are guessed"))
      #expect(message.count > "package.json beside the v1 lock file is malformed: : direct dependencies are guessed".count)
    }
    // The heuristic falls back to top-level installs nothing else resolves to.
    #expect(r.roots.contains(id("eventemitter3", "4.0.0")))
    #expect(!r.roots.isEmpty)
  }
}

@Test func v1NestedDependencyShadowsHoistedOne() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 1, "requires": true, "dependencies": {
        "app-dep": {"version": "1.0.0", "requires": {"x": "^1.0.0"},
          "dependencies": {"x": {"version": "1.5.0"}}},
        "x": {"version": "2.0.0"}
      }}
      """)
  #expect(edges(r, from: id("app-dep", "1.0.0")) == [id("x", "1.5.0")])
  #expect(Set(r.components.map(\.id)) == [id("app-dep", "1.0.0"), id("x", "1.5.0"), id("x", "2.0.0")])
  // x@2.0.0 is required by nothing, so the fallback guesses it is a direct dependency.
  #expect(Set(r.roots) == [id("app-dep", "1.0.0"), id("x", "2.0.0")])
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete")
    return
  }
}

@Test func unresolvedDependencyMakesIncomplete() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"missing-one": "^1", "missing-two": "^2"}}
      }}
      """)
  #expect(r.completeness == .incomplete(reason: "unresolved: missing-one, missing-two"))
  #expect(r.components.map(\.id) == [id("a", "1.0.0")])
  #expect(r.diagnostics.count == 2)
  #expect(r.diagnostics.allSatisfy { $0.severity == .warning && $0.source == RelativePath("package-lock.json") })
  #expect(r.diagnostics.contains { $0.message.contains("missing-one") })
}

@Test func dependencyListedTwiceIsReportedOnce() throws {
  // A versioned member or `file:` target has a component, so its own dependencies are walked as edges;
  // a name in both `dependencies` and `devDependencies` (or also optional) is one dependency.
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["pkgs/*"], "dependencies": {"utils": "*", "lib": "file:lib"}},
        "node_modules/utils": {"resolved": "pkgs/utils", "link": true},
        "node_modules/lib": {"resolved": "lib", "link": true},
        "pkgs/utils": {"name": "utils", "version": "1.0.0",
          "dependencies": {"gone": "^1"}, "devDependencies": {"gone": "^1"}},
        "lib": {"version": "1.0.0",
          "dependencies": {"absent": "^1"}, "devDependencies": {"absent": "^1"},
          "optionalDependencies": {"absent": "^1"}}
      }}
      """)
  #expect(r.completeness == .incomplete(reason: "unresolved: absent, gone"))
  let messages = r.diagnostics.map(\.message).sorted()
  #expect(messages == ["Unresolved dependency 'absent' of 'lib'", "Unresolved dependency 'gone' of 'pkgs/utils'"])
}

@Test func memberDependencyOnASkippedInstallIsReportedOnce() throws {
  // A versioned member's dependencies are seen both as project roots and as its own edges.
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["packages/*"]},
        "node_modules/a": {"resolved": "packages/a", "link": true},
        "packages/a": {"name": "a", "version": "1.0.0", "dependencies": {"x": "*"}},
        "node_modules/x": {}
      }}
      """)
  let unresolved = r.diagnostics.map(\.message).filter { $0.hasPrefix("Unresolved") }
  #expect(unresolved == ["Unresolved dependency 'x' of 'packages/a'"])
}

@Test func missingOptionalAndPeerDependenciesAreNotUnresolved() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0",
          "optionalDependencies": {"fsevents": "^2"},
          "peerDependencies": {"react": "^18"}}
      }}
      """)
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
}

@Test func missingRootOptionalDependencyIsNotUnresolved() throws {
  // npm leaves out optional dependencies it could not install (e.g. fsevents off macOS).
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}, "optionalDependencies": {"fsevents": "^2", "b": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0"},
        "node_modules/b": {"version": "1.0.0", "optional": true}
      }}
      """)
  #expect(Set(r.roots) == [id("a", "1.0.0"), id("b", "1.0.0")])
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
}

@Test func optionalOrPeerDependencyOnASkippedEntryIsUnresolved() throws {
  // npm installed each of these, but the entry was skipped, so the graph misses it. A nested entry that
  // was skipped also shadows the hoisted one, as Node resolution would.
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"optionalDependencies": {"unknown-source": "*", "no-version": "*", "bad-alias": "*",
          "not-object": "*", "absent": "*", "x": "1.0.0", "linked": "file:libs/linked"}},
        "node_modules/unknown-source": {"version": "1.0.0", "resolved": "ftp://host/a.tgz"},
        "node_modules/no-version": {},
        "node_modules/bad-alias": {"version": "npm:@1.0.0"},
        "node_modules/not-object": 42,
        "node_modules/linked": {"resolved": "libs/linked", "link": true},
        "libs/linked": 7,
        "node_modules/x": {"version": "1.0.0", "peerDependencies": {"y": "*"}},
        "node_modules/x/node_modules/y": [],
        "node_modules/y": {"version": "1.0.0"}
      }}
      """)
  #expect(r.completeness == .incomplete(reason: "unresolved: bad-alias, linked, no-version, not-object, unknown-source, y"))
  #expect(r.roots == [id("x", "1.0.0")])
  #expect(edges(r, from: id("x", "1.0.0")).isEmpty)
  #expect(r.diagnostics.contains { $0.message == "Unresolved dependency 'y' of 'node_modules/x'" })
}

@Test func v1DependencyOnASkippedEntryIsUnresolved() throws {
  // v1 has no optional dependencies of its own; the root's come from package.json.
  let r = try run(
    json: """
      {"lockfileVersion": 1, "dependencies": {"a": "junk", "b": {"version": "1.0.0"}}}
      """,
    files: ["package.json": #"{"dependencies": {"b": "1"}, "optionalDependencies": {"a": "1", "absent": "1"}}"#])
  #expect(r.completeness == .incomplete(reason: "unresolved: a"))
  #expect(r.roots == [id("b", "1.0.0")])
}

@Test func skipsOneBadEntryNotTheWholeFile() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"good": "1.0.0", "bad": "1.0.0"}},
        "node_modules/good": {"version": "1.0.0"},
        "node_modules/bad": {"integrity": "sha512-AAAA"},
        "node_modules/junk": 42
      }}
      """)
  #expect(r.components.map(\.id) == [id("good", "1.0.0")])
  #expect(r.roots == [id("good", "1.0.0")])
  #expect(r.diagnostics.contains { $0.message.contains("node_modules/bad") })
  #expect(r.diagnostics.contains { $0.message.contains("node_modules/junk") })
  // The root's dependency on the skipped package cannot be resolved.
  guard case .incomplete = r.completeness else {
    Issue.record("expected incomplete")
    return
  }
}

@Test func resolvesAliasesToTheRealPackage() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"my-alias": "npm:real-pkg@1.2.3"}},
        "node_modules/my-alias": {"name": "real-pkg", "version": "1.2.3"}
      }}
      """)
  #expect(r.roots == [id("real-pkg", "1.2.3")])
}

@Test func classifiesSourcesInEveryLockfileVersion() throws {
  // v2/v3 keep the package.json version and record the source in `resolved`; v1 records git, file and
  // tarball specs in `version`. An http(s) `resolved` URL is a registry install when its path has the
  // registry tarball shape (`/-/`) or it is GitHub Packages, whose tarballs have no `/-/`; git and file
  // sources and any other tarball URL are components without a registry purl, in every version.
  let v3 = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"reg": "1.0.0", "gh": "1.0.0", "g": "x", "c": "x", "f": "x", "t": "x"}},
        "node_modules/reg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/reg/-/reg-1.0.0.tgz"},
        "node_modules/gh": {"name": "@acme/lib", "version": "1.0.0",
          "resolved": "https://npm.pkg.github.com/download/@acme/lib/1.0.0/0123abcd"},
        "node_modules/g": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/g.git#abc123"},
        "node_modules/c": {"version": "2.0.0", "resolved": "https://codeload.github.com/o/c/tar.gz/def456"},
        "node_modules/f": {"version": "1.0.0", "resolved": "file:vendor/f-1.0.0.tgz"},
        "node_modules/t": {"version": "1.0.0", "resolved": "https://example.com/t.tgz"}
      }}
      """)
  #expect(
    v3.components.map(\.id) == [
      .local(RelativePath("node_modules/c")), .local(RelativePath("node_modules/f")),
      .local(RelativePath("node_modules/g")), .local(RelativePath("node_modules/t")), id("@acme/lib", "1.0.0"),
      id("reg", "1.0.0"),
    ])
  // v2/v3 still know its version.
  #expect(try component(v3, .local(RelativePath("node_modules/t"))).version == "1.0.0")
  let v1 = try run(
    json: """
      {"lockfileVersion": 1, "dependencies": {
        "reg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/reg/-/reg-1.0.0.tgz"},
        "g": {"version": "git+ssh://git@github.com/o/g.git#abc123"},
        "h": {"version": "github:o/h#fed789"},
        "f": {"version": "file:vendor/f-1.0.0.tgz"},
        "t": {"version": "https://example.com/t.tgz"}
      }}
      """,
    files: ["package.json": #"{"dependencies": {"reg": "1.0.0", "g": "x", "h": "x", "f": "x", "t": "x"}}"#])
  // v1 has no version for these specs, so a tarball URL is identified by location like git and file.
  #expect(
    v1.components.map(\.id) == [
      .local(RelativePath("node_modules/f")), .local(RelativePath("node_modules/g")),
      .local(RelativePath("node_modules/h")), .local(RelativePath("node_modules/t")), id("reg", "1.0.0"),
    ])
  let tarball = try component(v1, .local(RelativePath("node_modules/t")))
  #expect(tarball.purl == nil && tarball.version == nil && tarball.vcs == nil)
  for r in [v3, v1] {
    #expect(r.completeness == .complete)
    #expect(r.diagnostics.isEmpty)
    #expect(Set(r.roots) == Set(r.components.map(\.id)))
    let g = try component(r, .local(RelativePath("node_modules/g")))
    #expect(g.purl == nil)
    #expect(g.vcs == VCSReference(url: "ssh://git@github.com/o/g.git", revision: "abc123"))
    #expect(try component(r, .local(RelativePath("node_modules/f"))).vcs == nil)
  }
  #expect(try component(v3, .local(RelativePath("node_modules/g"))).version == "1.0.0")
  #expect(try component(v1, .local(RelativePath("node_modules/g"))).version == nil)
  #expect(
    try component(v3, .local(RelativePath("node_modules/c"))).vcs
      == VCSReference(url: "https://github.com/o/c", revision: "def456"))
  #expect(
    try component(v1, .local(RelativePath("node_modules/h"))).vcs
      == VCSReference(url: "https://github.com/o/h.git", revision: "fed789"))
}

@Test func rejectsUnknownAndMalformedLockfiles() {
  #expect(throws: CatalogerError.self) { try run(json: "not json") }
  #expect(throws: CatalogerError.unsupportedFormat("package-lock.json lockfileVersion 4")) {
    try run(json: #"{"lockfileVersion": 4, "packages": {}}"#)
  }
  #expect(throws: CatalogerError.self) { try run(json: #"{"packages": {}}"#) }
}

/// A `packages` or `dependencies` that is there but not an object of entries means a broken lock, not
/// one to read from the other key or to take for an empty project.
@Test(arguments: [
  (#"{"lockfileVersion": 2, "packages": [], "dependencies": {"a": {"version": "1.0.0"}}}"#, "packages"),
  (#"{"lockfileVersion": 3, "packages": "x"}"#, "packages"),
  (#"{"lockfileVersion": 1, "dependencies": []}"#, "dependencies"),
])
func entriesThatAreNotAnObjectAreMalformed(json: String, key: String) {
  #expect(throws: CatalogerError.malformed("package-lock.json: \(key) is not an object")) {
    try run(json: json, files: ["package.json": "{}"])
  }
}

@Test func registryContainsNPMCataloger() {
  #expect(CatalogerRegistry.all.contains { $0.ecosystem == .npm })
  #expect(
    CatalogerRegistry.catalogers(for: RelativePath("a/package-lock.json"), enabled: [.npm]).count == 1)
}

@Test func unknownSourceDiagnosticOmitsURLCredentials() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "resolved": "ftp://user:secret@host/a-1.0.0.tgz"}
      }}
      """)
  let message = try #require(r.diagnostics.first { $0.message.contains("not a known source") }?.message)
  #expect(message.contains("'ftp://host/a-1.0.0.tgz'"))
  #expect(!message.contains("secret"))
}

/// Only a whole `node_modules` path segment marks an install; `x_node_modules` is an ordinary folder.
@Test func folderNameEndingInNodeModulesIsNotAnInstall() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 3, "packages": {
        "": {"workspaces": ["tools_node_modules/*"], "dependencies": {"cli": "*"}},
        "node_modules/cli": {"resolved": "tools_node_modules/cli", "link": true},
        "tools_node_modules/cli": {"version": "1.0.0", "devDependencies": {"d": "1.0.0"}},
        "node_modules/d": {"version": "1.0.0"}
      }}
      """)
  let member = ComponentID.local(RelativePath("tools_node_modules/cli"))
  #expect(try component(r, member).purl == nil)
  #expect(edges(r, from: member) == [id("d", "1.0.0")])
  #expect(r.completeness == .complete)
}

@Test func v1GuessedRootsKeepScopeEndingInNodeModules() throws {
  let r = try run(
    json: """
      {"lockfileVersion": 1, "dependencies": {"@x_node_modules/y": {"version": "1.0.0"}}}
      """)
  #expect(r.roots == [id("@x_node_modules/y", "1.0.0")])
}

/// A dependency map that is there but not an object of strings says nothing about the dependencies, so
/// they are unknown: a warning, and an incomplete graph rather than one that drops the edges silently. A
/// null map is an absent one.
@Test(arguments: [
  // v3 install
  (#"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1.0.0"}}, "node_modules/a": {"version": "1.0.0", "dependencies": {"b": 1}}, "node_modules/b": {"version": "1.0.0"}}}"#,
   [String: String](), "'dependencies' of 'node_modules/a'"),
  // v3 root, every map the project's graph reads
  (#"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": {"x": 1}}}, "node_modules/a": {"version": "1.0.0"}}}"#,
   [:], "'dependencies' of the project"),
  (#"{"lockfileVersion": 3, "packages": {"": {"devDependencies": ["a"]}, "node_modules/a": {"version": "1.0.0"}}}"#,
   [:], "'devDependencies' of the project"),
  (#"{"lockfileVersion": 3, "packages": {"": {"optionalDependencies": "a"}, "node_modules/a": {"version": "1.0.0"}}}"#,
   [:], "'optionalDependencies' of the project"),
  (#"{"lockfileVersion": 3, "packages": {"": {"peerDependencies": {"a": null}}, "node_modules/a": {"version": "1.0.0"}}}"#,
   [:], "'peerDependencies' of the project"),
  // v1 `requires`
  (#"{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "requires": {"b": true}}, "b": {"version": "1.0.0"}}}"#,
   ["package.json": #"{"dependencies": {"a": "1.0.0"}}"#], "'requires' of 'node_modules/a'"),
  // package.json beside a v1 lock
  (#"{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}}"#,
   ["package.json": #"{"dependencies": ["a"]}"#], "'dependencies' of the project"),
])
func dependencyMapThatIsNotStringsMakesTheGraphIncomplete(json: String, files: [String: String], map: String) throws {
  let r = try run(json: json, files: files)
  #expect(r.completeness != .complete)
  #expect(r.diagnostics.contains { $0.severity == .warning && $0.message.contains(map) }, "\(r.diagnostics)")
}

@Test func nullDependencyMapIsAbsent() throws {
  let r = try run(
    json: #"{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1.0.0"}, "devDependencies": null}, "node_modules/a": {"version": "1.0.0", "dependencies": null}}}"#)
  #expect(r.completeness == .complete)
  #expect(r.diagnostics.isEmpty)
}
