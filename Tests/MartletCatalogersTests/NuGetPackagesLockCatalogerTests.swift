import Foundation
import Testing

@testable import MartletCatalogers
@testable import MartletModel

@Suite struct NuGetPackagesLockCatalogerTests {
  private func run(_ data: Data, path: String = "packages.lock.json") throws -> CatalogResult {
    try NuGetPackagesLockCataloger().catalog(
      InputFile(path: RelativePath(path), data: data), in: InMemoryFileSystem([:]))
  }

  private func run(json: String, path: String = "packages.lock.json") throws -> CatalogResult {
    try run(Data(json.utf8), path: path)
  }

  private func id(_ name: String, _ version: String) -> ComponentID {
    .purl(PackageURL.nuget(id: name, version: version))
  }

  private func component(_ r: CatalogResult, _ id: ComponentID) throws -> Component {
    try #require(r.components.first { $0.id == id })
  }

  @Test func acceptsLockfileNames() {
    let c = NuGetPackagesLockCataloger()
    #expect(c.accepts(RelativePath("packages.lock.json")))
    #expect(c.accepts(RelativePath("app/packages.lock.json")))
    #expect(!c.accepts(RelativePath("packages.config")))
    #expect(!c.accepts(RelativePath("package-lock.json")))
    #expect(c.ecosystem == .nuget)
  }

  @Test func readsFixture() throws {
    let r = try run(try fixture("nuget/packages.lock.json"))
    #expect(r.ecosystem == .nuget)
    #expect(r.completeness == .complete)
    #expect(r.diagnostics.isEmpty)
    // 5 registry packages + 1 project
    #expect(r.components.count == 6)
    #expect(r.components.map(\.id) == r.components.map(\.id).sorted())
    // 2 Direct + 1 Project are roots
    #expect(r.roots.count == 3)
    #expect(r.roots.contains(id("CommunityToolkit.Mvvm", "8.4.2")))
    #expect(r.roots.contains(id("Microsoft.Data.Sqlite", "10.0.12")))
    #expect(r.roots.contains(ComponentID.local(RelativePath("mnccheck.win.interop"))))
    // source is the lock file
    #expect(r.source == RelativePath("packages.lock.json"))
  }

  @Test func decodesContentHash() throws {
    let r = try run(try fixture("nuget/packages.lock.json"))
    let comp = try component(r, id("CommunityToolkit.Mvvm", "8.4.2"))
    #expect(comp.hashes.count == 1)
    let hash = try #require(comp.hashes.first)
    #expect(hash.algorithm == .sha512)
    // 64 bytes decoded from base64 → 128 hex chars
    #expect(hash.hex.count == 128)
    #expect(hash.hex.allSatisfy { $0.isHexDigit })
  }

  @Test func buildsEdges() throws {
    let r = try run(try fixture("nuget/packages.lock.json"))
    let sqliteEdges = r.edges[id("Microsoft.Data.Sqlite", "10.0.12")] ?? []
    #expect(sqliteEdges.contains(id("Microsoft.Data.Sqlite.Core", "10.0.12")))
    #expect(sqliteEdges.contains(id("SQLitePCLRaw.bundle_e_sqlite3", "2.1.12")))
    #expect(sqliteEdges.contains(id("SQLitePCLRaw.core", "2.1.12")))
    let coreEdges = r.edges[id("Microsoft.Data.Sqlite.Core", "10.0.12")] ?? []
    #expect(coreEdges == [id("SQLitePCLRaw.core", "2.1.12")])
    // Leaf package has no edges
    #expect((r.edges[id("SQLitePCLRaw.core", "2.1.12")] ?? []).isEmpty)
  }

  @Test func projectEntryIsLocal() throws {
    let localID = ComponentID.local(RelativePath("mnccheck.win.interop"))
    let r = try run(try fixture("nuget/packages.lock.json"))
    let comp = try component(r, localID)
    // Name is the original key from the lock file
    #expect(comp.name == "mnccheck.win.interop")
    #expect(comp.purl == nil)
    #expect(comp.version == nil)
    // Project entries are roots
    #expect(r.roots.contains(localID))
  }

  @Test func mergesCrossFramework() throws {
    // Same (id, version) in net8.0 and net8.0/win-x64 → one component, hashes merged
    let r = try run(json: """
      {"version":1,"dependencies":{
        "net8.0":{
          "Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3",
            "contentHash":"WadCzGEc2U+3e20avRLng4qNtt4zoOGWrdUISqJWrHe3/FSnrYjuM5Sb4yQb09LhkBXrrI4Zt3dLKgRMbItsrg=="}
        },
        "net8.0/win-x64":{
          "Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3",
            "contentHash":"WadCzGEc2U+3e20avRLng4qNtt4zoOGWrdUISqJWrHe3/FSnrYjuM5Sb4yQb09LhkBXrrI4Zt3dLKgRMbItsrg=="}
        }
      }}
      """)
    #expect(r.components.count == 1)
    #expect(r.roots.count == 1)
  }

  @Test func edgesResolvedCaseInsensitively() throws {
    // Dependency key uses different casing than the entry key
    let r = try run(json: """
      {"version":1,"dependencies":{"net8.0":{
        "Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3",
          "contentHash":"WadCzGEc2U+3e20avRLng4qNtt4zoOGWrdUISqJWrHe3/FSnrYjuM5Sb4yQb09LhkBXrrI4Zt3dLKgRMbItsrg==",
          "dependencies":{"serilog":"4.0.2"}},
        "Serilog":{"type":"Transitive","resolved":"4.0.2",
          "contentHash":"WadCzGEc2U+3e20avRLng4qNtt4zoOGWrdUISqJWrHe3/FSnrYjuM5Sb4yQb09LhkBXrrI4Zt3dLKgRMbItsrg=="}
      }}}
      """)
    let edges = r.edges[id("Newtonsoft.Json", "13.0.3")] ?? []
    #expect(edges.contains(id("Serilog", "4.0.2")))
  }

  @Test func malformedJSONThrows() {
    #expect(throws: (any Error).self) {
      try run(json: "not json at all")
    }
  }

  @Test func emptyLockIsComplete() throws {
    let r = try run(json: """
      {"version":1,"dependencies":{"net8.0":{}}}
      """)
    #expect(r.completeness == .complete)
    #expect(r.components.isEmpty)
    #expect(r.roots.isEmpty)
  }
}
