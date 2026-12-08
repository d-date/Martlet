import Foundation
import Testing

@testable import MartletCatalogers
@testable import MartletModel

private func run(_ path: String = "go.mod", _ data: Data) throws -> CatalogResult {
  try GoModCataloger().catalog(
    InputFile(path: RelativePath(path), data: data), in: InMemoryFileSystem([:]))
}

private func run(_ data: Data) throws -> CatalogResult { try run("go.mod", data) }

private func run(_ path: String = "go.mod", content: String) throws -> CatalogResult {
  try run(path, Data(content.utf8))
}

private let incomplete = Completeness.incomplete(reason: "go.mod has no dependency graph")

@Test func goModAcceptsGoMod() {
  let c = GoModCataloger()
  #expect(c.accepts(RelativePath("go.mod")))
  #expect(c.accepts(RelativePath("subdir/go.mod")))
  #expect(!c.accepts(RelativePath("go.sum")))
  #expect(!c.accepts(RelativePath("go.mod.bak")))
  #expect(c.ecosystem == Ecosystem.go)
}

@Test func goModEmptyHasNoComponents() throws {
  let r = try run(content: "module example.com/mymod\n\ngo 1.21\n")
  #expect(r.components.isEmpty)
  #expect(r.roots.isEmpty)
  #expect(r.completeness == incomplete)
  #expect(r.edges.isEmpty)
  #expect(r.diagnostics.isEmpty)
}

@Test func goModDirectRequireIsRootAndComponent() throws {
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require golang.org/x/text v0.3.7
    """)
  #expect(r.components.count == 1)
  #expect(r.roots.count == 1)
  let purl = try #require(r.components.first?.purl)
  #expect(purl.description == "pkg:golang/golang.org/x/text@v0.3.7")
  #expect(r.roots == r.components.map(\.id))
  #expect(r.completeness == incomplete)
  #expect(r.edges.isEmpty)
}

@Test func goModIndirectRequireIsComponentButNotRoot() throws {
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require (
        golang.org/x/text v0.3.7
        golang.org/x/net v0.5.0 // indirect
    )
    """)
  #expect(r.components.count == 2)
  #expect(r.roots.count == 1)
  let rootID = try #require(r.roots.first)
  #expect(rootID.rawValue.contains("text"))
  let indirectID = try #require(r.components.first { !r.roots.contains($0.id) }?.id)
  #expect(indirectID.rawValue.contains("net"))
}

@Test func goModBlockFormRequireWithFixture() throws {
  let r = try run(try fixture("go/basic.mod"))
  // 2 direct + 1 indirect
  #expect(r.components.count == 3)
  #expect(r.roots.count == 2)
  #expect(r.completeness == incomplete)
  #expect(r.edges.isEmpty)
  // Output is sorted by component ID
  #expect(r.components.map(\.id) == r.components.map(\.id).sorted())
}

@Test func goModModuleReplacement() throws {
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require github.com/original/pkg v1.0.0
    replace github.com/original/pkg => github.com/fork/pkg v2.0.0
    """)
  #expect(r.components.count == 1)
  let purl = try #require(r.components.first?.purl)
  #expect(purl.description == "pkg:golang/github.com/fork/pkg@v2.0.0")
  #expect(r.roots == r.components.map(\.id))
}

@Test func goModVersionedReplaceOnlyMatchesExactVersion() throws {
  // Replace specifies old version v1.0.0, require is v2.0.0 → no replacement applied.
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require github.com/original/pkg v2.0.0
    replace github.com/original/pkg v1.0.0 => github.com/fork/pkg v1.5.0
    """)
  let purl = try #require(r.components.first?.purl)
  #expect(purl.description == "pkg:golang/github.com/original/pkg@v2.0.0")
}

@Test func goModReplaceBlockForm() throws {
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require (
        github.com/a/pkg v1.0.0
        github.com/b/pkg v2.0.0 // indirect
    )
    replace (
        github.com/a/pkg => github.com/forked/a v1.1.0
        github.com/b/pkg v2.0.0 => github.com/forked/b v2.1.0
    )
    """)
  #expect(r.components.count == 2)
  let purls = r.components.compactMap { $0.purl?.description }.sorted()
  #expect(purls.contains("pkg:golang/github.com/forked/a@v1.1.0"))
  #expect(purls.contains("pkg:golang/github.com/forked/b@v2.1.0"))
}

@Test func goModLocalPathReplacement() throws {
  let r = try run("subdir/go.mod", content: """
    module example.com/mymod
    go 1.21
    require github.com/somelib/pkg v1.0.0
    replace github.com/somelib/pkg => ./local/pkg
    """)
  #expect(r.components.count == 1)
  let comp = try #require(r.components.first)
  #expect(comp.purl == nil)
  #expect(comp.id == ComponentID.local(RelativePath("subdir/local/pkg")))
  #expect(comp.name == "pkg")
  #expect(r.roots == [comp.id])
}

@Test func goModLocalPathOutsideScanRootIsSkipped() throws {
  let r = try run("subdir/go.mod", content: """
    module example.com/mymod
    go 1.21
    require github.com/somelib/pkg v1.0.0
    replace github.com/somelib/pkg => ../../outside
    """)
  #expect(r.components.isEmpty)
  #expect(r.diagnostics.count == 1)
  #expect(r.diagnostics.first?.severity == .warning)
}

@Test func goModAbsoluteLocalPathIsSkipped() throws {
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require github.com/somelib/pkg v1.0.0
    replace github.com/somelib/pkg => /absolute/path/pkg
    """)
  #expect(r.components.isEmpty)
  #expect(r.diagnostics.count == 1)
}

@Test func goModModulePathWithNoSlashIsSkipped() throws {
  // A module path without '/' (e.g. a stdlib module that go.mod should never list as a require)
  // causes PackageURL.golang to return nil; the entry is skipped with a diagnostic.
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require stdlib v1.0.0
    """)
  #expect(r.components.isEmpty)
  #expect(r.diagnostics.count == 1)
  #expect(r.diagnostics.first?.severity == .warning)
}

@Test func goModQuotedModulePathIsUnquoted() throws {
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require "golang.org/x/text" v0.3.7
    """)
  #expect(r.components.count == 1)
  let purl = try #require(r.components.first?.purl)
  #expect(purl.description == "pkg:golang/golang.org/x/text@v0.3.7")
}

@Test func goModRetractAndExcludeAreIgnored() throws {
  // retract and exclude blocks must not trip up the parser.
  let r = try run(content: """
    module example.com/mymod
    go 1.21
    require golang.org/x/text v0.3.7
    retract (
        v1.0.0
        v1.1.0
    )
    exclude github.com/bad/pkg v1.0.0
    """)
  #expect(r.components.count == 1)
  #expect(r.diagnostics.isEmpty)
}

@Test func goModMalformedUTF8Throws() {
  let invalidUTF8 = Data([0x80, 0x80]) // bare continuation bytes
  do {
    _ = try run(invalidUTF8)
    Issue.record("expected malformed error")
  } catch let CatalogerError.malformed(msg) {
    #expect(!msg.isEmpty)
  } catch {
    Issue.record("wrong error: \(error)")
  }
}

@Test func goModReadsCRLF() throws {
  let r = try run(content: "module example.com/m\r\n\r\nrequire (\r\n\tgolang.org/x/crypto v0.30.0\r\n\tgolang.org/x/sys v0.28.0 // indirect\r\n)\r\n")
  #expect(r.components.compactMap { $0.purl?.description } == [
    "pkg:golang/golang.org/x/crypto@v0.30.0", "pkg:golang/golang.org/x/sys@v0.28.0",
  ])
  #expect(r.roots.count == 1)
}

@Test(arguments: ["..", ".\\sub", "..\\sibling", "."])
func goModReplaceWithAnyGoDirectoryFormIsLocal(_ target: String) throws {
  let r = try run("tools/go.mod", content: "module example.com/m\n\nrequire example.com/dep v1.0.0\n\nreplace example.com/dep => \(target)\n")
  let id = try #require(r.roots.first)
  #expect(id.rawValue.hasPrefix("file:"))
  #expect(r.diagnostics.isEmpty)
}

@Test func goModComponentIsNamedByItsModulePath() throws {
  let r = try run(content: "module example.com/m\n\nrequire github.com/foo/bar/v2 v2.1.0\n")
  #expect(r.components.map(\.name) == ["github.com/foo/bar/v2"])
}

// MARK: - Bug fixes (Copilot findings on PR #8)

// Finding 1: indirect detection must match Go's modfile.isIndirect rule.

@Test func goModIndirectlyRelatedCommentIsNotIndirect() throws {
  // "// indirectly related" contains "// indirect" as substring — must NOT be indirect.
  let r = try run(content: """
    module example.com/m
    go 1.21
    require golang.org/x/text v0.3.7 // indirectly related
    """)
  #expect(r.roots.count == 1, "indirectly related comment must not mark the dep as indirect")
}

@Test func goModNoSpaceIndirectComment() throws {
  // "//indirect" (no space after //) — must be indirect.
  let r = try run(content: """
    module example.com/m
    go 1.21
    require (
        golang.org/x/text v0.3.7 //indirect
    )
    """)
  #expect(r.roots.isEmpty, "//indirect (no space) must mark the dep as indirect")
}

@Test func goModExtraSpaceIndirectComment() throws {
  // "//  indirect" (extra space) — must be indirect.
  let r = try run(content: """
    module example.com/m
    go 1.21
    require (
        golang.org/x/text v0.3.7 //  indirect
    )
    """)
  #expect(r.roots.isEmpty, "//  indirect (extra space) must mark the dep as indirect")
}

@Test func goModIndirectSemicolonComment() throws {
  // "// indirect; go-generated" starts with "indirect;" — must be indirect.
  let r = try run(content: """
    module example.com/m
    go 1.21
    require (
        golang.org/x/text v0.3.7 // indirect; go-generated
    )
    """)
  #expect(r.roots.isEmpty, "// indirect; note must mark the dep as indirect")
}

// Finding 2: quoted paths with spaces must be tokenized as one token.

@Test func goModReplaceQuotedPathWithSpace() throws {
  let r = try run("sub/go.mod", content: """
    module example.com/m
    go 1.21
    require example.com/dep v1.0.0
    replace example.com/dep => "./local dep"
    """)
  #expect(r.components.count == 1)
  let comp = try #require(r.components.first)
  #expect(comp.purl == nil, "quoted local path must resolve as local component")
  #expect(comp.id == ComponentID.local(RelativePath("sub/local dep")))
}

@Test func goModReplaceBacktickPath() throws {
  let r = try run("sub/go.mod", content: "module example.com/m\ngo 1.21\nrequire example.com/dep v1.0.0\nreplace example.com/dep => `./local dep`\n")
  #expect(r.components.count == 1)
  let comp = try #require(r.components.first)
  #expect(comp.id == ComponentID.local(RelativePath("sub/local dep")))
}

// Finding 3: "=>" must be found as its own token; spacing around it is flexible.

@Test func goModReplaceTabbedArrow() throws {
  // Tabs around => instead of single spaces.
  let r = try run(content: "module example.com/m\ngo 1.21\nrequire example.com/dep v1.0.0\nreplace example.com/dep\t=>\t./local\n")
  #expect(r.components.count == 1)
  let comp = try #require(r.components.first)
  #expect(comp.purl == nil, "tab-separated => must still parse as local replacement")
}

// Cross-cutting: "//" inside a quoted string must not be treated as a comment.

@Test func goModDoubleSlashInQuotedPath() throws {
  let r = try run("root/go.mod", content: """
    module example.com/m
    go 1.21
    require example.com/dep v1.0.0
    replace example.com/dep => "./path//sub"
    """)
  #expect(r.components.count == 1)
  let comp = try #require(r.components.first)
  // The "//" is inside the quoted string, not a comment.
  #expect(comp.id == ComponentID.local(RelativePath("root/path//sub")))
}

@Test func goModBareDomainModuleIsRead() throws {
  let r = try run(content: "module example.com/m\n\nrequire example.com v1.0.0\n")
  #expect(r.components.compactMap { $0.purl?.description } == ["pkg:golang/example.com@v1.0.0"])
  #expect(r.diagnostics.isEmpty)
}

@Test(arguments: ["require (\n\texample.com/a v1.0.0\n", "replace (\n\texample.com/a => ./a\n"])
func goModUnclosedBlockIsMalformed(_ block: String) {
  #expect(throws: CatalogerError.self) { try run(content: "module example.com/m\n\n" + block) }
}

@Test(arguments: [
  (#""./l\x6fcal""#, "tools/local"), (#""./été""#, "tools/été"), (#""./a\101b""#, "tools/aAb"),
])
func goModReplacePathEscapesAreDecodedLikeGo(_ quoted: String, _ expected: String) throws {
  let r = try run("tools/go.mod", content: "module example.com/m\n\nrequire example.com/dep v1.0.0\n\nreplace example.com/dep => \(quoted)\n")
  #expect(r.roots == [.local(RelativePath(expected))])
}

@Test func goModInvalidStringEscapeIsMalformed() {
  #expect(throws: CatalogerError.self) {
    try run(content: "module example.com/m\n\nrequire example.com/dep v1.0.0\n\nreplace example.com/dep => \"./a\\qb\"\n")
  }
}

@Test(arguments: ["// indirect ", "// indirect\t", "//indirect  "])
func goModIndirectWithTrailingWhitespaceIsIndirect(_ comment: String) throws {
  let r = try run(content: "module example.com/m\n\nrequire example.com/dep v1.0.0 \(comment)\n")
  #expect(r.components.count == 1)
  #expect(r.roots.isEmpty)
}

@Test(arguments: ["// indirect;", "// indirect foo"])
func goModIndirectCommentFollowsModfileWords(_ comment: String) throws {
  let r = try run(content: "module example.com/m\n\nrequire example.com/dep v1.0.0 \(comment)\n")
  #expect(r.roots.count == 1)
}

@Test(arguments: [
  "example.com/a b", "Example.com/a", "example.com//a", "example.com/a/", "example.com/.a",
  "-example.com/a", "example.com/a\u{e9}", "nodot/a",
])
func goModInvalidModulePathIsSkipped(_ module: String) throws {
  let r = try run(content: "module example.com/m\n\nrequire \"\(module)\" v1.0.0\n")
  #expect(r.components.isEmpty)
  #expect(r.diagnostics.count == 1)
}

@Test func goModInvalidReplacementModulePathIsSkipped() throws {
  let r = try run(content: "module example.com/m\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => \"example.com/b c\" v1.0.0\n")
  #expect(r.components.isEmpty)
  #expect(r.diagnostics.count == 1)
}

@Test func goModValidModulePathWithMixedCaseIsRead() throws {
  let r = try run(content: "module example.com/m\n\nrequire github.com/BurntSushi/toml v1.3.2\n")
  #expect(r.components.first?.purl?.description == "pkg:golang/github.com/BurntSushi/toml@v1.3.2")
}
