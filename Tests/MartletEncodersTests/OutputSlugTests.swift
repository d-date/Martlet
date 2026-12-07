import MartletEncoders
import MartletModel
import Testing

/// The first 8 hex digits of the SHA-256 of each path string (`printf '%s' <path> | shasum -a 256`).
private let shortDigests = [
  ".": "cdb4ee2a", "root": "4813494d", "apps/web": "3b4e3efd", "apps-web": "8e337882", "Web": "29751047",
  "web": "4b5e57f6",
]

private func shortDigest(_ path: String) -> String { shortDigests[path]! }

@Test func slugsJoinPathSegments() {
  let slugs = outputSlugs([RelativePath("apps/web"), RelativePath("server"), RelativePath("Web App"), RelativePath("a/b.c/d_e")])
  #expect(slugs[RelativePath("apps/web")] == "apps-web")
  #expect(slugs[RelativePath("server")] == "server")
  #expect(slugs[RelativePath("Web App")] == "Web_App")
  #expect(slugs[RelativePath("a/b.c/d_e")] == "a-b.c-d_e")
  #expect(outputSlugs([RelativePath(".")]) == [RelativePath("."): "root"])
}

@Test func slugsAreUniqueAndStable() {
  let projects = [".", "apps/web", "apps-web", "root", "Web App"].map(RelativePath.init)
  let slugs = outputSlugs(projects)
  #expect(slugs[RelativePath(".")] == "root-" + shortDigest("."))
  #expect(slugs[RelativePath("root")] == "root-" + shortDigest("root"))
  #expect(slugs[RelativePath("apps/web")] == "apps-web-" + shortDigest("apps/web"))
  #expect(slugs[RelativePath("apps-web")] == "apps-web-" + shortDigest("apps-web"))
  #expect(slugs[RelativePath("Web App")] == "Web_App")
  #expect(Set(slugs.values.map { $0.lowercased() }).count == projects.count)
  #expect(outputSlugs(projects.reversed()) == slugs)
}

@Test func slugsCollideIgnoringCase() {
  let slugs = outputSlugs([RelativePath("Web"), RelativePath("web")])
  #expect(slugs[RelativePath("Web")] == "Web-" + shortDigest("Web"))
  #expect(slugs[RelativePath("web")] == "web-" + shortDigest("web"))
}

@Test func slugIsBoundedForLongPaths() {
  // Two 140-char ASCII segments join to a 281-byte slug, exceeding the 238-byte stem limit.
  let longA = String(repeating: "a", count: 140)
  let longB = String(repeating: "b", count: 140)
  let path = RelativePath("\(longA)/\(longB)")
  let slug = outputSlugs([path])[path]!
  #expect(slug.utf8.count <= 238, "slug must fit in 238 bytes (255 − 1 − 16 suffix reserve)")
  // A sibling directory named exactly the bounded stem must not get the same file name.
  let sibling = RelativePath(slug)
  let withSibling = outputSlugs([path, sibling])
  #expect(withSibling[path]! != withSibling[sibling]!)
  #expect(withSibling.values.allSatisfy { $0.utf8.count <= 238 })
  // A different long path must produce a different slug.
  let longC = String(repeating: "c", count: 140)
  let path2 = RelativePath("\(longA)/\(longC)")
  let bothSlugs = outputSlugs([path, path2])
  #expect(bothSlugs[path]! != bothSlugs[path2]!)
  // Output is stable: same input gives same slug.
  #expect(outputSlugs([path])[path]! == slug)
  // Short paths are still exact.
  #expect(outputSlugs([RelativePath("apps/web")])[RelativePath("apps/web")] == "apps-web")
}
