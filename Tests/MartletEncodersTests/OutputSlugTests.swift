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
