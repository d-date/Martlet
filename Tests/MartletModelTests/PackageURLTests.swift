import Testing

@testable import MartletModel

@Suite struct PackageURLTests {
  @Test(arguments: [
    ("https://github.com/apple/swift-log.git", "1.17.2", "pkg:swift/github.com/apple/swift-log@1.17.2"),
    ("https://github.com/Alamofire/Alamofire/", "5.4.3", "pkg:swift/github.com/Alamofire/Alamofire@5.4.3"),
    ("git@GitHub.com:pointfreeco/swift-composable-architecture.git", "1.0.0", "pkg:swift/github.com/pointfreeco/swift-composable-architecture@1.0.0"),
    ("https://gitlab.com/group/sub/repo", nil, "pkg:swift/gitlab.com/group/sub/repo"),
    ("ssh://git@github.com:22/apple/swift-nio.git", "2.0.0", "pkg:swift/github.com/apple/swift-nio@2.0.0"),
    ("https://user:token@GitHub.com/Owner/Repo.git/", nil, "pkg:swift/github.com/Owner/Repo"),
    ("https://github.com/apple/swift-log.git?x=1#frag", nil, "pkg:swift/github.com/apple/swift-log"),
    // A non-default port names another server, so it stays in the host segment; ECMA-427 keeps ':' unencoded.
    ("https://git.example.com:8443/team/repo.git", nil, "pkg:swift/git.example.com:8443/team/repo"),
    ("ssh://git@Git.Example.com:2222/team/repo.git", nil, "pkg:swift/git.example.com:2222/team/repo"),
    ("http://git.example.com:8080/team/repo", nil, "pkg:swift/git.example.com:8080/team/repo"),
    ("https://git.example.com:22/team/repo", nil, "pkg:swift/git.example.com:22/team/repo"),
    // Default ports, written or not, are the same server.
    ("https://git.example.com:443/team/repo", nil, "pkg:swift/git.example.com/team/repo"),
    ("https://git.example.com:0443/team/repo", nil, "pkg:swift/git.example.com/team/repo"),
    ("http://git.example.com:80/team/repo", nil, "pkg:swift/git.example.com/team/repo"),
    ("git://git.example.com:9418/team/repo", nil, "pkg:swift/git.example.com/team/repo"),
    ("https://git.example.com:/team/repo", nil, "pkg:swift/git.example.com/team/repo"),
    // A URI path is percent-decoded once, so the purl encodes each character once.
    ("https://git.example.com/my%20team/my%20repo.git", nil, "pkg:swift/git.example.com/my%20team/my%20repo"),
    ("https://git.example.com/team/repo%2Egit", nil, "pkg:swift/git.example.com/team/repo"),
    // An scp-style path is not a URI; its '%' is literal.
    ("git@git.example.com:team/my%20repo.git", nil, "pkg:swift/git.example.com/team/my%2520repo"),
    // nor are its '?' and '#', so they are part of the name and not a query or fragment.
    ("git@git.example.com:team/lib#tools.git", nil, "pkg:swift/git.example.com/team/lib%23tools"),
    ("git@git.example.com:team/lib?tools.git", nil, "pkg:swift/git.example.com/team/lib%3Ftools"),
    ("deploy:s@git.example.com:team/my repo.git", nil, "pkg:swift/git.example.com/team/my%20repo"),
    ("git.example.com:~deploy/o/r.git", nil, "pkg:swift/git.example.com/~deploy/o/r"),
    ("git.example.com:/srv/o/r.git", nil, "pkg:swift/git.example.com/srv/o/r"),
    ("deploy:s@git.example.com:team/a:b/r.git", nil, "pkg:swift/git.example.com/team/a:b/r"),
    // A bracketed IPv6 host holds ':' that are neither the scp separator nor a port.
    ("git@[::1]:o/r.git", nil, "pkg:swift/%5B::1%5D/o/r"),
    ("deploy:s@[::1]:o/r.git", nil, "pkg:swift/%5B::1%5D/o/r"),
    ("ssh://git@[::1]:2222/o/r.git", nil, "pkg:swift/%5B::1%5D:2222/o/r"),
    ("https://u:p@[::1]:443/o/r.git?x#y", nil, "pkg:swift/%5B::1%5D/o/r"),
    // An scp-style host need not be dotted.
    ("gitserver:team/lib.git", nil, "pkg:swift/gitserver/team/lib"),
    // Userinfo never reaches the purl, wherever its password puts a ':' or '@'.
    ("deploy:secret@github.com:o/r.git", "1.0.0", "pkg:swift/github.com/o/r@1.0.0"),
    ("deploy:p@ss:word@github.com:o/r.git", nil, "pkg:swift/github.com/o/r"),
    ("deploy@github.com:o/r.git", nil, "pkg:swift/github.com/o/r"),
    ("deploy:secret@github.com:team@work/r.git", nil, "pkg:swift/github.com/team%40work/r"),
    ("https://user:pass@git.example.com/o/r", nil, "pkg:swift/git.example.com/o/r"),
    ("https://user:p@ss@git.example.com:8443/o/r", nil, "pkg:swift/git.example.com:8443/o/r"),
    ("ssh://user:pass@git.example.com/o/r.git", nil, "pkg:swift/git.example.com/o/r"),
    ("ssh://deploy:secret@git.example.com:2222/o/r.git", nil, "pkg:swift/git.example.com:2222/o/r"),
  ] as [(String, String?, String)])
  func swiftFromGitURL(url: String, version: String?, expected: String) {
    #expect(PackageURL.swift(gitURL: url, version: version)?.description == expected)
  }

  @Test(arguments: ["", "not a url", "https://github.com/onlyowner", "https://github.com", "file:///tmp/repo", "/tmp/a/b", "C:\\a\\b", "https://h/a/../b", "https://h:port/a/b", "https://h:99999999999999999999/a/b",
    // Decoding must not add a segment, hide '..', or accept a broken escape.
    "https://h/a/b%2Fc", "https://h/a/%2E%2E/b", "https://h/a/b%zz",
    // A Windows drive, not an scp-style host.
    "C:/src/team/repo", "c:/src/team/repo",
    // A '/' before the ':' makes a local path, not an scp-style host.
    "./team:o/r.git", "dir/x:o/r.git"])
  func swiftFromGitURLRejects(url: String) {
    #expect(PackageURL.swift(gitURL: url, version: nil) == nil)
  }

  @Test func swiftHostWithPortRoundTrips() throws {
    let purl = try #require(PackageURL.swift(gitURL: "https://git.example.com:8443/team/repo", version: "1.0.0"))
    #expect(try PackageURL(parsing: purl.description) == purl)
    // An encoded ':' decodes to the same package.
    #expect(try PackageURL(parsing: "pkg:swift/git.example.com%3A8443/team/repo@1.0.0") == purl)
  }

  @Test func swiftIPv6HostRoundTrips() throws {
    let purl = try #require(PackageURL.swift(gitURL: "git@[::1]:o/r.git", version: "1.0.0"))
    #expect(try PackageURL(parsing: purl.description) == purl)
  }

  @Test func swiftRegistry() {
    #expect(PackageURL.swiftRegistry(scope: "apple", name: "swift-log", version: "1.0.0").description == "pkg:swift/apple/swift-log@1.0.0")
  }

  @Test func mavenNuGetAndGolang() throws {
    #expect(PackageURL.maven(group: "com.google.guava", artifact: "guava", version: "33.0.0-jre").description
      == "pkg:maven/com.google.guava/guava@33.0.0-jre")
    #expect(PackageURL.nuget(id: "Microsoft.Data.Sqlite", version: "10.0.12").description
      == "pkg:nuget/Microsoft.Data.Sqlite@10.0.12")
    let go = try #require(PackageURL.golang(module: "golang.org/x/crypto", version: "v0.30.0"))
    #expect(go.description == "pkg:golang/golang.org/x/crypto@v0.30.0")
    #expect(try PackageURL(parsing: go.description) == go)
    #expect(PackageURL.golang(module: "example", version: nil) == nil)
    let bare = try #require(PackageURL.golang(module: "example.com", version: "v1.0.0"))
    #expect(bare.description == "pkg:golang/example.com@v1.0.0")
    #expect(try PackageURL(parsing: bare.description) == bare)
  }

  @Test func npmScoped() {
    #expect(PackageURL.npm(name: "@babel/core", version: "7.24.0").description == "pkg:npm/%40babel/core@7.24.0")
  }

  // npm names and scopes are case-sensitive in purl-spec; legacy packages such as JSONStream keep uppercase.
  @Test func npmKeepsCaseOfNameAndScope() throws {
    #expect(PackageURL.npm(name: "@Babel/Core", version: nil).description == "pkg:npm/%40Babel/Core")
    #expect(PackageURL.npm(name: "JSONStream", version: "1.0.0").description == "pkg:npm/JSONStream@1.0.0")
    let parsed = try PackageURL(parsing: "pkg:npm/JSONStream@1.0.0")
    #expect(parsed.name == "JSONStream")
    #expect(parsed != PackageURL.npm(name: "jsonstream", version: "1.0.0"))
  }

  @Test func swiftKeepsCase() throws {
    let p = try PackageURL(parsing: "pkg:swift/github.com/Alamofire/Alamofire@5.4.3")
    #expect(p.namespace == "github.com/Alamofire")
    #expect(p.name == "Alamofire")
  }

  @Test(arguments: [
    "pkg:npm/%40babel/core@7.24.0",
    "pkg:swift/github.com/apple/swift-log@1.17.2",
    "pkg:npm/foo@1.0.0?arch=x64#lib",
    "pkg:npm/foo@1.0.0%2Bbuild.5",
    "pkg:npm/foo@1.0.0?a=b%26c&z=%2F#a/b",
  ])
  func roundTrip(s: String) throws {
    #expect(try PackageURL(parsing: s).description == s)
  }

  @Test func parseDecodesAndNormalizes() throws {
    let p = try PackageURL(parsing: "PKG:NPM/%40Babel/Core@1.0.0%2Bx?B=2&a=1&empty=#./a//b/..")
    #expect(p.type == .npm)
    #expect(p.namespace == "@Babel")
    #expect(p.name == "Core")
    #expect(p.version == "1.0.0+x")
    #expect(p.qualifiers == ["b": "2", "a": "1"] as [String: String])
    #expect(p.subpath == "a/b")
    #expect(p.description == "pkg:npm/%40Babel/Core@1.0.0%2Bx?a=1&b=2#a/b")
  }

  @Test func versionSplitsOnRightmostAt() throws {
    let p = try PackageURL(parsing: "pkg:npm/%40scope/name@1.0.0")
    #expect(p.namespace == "@scope")
    #expect(p.version == "1.0.0")
  }

  @Test func encodesReservedCharacters() {
    let p = PackageURL(type: .swift, namespace: "github.com/a b", name: "r?#@", version: "1 2", qualifiers: ["k": "a&b=c"], subpath: "x y/z")
    #expect(p.description == "pkg:swift/github.com/a%20b/r%3F%23%40@1%202?k=a%26b%3Dc#x%20y/z")
    #expect(try! PackageURL(parsing: p.description) == p)
  }

  /// Keys that differ only in case collide after lowercasing; the value of the smallest original key
  /// wins, whatever order the dictionary yields them in.
  @Test func caseCollidingQualifierKeysResolveDeterministically() {
    for _ in 0..<50 {
      let keys = (0..<20).map { "k\($0)" }
      var qualifiers = Dictionary(uniqueKeysWithValues: keys.map { ($0, "v") })
      qualifiers["A"] = "upper"
      qualifiers["a"] = "lower"
      let p = PackageURL(type: .npm, namespace: nil, name: "x", version: "1", qualifiers: qualifiers, subpath: nil)
      #expect(p.qualifiers["a"] == "upper")
    }
  }

  @Test func qualifiersAreSorted() {
    let p = PackageURL(type: .npm, namespace: nil, name: "a", version: "1", qualifiers: ["z": "1", "a": "2"], subpath: nil)
    #expect(p.description == "pkg:npm/a@1?a=2&z=1")
  }

  @Test func comparableOrdersByCanonicalForm() {
    let a = PackageURL.npm(name: "a", version: "1")
    let b = PackageURL.npm(name: "b", version: "1")
    #expect(a < b)
    #expect([b, a].sorted() == [a, b])
  }

  @Test(arguments: [
    ("npm/foo", PurlError.notAPurl),
    ("pkg:npm", .missingName),
    ("pkg:npm/", .missingName),
    ("pkg:cargo/serde@1.0", .unsupportedType("cargo")),
    ("pkg:swift/swift-log@1.0.0", .missingNamespace),
    ("pkg:maven/guava@33.0.0", .missingNamespace),
    ("pkg:golang/crypto@v0.30.0", .missingNamespace),
  ] as [(String, PurlError)])
  func rejects(s: String, error: PurlError) {
    #expect(throws: error) { try PackageURL(parsing: s) }
  }

  @Test(arguments: ["pkg:npm/foo%zz", "pkg:npm/foo%4", "pkg:npm/foo%ff", "pkg:npm/a%2Fb", "pkg:npm/foo?novalue", "pkg:npm/foo?a=1&a=2", "pkg:npm/foo?=1", "pkg:npm/foo?1arch=x64", "pkg:npm/foo?bad%20key=x", "pkg:npm/foo?a%62=1", "pkg:npm/foo?k:y=1"])
  func rejectsMalformed(s: String) {
    #expect(throws: PurlError.self) { try PackageURL(parsing: s) }
  }
}
