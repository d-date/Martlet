import Foundation
import Testing

@testable import MartletCatalogers
@testable import MartletModel

private func run(_ content: String, path: String = "app/gradle.lockfile") throws -> CatalogResult {
  try GradleLockfileCataloger().catalog(
    InputFile(path: RelativePath(path), data: Data(content.utf8)), in: InMemoryFileSystem([:]))
}

private func purls(_ r: CatalogResult) -> [String] { r.components.compactMap { $0.purl?.description } }

private let incomplete = Completeness.incomplete(reason: "gradle.lockfile has no dependency graph")

@Test func readsBasicLockfile() throws {
  let content = try fixture("gradle/basic.lockfile")
  let r = try GradleLockfileCataloger().catalog(
    InputFile(path: RelativePath("app/gradle.lockfile"), data: content), in: InMemoryFileSystem([:]))
  #expect(
    Set(purls(r)) == [
      "pkg:maven/com.google.guava/guava@30.1.1-jre",
      "pkg:maven/junit/junit@4.13.2",
      "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
    ])
  #expect(r.completeness == incomplete)
  #expect(r.ecosystem == .gradle)
  #expect(r.roots == r.components.map(\.id))
  #expect(r.edges.isEmpty)
  let guava = try #require(r.components.first { $0.name == "guava" })
  #expect(guava.scope == .required && guava.version == "30.1.1-jre")
  #expect(guava.foundIn == [RelativePath("app/gradle.lockfile")])
  let junit = try #require(r.components.first { $0.name == "junit" })
  #expect(junit.scope == .optional)
  let commons = try #require(r.components.first { $0.name == "commons-lang3" })
  #expect(commons.scope == .required)
}

@Test func commentsAndBlankLinesIgnored() throws {
  let r = try run(
    """
    # comment

    # another comment
    com.example:foo:1.0=compileClasspath
    """)
  #expect(purls(r) == ["pkg:maven/com.example/foo@1.0"])
}

@Test func emptyMarkerIgnored() throws {
  let r = try run(
    """
    empty=compileClasspath,runtimeClasspath
    com.example:foo:1.0=compileClasspath
    """)
  #expect(purls(r) == ["pkg:maven/com.example/foo@1.0"])
  #expect(r.components.count == 1)
}

@Test func emptyMarkerWithNoConfigsIgnored() throws {
  let r = try run("empty=\ncom.example:foo:1.0=compileClasspath")
  #expect(r.components.count == 1)
}

@Test func testOnlyConfigurationsGetOptionalScope() throws {
  let r = try run("com.example:foo:1.0=testCompileClasspath,testRuntimeClasspath")
  #expect(r.components.first?.scope == .optional)
}

@Test func requiredWhenAnyConfigurationIsNotTest() throws {
  let r = try run("com.example:foo:1.0=compileClasspath,testCompileClasspath")
  #expect(r.components.first?.scope == .required)
}

@Test func androidTestConfigurationsAreTestOnly() throws {
  let r = try run("com.example:foo:1.0=androidTestImplementation,androidTestRuntimeOnly")
  #expect(r.components.first?.scope == .optional)
}

@Test func agpVariantUnitTestConfigurationsAreTestOnly() throws {
  let r = try run("com.example:foo:1.0=debugUnitTestRuntimeClasspath,releaseUnitTestCompileClasspath")
  #expect(r.components.first?.scope == .optional)
}

@Test func agpVariantAndroidTestConfigurationsAreTestOnly() throws {
  let r = try run("com.example:foo:1.0=debugAndroidTestCompileClasspath,debugAndroidTestRuntimeClasspath")
  #expect(r.components.first?.scope == .optional)
}

@Test func emptyConfigurationsDefaultToRequired() throws {
  let r = try run("com.example:foo:1.0=")
  #expect(r.components.first?.scope == .required)
}

@Test func duplicateCoordinateIsDeduped() throws {
  let r = try run(
    """
    com.example:foo:1.0=compileClasspath
    com.example:foo:1.0=testCompileClasspath
    """)
  #expect(r.components.count == 1)
  // First occurrence wins; compileClasspath is required.
  #expect(r.components.first?.scope == .required)
}

@Test func componentsAreSortedByID() throws {
  let r = try run(
    """
    org.z:z:1.0=compileClasspath
    com.a:a:1.0=compileClasspath
    """)
  #expect(r.components.map(\.id) == r.components.map(\.id).sorted())
}

@Test func acceptsOnlyGradleLockfile() {
  let c = GradleLockfileCataloger()
  #expect(c.accepts(RelativePath("gradle.lockfile")))
  #expect(c.accepts(RelativePath("app/gradle.lockfile")))
  #expect(!c.accepts(RelativePath("settings-gradle.lockfile")))
  #expect(!c.accepts(RelativePath("gradle/dependency-locks/compile.lockfile")))
  #expect(!c.accepts(RelativePath("other.lockfile")))
  #expect(c.ecosystem == .gradle)
}

@Test func malformedLineWithoutEqualsThrows() {
  do {
    _ = try run("com.example:foo:1.0")
    Issue.record("expected malformed error")
  } catch let CatalogerError.malformed(message) {
    #expect(!message.isEmpty)
  } catch {
    Issue.record("wrong error type: \(error)")
  }
}

@Test func malformedCoordinateTooFewPartsThrows() {
  do {
    _ = try run("com.example:foo=compileClasspath")
    Issue.record("expected malformed error")
  } catch let CatalogerError.malformed(message) {
    #expect(!message.isEmpty)
  } catch {
    Issue.record("wrong error type: \(error)")
  }
}

@Test func malformedCoordinateWithEmptyGroupThrows() {
  do {
    _ = try run(":artifact:1.0=compileClasspath")
    Issue.record("expected malformed error")
  } catch let CatalogerError.malformed(message) {
    #expect(!message.isEmpty)
  } catch {
    Issue.record("wrong error type: \(error)")
  }
}

@Test func emptyLockfileProducesNoComponents() throws {
  let r = try run("# just a comment\n")
  #expect(r.components.isEmpty && r.roots.isEmpty)
  #expect(r.completeness == incomplete)
}

@Test func foundInContainsSourcePath() throws {
  let r = try run("com.example:foo:1.0=compileClasspath", path: "app/gradle.lockfile")
  #expect(r.components.first?.foundIn == [RelativePath("app/gradle.lockfile")])
  #expect(r.source == RelativePath("app/gradle.lockfile"))
}

@Test func isTestConfigurationMatchesExpectedNames() {
  let test = GradleLockfileCataloger.isTestConfiguration
  // Gradle Java plugin
  #expect(test("testCompileClasspath"))
  #expect(test("testRuntimeClasspath"))
  #expect(test("testImplementation"))
  #expect(test("testRuntimeOnly"))
  #expect(test("testAnnotationProcessor"))
  // AGP androidTest prefix
  #expect(test("androidTestImplementation"))
  #expect(test("androidTestRuntimeOnly"))
  // AGP UnitTest variant
  #expect(test("debugUnitTestRuntimeClasspath"))
  #expect(test("releaseUnitTestCompileClasspath"))
  // AGP AndroidTest variant
  #expect(test("debugAndroidTestRuntimeClasspath"))
  #expect(test("debugAndroidTestCompileClasspath"))
  // Kotlin Multiplatform targets
  #expect(test("jvmTestCompileClasspath"))
  #expect(test("commonTestImplementation"))
  #expect(test("iosSimulatorArm64TestKotlinNativeCompileKlibraries"))
  // Non-test configurations
  #expect(!test("jvmRuntimeClasspath"))
  #expect(!test("latestCompileClasspath"))
  #expect(!test("compileClasspath"))
  #expect(!test("runtimeClasspath"))
  #expect(!test("implementation"))
  #expect(!test("annotationProcessor"))
  #expect(!test("debugCompileClasspath"))
  #expect(!test("releaseRuntimeClasspath"))
}

@Test func crlfLineEndingsAreRead() throws {
  let r = try run("# header\r\njunit:junit:4.13.2=testRuntimeClasspath\r\nempty=\r\n")
  #expect(purls(r) == ["pkg:maven/junit/junit@4.13.2"])
}
