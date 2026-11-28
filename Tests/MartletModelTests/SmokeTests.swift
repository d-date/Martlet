import Testing

@testable import MartletModel

@Test func packageBuilds() { #expect(Bool(true)) }

/// A local path cannot spell another component's ID: `#` and `%` in it are escaped, so neither the
/// `#product:` delimiter nor an escape of one can appear.
@Test func localIDsDoNotCollideWithProductIDs() {
  let product = ComponentID.local(RelativePath("App")).product("Core")
  #expect(ComponentID.local(RelativePath("App#product:Core")) != product)
  #expect(ComponentID.local(RelativePath("App#product:Core")).rawValue == "file:App%23product:Core")
  #expect(ComponentID.local(RelativePath("App%23product:Core")) != ComponentID.local(RelativePath("App#product:Core")))
  #expect(ComponentID.local(RelativePath("a b/c")).rawValue == "file:a b/c")
}
