public struct SBOMDocument: Sendable {
  public let root: Component
  public let inventory: Inventory
  public let diagnostics: [Diagnostic]

  public init(root: Component, inventory: Inventory, diagnostics: [Diagnostic]) {
    self.root = root
    self.inventory = inventory
    self.diagnostics = diagnostics
  }
}
