public struct SBOMDocument: Sendable {
  public let root: Component
  public let inventory: Inventory
  public let diagnostics: [Diagnostic]
  /// The cryptographic assets found in the scanned sources; nil when the scan did not look for them.
  public let crypto: CryptoInventory?

  public init(root: Component, inventory: Inventory, diagnostics: [Diagnostic], crypto: CryptoInventory? = nil) {
    self.root = root
    self.inventory = inventory
    self.diagnostics = diagnostics
    self.crypto = crypto
  }
}
