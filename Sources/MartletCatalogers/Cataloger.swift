import Foundation
import MartletModel

public struct InputFile: Sendable {
  public let path: RelativePath
  public let data: Data

  public init(path: RelativePath, data: Data) {
    self.path = path
    self.data = data
  }
}

public protocol Cataloger: Sendable {
  var ecosystem: Ecosystem { get }
  func accepts(_ path: RelativePath) -> Bool
  func catalog(_ file: InputFile, in fs: some ReadOnlyFileSystem) throws -> CatalogResult
}

public enum CatalogerRegistry {
  /// All built-in catalogers; later tasks append their entries here.
  public static let all: [any Cataloger] = [SwiftPMResolvedCataloger(), NPMPackageLockCataloger()]

  /// Catalogers that accept `path` and whose ecosystem is enabled. `catalogers` is injectable for tests.
  public static func catalogers(
    for path: RelativePath, enabled: Set<Ecosystem>, from catalogers: [any Cataloger] = all
  ) -> [any Cataloger] {
    catalogers.filter { enabled.contains($0.ecosystem) && $0.accepts(path) }
  }
}
