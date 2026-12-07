import Foundation
import MartletModel

/// The scan's file system as catalogers see it: a file the walk did not list, such as a symlink or an
/// excluded file, is missing, as a skipped Package.resolved is to the Swift path.
public struct WalkedFileSystem: ReadOnlyFileSystem {
  /// What the walk found at a path.
  public enum Status: Sendable { case file, unreadable, absent }

  /// The file system that was walked. After the walk it maps paths to their raw on-disk names.
  public let base: LocalFileSystem
  public let walk: WalkResult
  private let files: Set<RelativePath>

  public init(base: LocalFileSystem, walk: WalkResult) {
    self.base = base
    self.walk = walk
    files = Set(walk.files)
  }

  public func status(_ p: RelativePath) -> Status {
    files.contains(p) ? .file : walk.unreadable[p] != nil ? .unreadable : .absent
  }

  public func read(_ p: RelativePath) throws -> Data {
    // An entry the walk could not inspect may be a symlink, so it is not opened either.
    guard status(p) == .file else { throw NotListed(path: p) }
    return try base.read(p)
  }

  public func readRegularFile(_ p: RelativePath, maxBytes: Int) throws -> Data {
    guard status(p) == .file else { throw NotListed(path: p) }
    return try base.readRegularFile(p, maxBytes: maxBytes)
  }

  struct NotListed: Error { let path: RelativePath }

  public func exists(_ p: RelativePath) -> Bool { status(p) != .absent }

  public func walk(excluding rules: ExcludeRules) throws -> WalkResult { try base.walk(excluding: rules) }
}
