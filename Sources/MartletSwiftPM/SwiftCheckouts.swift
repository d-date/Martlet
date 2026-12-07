import Foundation
import MartletCatalogers
import MartletModel

/// Finds the checkout directory of each pinned Swift package dependency, so its license file can be read.
public enum SwiftCheckouts {
  /// Largest workspace-state.json read.
  static let maxStateBytes = 16 * 1_048_576
  /// Largest `.git/HEAD` read; a detached HEAD is 41 bytes.
  static let maxHeadBytes = 4096

  /// `r` with `packageDirectories` set for each top-level component with a VCS revision whose checkout
  /// is provably at that revision: the workspace state records it there and the checkout's own
  /// `.git/HEAD` names the same commit. A stale checkout is never used, since its license may not be the
  /// pinned version's.
  ///
  /// SwiftPM packages use `<package>/.build` in `fs`. Xcode projects use `sourcePackages` (the directory
  /// given with `--source-packages`) and nothing when it is nil. Other results are returned as is, and so
  /// is one without a readable version 7 workspace state.
  public static func locate(_ r: CatalogResult, in fs: LocalFileSystem, sourcePackages: LocalFileSystem?)
    -> CatalogResult
  {
    let place: (fs: LocalFileSystem, base: RelativePath, location: (RelativePath) -> PackageLocation)
    switch r.ecosystem {
    case .swiftpm: place = (fs, r.source.directory.appending(".build"), PackageLocation.scan)
    case .xcode:
      guard let sourcePackages else { return r }
      place = (sourcePackages, RelativePath("."), PackageLocation.sourcePackages)
    default: return r
    }
    guard
      let data = try? place.fs.readRegularFile(place.base.appending("workspace-state.json"), maxBytes: maxStateBytes),
      let state = WorkspaceState.decode(data)
    else { return r }
    var directories = r.packageDirectories
    for component in r.components where component.parent == nil {
      guard let vcs = component.vcs, let revision = vcs.revision,
        let subpath = checkoutSubpath(state, identity: NativeSBOMReader.identity(fromURL: vcs.url), revision: revision)
      else { continue }
      let checkout = place.base.appending("checkouts").appending(subpath)
      if isCheckedOut(checkout, at: revision, in: place.fs) { directories[component.id] = [place.location(checkout)] }
    }
    return r.replacing(packageDirectories: directories)
  }

  /// The subpath of the source-control checkout of `identity` at `revision`, when it is one safe path
  /// segment (not empty, `.` or `..`, and without `/`, `\` or `:`).
  private static func checkoutSubpath(_ state: WorkspaceState, identity: String, revision: String) -> String? {
    guard
      let dependency = state.object.dependencies.first(where: { $0.packageRef.identity == identity }),
      dependency.state.name == "sourceControlCheckout", dependency.state.checkoutState?.revision == revision,
      let subpath = dependency.subpath, !subpath.isEmpty, subpath != ".", subpath != "..",
      !subpath.contains(where: { $0 == "/" || $0 == "\\" || $0 == ":" })
    else { return nil }
    return subpath
  }

  /// Whether `checkout/.git/HEAD` is a detached HEAD at `revision`: 40 lowercase hex digits. A symbolic
  /// ref, or a `.git` file as in a linked worktree, does not say the commit without reading more of git.
  private static func isCheckedOut(_ checkout: RelativePath, at revision: String, in fs: LocalFileSystem) -> Bool {
    guard let data = try? fs.readRegularFile(checkout.appending(".git/HEAD"), maxBytes: maxHeadBytes) else {
      return false
    }
    let head = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    return head.utf8.count == 40 && head.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
      && head == revision
  }
}
