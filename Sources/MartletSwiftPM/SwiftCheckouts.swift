import MartletCatalogers
import MartletModel

/// Finds the checkout directory of each pinned SwiftPM dependency, so its license file can be read.
public enum SwiftCheckouts {
  /// Largest workspace-state.json read.
  static let maxStateBytes = 16 * 1_048_576

  /// `r` with `packageDirectories` set for each top-level component with a VCS revision whose checkout
  /// `<package>/.build/checkouts/<subpath>` the package's workspace state records at that same revision.
  /// A checkout at another revision (stale) is never used: its license may not be the pinned version's.
  /// Results of other ecosystems, and packages without a readable version 7 state, are returned as is.
  public static func locate(_ r: CatalogResult, in fs: LocalFileSystem) -> CatalogResult {
    guard r.ecosystem == .swiftpm else { return r }
    let build = r.source.directory.appending(".build")
    guard let data = try? fs.readRegularFile(build.appending("workspace-state.json"), maxBytes: maxStateBytes),
      let state = WorkspaceState.decode(data)
    else { return r }
    let checkouts = build.appending("checkouts")
    var directories = r.packageDirectories
    for component in r.components where component.parent == nil {
      guard let vcs = component.vcs, let revision = vcs.revision,
        let subpath = checkoutSubpath(state, identity: NativeSBOMReader.identity(fromURL: vcs.url), revision: revision)
      else { continue }
      directories[component.id] = checkouts.appending(subpath)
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
}
