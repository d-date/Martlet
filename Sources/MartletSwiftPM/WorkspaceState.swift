import Foundation

/// The parts of `.build/workspace-state.json` (version 7, written by SwiftPM 6.x) that say what is on disk.
struct WorkspaceState: Decodable {
  struct Object: Decodable {
    let dependencies: [Dependency]
    let artifacts: [Artifact]
  }
  /// A binary target's artifact; `path` is absolute. A remote one records where it was downloaded from.
  struct Artifact: Decodable {
    struct Ref: Decodable { let identity: String, kind: String }
    struct Source: Decodable { let type: String, url: String?, checksum: String? }
    let packageRef: Ref
    let targetName: String
    let path: String
    let source: Source
  }
  struct Dependency: Decodable {
    struct Ref: Decodable { let identity: String }
    struct State: Decodable {
      let name: String
      /// Decoded as a pin state: both hold a revision and an optional version or branch.
      let checkoutState: ResolvedPin.State?
      let version: String?
      /// Where a local or edited package lives; nil for an edited one in the default location.
      let path: String?
    }
    let packageRef: Ref
    let state: State
    let subpath: String?
  }
  let version: Int
  let object: Object

  /// The state in `data` when it is version 7, the only version Martlet reads; nil otherwise.
  static func decode(_ data: Data) -> WorkspaceState? {
    guard let state = try? JSONDecoder().decode(WorkspaceState.self, from: data), state.version == 7 else { return nil }
    return state
  }
}
