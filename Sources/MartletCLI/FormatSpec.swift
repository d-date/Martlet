import ArgumentParser
import MartletEncoders

/// An output format accepted by `--format`.
public enum FormatSpec: Hashable, Sendable {
  case cyclonedx(CycloneDXVersion)
  case spdx23

  /// Accepts `cyclonedx`, `cyclonedx@1.6`, `spdx` and `spdx@2.3`; anything else is a usage error.
  public init(argument: String) throws {
    switch argument {
    case "cyclonedx", "cyclonedx@1.6": self = .cyclonedx(.v1_6)
    case "spdx", "spdx@2.3": self = .spdx23
    default: throw ValidationError("unsupported format: \(argument)")
    }
  }

  var fileSuffix: String {
    switch self {
    case .cyclonedx: "cdx.json"
    case .spdx23: "spdx.json"
    }
  }
}
