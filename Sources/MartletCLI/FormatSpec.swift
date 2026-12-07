import ArgumentParser
import MartletEncoders

/// An output format accepted by `--format`.
public enum FormatSpec: Hashable, Sendable {
  case cyclonedx(CycloneDXVersion)
  case spdx23
  case spdx3
  case cbom
  case github

  /// Accepts `cyclonedx` (1.6), `cyclonedx@<1.5|1.6|1.7>`, `spdx` (2.3), `spdx@2.3`, `spdx@3.0.1`,
  /// `cbom` and `cbom@1.6`, and `github`; anything else is a usage error.
  public init(argument: String) throws {
    switch argument {
    case "cyclonedx": self = .cyclonedx(.v1_6)
    case _ where argument.hasPrefix("cyclonedx@"):
      guard let version = CycloneDXVersion(rawValue: String(argument.dropFirst("cyclonedx@".count))) else {
        throw ValidationError("unsupported format: \(argument)")
      }
      self = .cyclonedx(version)
    case "spdx", "spdx@2.3": self = .spdx23
    case "spdx@3.0.1": self = .spdx3
    case "cbom", "cbom@1.6": self = .cbom
    case "github": self = .github
    default: throw ValidationError("unsupported format: \(argument)")
    }
  }

  var fileSuffix: String {
    switch self {
    case .cyclonedx: "cdx.json"
    case .spdx23: "spdx.json"
    case .spdx3: "spdx3.json"
    case .cbom: "cbom.json"
    case .github: "github.json"
    }
  }
}
