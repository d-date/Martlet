import ArgumentParser

/// The one place the tool version is written; documents and `--version` both read it.
public let martletVersion = "0.1.0"

public struct MartletCommand: AsyncParsableCommand {
  public static let configuration = CommandConfiguration(
    commandName: "martlet",
    abstract: "Generate an SBOM for a repository.",
    version: martletVersion,
    subcommands: [ScanCommand.self, EcosystemsCommand.self])

  public init() {}
}
