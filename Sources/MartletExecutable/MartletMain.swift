import MartletCLI

/// An `@main` entry point (rather than top-level code) so ArgumentParser runs the async command.
@main
struct MartletMain {
  static func main() async {
    await MartletCommand.main()
  }
}
