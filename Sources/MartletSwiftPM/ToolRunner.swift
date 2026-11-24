import Foundation

public struct ToolOutput: Sendable, Equatable {
  public let status: Int32
  public let stdout: Data
  public let stderr: Data

  public init(status: Int32, stdout: Data, stderr: Data) {
    self.status = status
    self.stdout = stdout
    self.stderr = stderr
  }
}

/// Runs an external tool. Injected so tests can answer without a toolchain.
public protocol ToolRunner: Sendable {
  func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput
}

public struct ToolNotFound: Error, Equatable {
  public let executable: String
}

/// Runs tools with Foundation's `Process`, resolving bare names through `PATH`.
public struct ProcessToolRunner: ToolRunner {
  public init() {}

  public func run(_ executable: String, _ args: [String], cwd: URL) async throws -> ToolOutput {
    let process = Process()
    process.executableURL = try Self.locate(executable)
    process.arguments = args
    process.currentDirectoryURL = cwd
    process.standardInput = FileHandle.nullDevice
    let stdout = Pipe()
    let stderr = Pipe()
    process.standardOutput = stdout
    process.standardError = stderr

    // Each pipe is drained on its own thread while the process runs, so a child that fills one
    // pipe's buffer never blocks waiting for us.
    let collected = Collected()
    let done = DispatchGroup()
    done.enter()
    process.terminationHandler = { _ in done.leave() }
    try process.run()
    let out = stdout.fileHandleForReading
    let err = stderr.fileHandleForReading
    done.enter()
    Thread.detachNewThread {
      collected.stdout = out.readDataToEndOfFile()
      done.leave()
    }
    done.enter()
    Thread.detachNewThread {
      collected.stderr = err.readDataToEndOfFile()
      done.leave()
    }
    let status = await withCheckedContinuation { continuation in
      done.notify(queue: .global()) { continuation.resume(returning: process.terminationStatus) }
    }
    return ToolOutput(status: status, stdout: collected.stdout, stderr: collected.stderr)
  }

  /// A name containing a path separator is used as is; a bare name is searched in `PATH`.
  static func locate(_ executable: String) throws -> URL {
    if executable.contains("/") || executable.contains("\\") {
      return URL(fileURLWithPath: executable)
    }
    #if os(Windows)
      let environment = ProcessInfo.processInfo.environment
      let path = environment["Path"] ?? environment["PATH"] ?? ""
      let separator: Character = ";"
      let names = executable.lowercased().hasSuffix(".exe") ? [executable] : [executable + ".exe"]
    #else
      let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
      let separator: Character = ":"
      let names = [executable]
    #endif
    for directory in path.split(separator: separator) where !directory.isEmpty {
      for name in names {
        let candidate = URL(fileURLWithPath: String(directory), isDirectory: true).appendingPathComponent(name)
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
      }
    }
    throw ToolNotFound(executable: executable)
  }
}

/// Written by the two reader threads; read only after the dispatch group has completed.
private final class Collected: @unchecked Sendable {
  var stdout = Data()
  var stderr = Data()
}
