import Foundation

/// Failure to read one input file; the scanner reports it as a diagnostic and moves on.
public enum CatalogerError: Error, Equatable, Sendable, LocalizedError {
  /// The file parses but uses a format version this cataloger does not know, e.g. `package-lock.json lockfileVersion 4`.
  case unsupportedFormat(String)
  /// The file is not valid for its format.
  case malformed(String)

  public var errorDescription: String? {
    switch self {
    case .unsupportedFormat(let what): "\(what) is not supported"
    case .malformed(let message): message
    }
  }
}
