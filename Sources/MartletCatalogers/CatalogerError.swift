/// Failure to read one input file; the scanner reports it as a diagnostic and moves on.
public enum CatalogerError: Error, Equatable, Sendable {
  /// The file parses but uses a format version this cataloger does not know.
  case unsupportedFormat(String)
  /// The file is not valid for its format.
  case malformed(String)
}
