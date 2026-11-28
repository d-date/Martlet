import Foundation

/// A one-line, user-facing description of `error` for diagnostics and the CLI's `error:` line.
///
/// Martlet's own errors conform to `LocalizedError`; Foundation errors already have a readable
/// `localizedDescription`. `DecodingError`'s is generic ("The data couldn't be read…"), so it is
/// described from its case and coding path instead of dumping the enum.
public func plainDescription(_ error: any Error) -> String {
  guard let decoding = error as? DecodingError else { return error.localizedDescription }
  func at(_ context: DecodingError.Context, _ extra: (any CodingKey)? = nil) -> String {
    let keys = context.codingPath + (extra.map { [$0] } ?? [])
    return keys.map { $0.intValue.map(String.init) ?? $0.stringValue }.joined(separator: ".")
  }
  switch decoding {
  case .dataCorrupted(let context) where context.codingPath.isEmpty: return "not valid JSON"
  case .dataCorrupted(let context): return "invalid value at '\(at(context))'"
  case .keyNotFound(let key, let context): return "missing '\(at(context, key))'"
  case .valueNotFound(_, let context): return "missing value at '\(at(context))'"
  case .typeMismatch(_, let context): return "unexpected type at '\(at(context))'"
  @unknown default: return error.localizedDescription
  }
}
