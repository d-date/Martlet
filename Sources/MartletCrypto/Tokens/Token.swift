import MartletModel

// A single lexical unit from a source file. Comments are never emitted.
struct Token: Sendable, Equatable {
  enum Kind: Sendable, Equatable {
    /// A word starting with a letter or underscore (or $ in JS).
    case identifier
    /// A string literal; content has simple escape sequences decoded (\\, \", \n, \t, \r, \0).
    case string(_ content: String)
    /// A numeric literal (integer or float).
    case number
    /// A single non-whitespace, non-alphanumeric character.
    case punctuation
  }

  let kind: Kind
  let text: String
  let line: Int

  var stringContent: String? {
    guard case .string(let s) = kind else { return nil }
    return s
  }
}
