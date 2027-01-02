import Foundation

/// The parts of a Maven POM that Martlet reads: its `<license>` entries and its `<parent>` coordinates.
public struct MavenPOM: Equatable, Sendable {
  public struct License: Equatable, Sendable {
    public var name: String?
    public var url: String?

    public init(name: String? = nil, url: String? = nil) {
      self.name = name
      self.url = url
    }
  }

  public struct Parent: Equatable, Sendable {
    public var groupID: String?
    public var artifactID: String?
    public var version: String?

    public init(groupID: String? = nil, artifactID: String? = nil, version: String? = nil) {
      self.groupID = groupID
      self.artifactID = artifactID
      self.version = version
    }
  }

  /// `project/licenses/license`, in order. Empty when the POM lists none, so its parent's apply.
  public var licenses: [License]
  /// `project/parent`, nil when there is none.
  public var parent: Parent?

  public init(licenses: [License] = [], parent: Parent? = nil) {
    self.licenses = licenses
    self.parent = parent
  }

  /// Reads the POM's XML, keeping the text of `project/licenses/license/{name,url}` and
  /// `project/parent/{groupId,artifactId,version}`, trimmed, with namespace prefixes ignored. Throws
  /// `CatalogerError.malformed` for text that is not UTF-8, tags that do not nest, a second root element,
  /// an entity other than XML's five and character references, or a DOCTYPE, so no entity is ever defined
  /// or expanded. A second `<parent>`, a field given twice, or an element inside a field throws too, so
  /// no field is read from part of its text.
  public init(parsing data: Data) throws {
    guard String(data: data, encoding: .utf8) != nil else { throw Self.malformed("not valid UTF-8") }
    let b = [UInt8](data)

    func has(_ s: String, at j: Int) -> Bool { b[j...].starts(with: s.utf8) }
    func find(_ s: String, from start: Int) -> Int? {
      var j = start
      while j < b.count {
        if has(s, at: j) { return j }
        j += 1
      }
      return nil
    }

    var licenses: [License] = []
    var parent: Parent?
    var path: [String] = []
    var text = ""
    var hasRoot = false
    /// The fields read so far in the current `<license>` and in `<parent>`.
    var read: Set<[String]> = []

    func opened() throws {
      if path.count == 1 {
        guard !hasRoot else { throw Self.malformed("more than one root element") }
        hasRoot = true
      }
      if Self.fields.contains(Array(path.dropLast())) {
        throw Self.malformed("<\(path[path.count - 1])> inside <\(path[path.count - 2])>")
      }
      if path == ["project", "licenses", "license"] {
        licenses.append(License())
        read = read.filter { $0[1] != "licenses" }
      }
      if path == ["project", "parent"] {
        guard parent == nil else { throw Self.malformed("more than one <parent>") }
        parent = Parent()
      }
    }
    func closed() throws {
      guard Self.fields.contains(path) else { return }
      guard read.insert(path).inserted else {
        throw Self.malformed("more than one <\(path[path.count - 1])> in <\(path[path.count - 2])>")
      }
      let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
      let value = trimmed.isEmpty ? nil : trimmed
      switch path {
      case ["project", "licenses", "license", "name"]: licenses[licenses.count - 1].name = value
      case ["project", "licenses", "license", "url"]: licenses[licenses.count - 1].url = value
      case ["project", "parent", "groupId"]: parent?.groupID = value
      case ["project", "parent", "artifactId"]: parent?.artifactID = value
      case ["project", "parent", "version"]: parent?.version = value
      default: break
      }
    }

    var i = b.starts(with: [0xEF, 0xBB, 0xBF]) ? 3 : 0
    while i < b.count {
      guard let lt = b[i...].firstIndex(of: UInt8(ascii: "<")) else {
        text += try Self.decode(b[i...])
        break
      }
      text += try Self.decode(b[i..<lt])
      if has("<!--", at: lt) {
        guard let end = find("-->", from: lt + 4) else { throw Self.malformed("unclosed comment") }
        i = end + 3
      } else if has("<![CDATA[", at: lt) {
        guard let end = find("]]>", from: lt + 9) else { throw Self.malformed("unclosed CDATA section") }
        text += String(decoding: b[(lt + 9)..<end], as: UTF8.self)
        i = end + 3
      } else if has("<?", at: lt) {
        guard let end = find("?>", from: lt + 2) else { throw Self.malformed("unclosed processing instruction") }
        i = end + 2
      } else if has("<!", at: lt) {
        throw Self.malformed("DOCTYPE and other declarations are not read")
      } else {
        // A tag ends at the first `>` outside a quoted attribute value.
        var end = lt + 1
        var quote: UInt8?
        while end < b.count, quote != nil || b[end] != UInt8(ascii: ">") {
          if let q = quote {
            if b[end] == q { quote = nil }
          } else if b[end] == UInt8(ascii: "\"") || b[end] == UInt8(ascii: "'") {
            quote = b[end]
          }
          end += 1
        }
        guard end < b.count else { throw Self.malformed("unclosed tag") }
        let isEnd = b[lt + 1] == UInt8(ascii: "/")
        let isEmpty = !isEnd && b[end - 1] == UInt8(ascii: "/")
        let name = Self.localName(b[(lt + (isEnd ? 2 : 1))..<(isEmpty ? end - 1 : end)])
        guard !name.isEmpty else { throw Self.malformed("tag without a name") }
        if isEnd {
          guard path.last == name else { throw Self.malformed("</\(name)> does not close <\(path.last ?? "")>") }
          try closed()
          path.removeLast()
        } else {
          path.append(name)
          text = ""
          try opened()
          if isEmpty {
            try closed()
            path.removeLast()
          }
        }
        text = ""
        i = end + 1
      }
    }
    if let open = path.last { throw Self.malformed("unclosed <\(open)>") }
    self.init(licenses: licenses, parent: parent)
  }

  /// The elements whose text is kept.
  private static let fields: Set<[String]> = [
    ["project", "licenses", "license", "name"], ["project", "licenses", "license", "url"],
    ["project", "parent", "groupId"], ["project", "parent", "artifactId"], ["project", "parent", "version"],
  ]

  /// The element name a tag's text starts with, without a namespace prefix.
  private static func localName(_ tag: ArraySlice<UInt8>) -> String {
    let qualified = String(decoding: tag.prefix { ![0x20, 0x09, 0x0A, 0x0D].contains($0) }, as: UTF8.self)
    return qualified.split(separator: ":", omittingEmptySubsequences: false).last.map(String.init) ?? ""
  }

  /// Character data with XML's five entities and character references replaced.
  private static func decode(_ bytes: ArraySlice<UInt8>) throws -> String {
    let s = String(decoding: bytes, as: UTF8.self)
    guard s.contains("&") else { return s }
    var out = ""
    var rest = s[...]
    while let amp = rest.firstIndex(of: "&") {
      out += rest[..<amp]
      guard let semicolon = rest[amp...].firstIndex(of: ";") else { throw malformed("unterminated entity") }
      let entity = rest[rest.index(after: amp)..<semicolon]
      switch entity {
      case "lt": out += "<"
      case "gt": out += ">"
      case "amp": out += "&"
      case "quot": out += "\""
      case "apos": out += "'"
      default:
        let hex = entity.hasPrefix("#x")
        let digits = entity.dropFirst(hex ? 2 : 1)
        guard entity.hasPrefix("#"), !digits.isEmpty,
          digits.allSatisfy({ $0.isASCII && (hex ? $0.isHexDigit : $0.isNumber) }),
          let value = UInt32(digits, radix: hex ? 16 : 10), let scalar = Unicode.Scalar(value)
        else { throw malformed("unknown entity &\(entity);") }
        out.unicodeScalars.append(scalar)
      }
      rest = rest[rest.index(after: semicolon)...]
    }
    return out + rest
  }

  private static func malformed(_ reason: String) -> CatalogerError { .malformed("POM: \(reason)") }
}
