import Foundation

#if canImport(FoundationXML)
  import FoundationXML
#endif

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

  /// Reads the POM with `XMLParser`, keeping the text of `project/licenses/license/{name,url}` and
  /// `project/parent/{groupId,artifactId,version}`, trimmed, with elements matched by local name. Throws
  /// `CatalogerError.malformed` for text that is not UTF-8 or has a NUL byte, XML that the parser reports
  /// an error in (swift-corelibs-foundation's parser recovers and can still return true), a root other
  /// than `<project>` or one left open, and anything but whitespace, comments and processing instructions
  /// before the root. So a DOCTYPE is refused before the parser, which substitutes entities, ever reads
  /// it, and so is an encoding other than UTF-8, US-ASCII or ISO-8859-1, which could make the parser read
  /// the prolog differently. A second `<parent>`, a field given twice, or an element inside a field throws
  /// too, so no field is read from part of its text.
  public init(parsing data: Data) throws {
    guard String(data: data, encoding: .utf8) != nil else { throw Self.malformed("not valid UTF-8") }
    guard !data.contains(0) else { throw Self.malformed("contains a NUL byte") }
    try Self.checkProlog(data)
    let reader = Reader()
    let parser = XMLParser(data: data)
    parser.shouldProcessNamespaces = true
    parser.delegate = reader
    let parsed = parser.parse()
    if let error = reader.error { throw error }
    guard parsed, reader.isClosed else { throw Self.malformed("not well-formed XML") }
    self.init(licenses: reader.licenses, parent: reader.parent)
  }

  /// The elements whose text is kept.
  private static let fields: Set<[String]> = [
    ["project", "licenses", "license", "name"], ["project", "licenses", "license", "url"],
    ["project", "parent", "groupId"], ["project", "parent", "artifactId"], ["project", "parent", "version"],
  ]
  private static let fieldDepth = fields.map(\.count).max()!

  private static func malformed(_ reason: String) -> CatalogerError { .malformed("POM: \(reason)") }

  /// Encodings in which each ASCII byte is that character, so the parser sees the markup Martlet scans.
  private static let encodings: Set<String> = ["utf-8", "us-ascii", "iso-8859-1"]

  /// Throws unless the bytes before the root's start tag are whitespace, comments and processing
  /// instructions, and an XML declaration names no encoding outside `encodings`.
  private static func checkProlog(_ data: Data) throws {
    let whitespace: Set<UInt8> = [0x20, 0x09, 0x0A, 0x0D]
    var i = data.starts(with: [0xEF, 0xBB, 0xBF]) ? data.startIndex + 3 : data.startIndex
    func has(_ s: String) -> Bool { data[i...].starts(with: s.utf8) }
    func end(of s: String, after skipped: Int) -> Int? {
      data.range(of: Data(s.utf8), in: min(i + skipped, data.endIndex)..<data.endIndex)?.upperBound
    }
    if has("<?xml"), i + 5 < data.endIndex, whitespace.contains(data[i + 5]), let declarationEnd = end(of: "?>", after: 5) {
      let words = String(decoding: data[i..<declarationEnd], as: UTF8.self)
        .split { " \t\r\n=\"'?".contains($0) }.map { $0.lowercased() }
      for (k, word) in words.enumerated() where word == "encoding" {
        guard k + 1 < words.count, encodings.contains(words[k + 1]) else {
          throw malformed("the XML declaration names an encoding other than UTF-8, US-ASCII or ISO-8859-1")
        }
      }
    }
    while i < data.endIndex {
      if whitespace.contains(data[i]) {
        i += 1
      } else if has("<!--"), let next = end(of: "-->", after: 4) {
        i = next
      } else if has("<?"), let next = end(of: "?>", after: 2) {
        i = next
      } else if has("<!") {
        throw malformed("a DOCTYPE or other declaration before the root element")
      } else if has("<") {
        return
      } else {
        throw malformed("text before the root element")
      }
    }
  }

  /// Collects the fields from the parser's events, and stops the parse at the first rule the POM breaks.
  private final class Reader: NSObject, XMLParserDelegate {
    private(set) var licenses: [License] = []
    private(set) var parent: Parent?
    private(set) var error: CatalogerError?
    /// True once the `<project>` root has closed.
    private(set) var isClosed = false
    private var path: [String] = []
    private var text = ""
    /// The fields read so far in the current `<license>` and in `<parent>`.
    private var read: Set<[String]> = []

    /// `path` when it is a field. The length is checked first, so a deep document costs no more per tag.
    private var field: [String]? { path.count <= MavenPOM.fieldDepth && MavenPOM.fields.contains(path) ? path : nil }

    private func fail(_ parser: XMLParser, _ reason: String) {
      guard error == nil else { return }
      error = MavenPOM.malformed(reason)
      parser.abortParsing()
    }

    func parser(_ parser: XMLParser, parseErrorOccurred parseError: Error) { fail(parser, "not well-formed XML") }

    func parser(
      _ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
      attributes: [String: String] = [:]
    ) {
      guard error == nil else { return }
      if path.isEmpty {
        if isClosed { return fail(parser, "more than one root element") }
        if name != "project" { return fail(parser, "the root element is <\(name)>, not <project>") }
      }
      if let field { return fail(parser, "<\(name)> inside <\(field[field.count - 1])>") }
      path.append(name)
      text = ""
      if path == ["project", "licenses", "license"] {
        licenses.append(License())
        read = read.filter { $0[1] != "licenses" }
      }
      if path == ["project", "parent"] {
        if parent != nil { return fail(parser, "more than one <parent>") }
        parent = Parent()
      }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) { add(string, parser) }

    func parser(_ parser: XMLParser, foundCDATA block: Data) { add(String(decoding: block, as: UTF8.self), parser) }

    private func add(_ s: String, _ parser: XMLParser) {
      guard error == nil else { return }
      if path.isEmpty {
        if !s.allSatisfy(\.isWhitespace) { fail(parser, "text outside the root element") }
      } else if field != nil {
        text += s
      }
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
      guard error == nil, !path.isEmpty else { return }
      if let field {
        guard read.insert(field).inserted else {
          return fail(parser, "more than one <\(name)> in <\(field[field.count - 2])>")
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let value = trimmed.isEmpty ? nil : trimmed
        switch field {
        case ["project", "licenses", "license", "name"]: licenses[licenses.count - 1].name = value
        case ["project", "licenses", "license", "url"]: licenses[licenses.count - 1].url = value
        case ["project", "parent", "groupId"]: parent?.groupID = value
        case ["project", "parent", "artifactId"]: parent?.artifactID = value
        case ["project", "parent", "version"]: parent?.version = value
        default: break
        }
      }
      path.removeLast()
      if path.isEmpty { isClosed = true }
    }
  }
}
