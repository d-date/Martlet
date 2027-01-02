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
  /// `CatalogerError.malformed` for text that is not UTF-8 or not well-formed XML, a DOCTYPE (so no entity
  /// is ever defined or expanded), a root other than `<project>`, a root left open (which not every
  /// platform's parser rejects), or text outside it. A second `<parent>`, a field given twice, or an
  /// element inside a field throws too, so no field is read from part of its text.
  public init(parsing data: Data) throws {
    guard String(data: data, encoding: .utf8) != nil else { throw Self.malformed("not valid UTF-8") }
    guard data.range(of: Data("<!DOCTYPE".utf8)) == nil else { throw Self.malformed("DOCTYPE is not read") }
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
      if error == nil { error = MavenPOM.malformed(reason) }
      parser.abortParsing()
    }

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
