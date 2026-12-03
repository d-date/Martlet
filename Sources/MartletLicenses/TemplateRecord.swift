/// One bundled template: an SPDX license or exception ID and its template text.
struct TemplateRecord: Sendable {
  let id: String
  let text: String
}

/// Splits a generated template source into its records, sorted by ID. A record starts at a line
/// `@@ <ID>`; the lines up to the next such line are its text.
func templateRecords(_ source: String) -> [TemplateRecord] {
  var records: [TemplateRecord] = []
  var id: String?
  var lines: [Substring] = []
  func flush() {
    if let id { records.append(TemplateRecord(id: id, text: lines.joined(separator: "\n"))) }
  }
  for line in source.split(separator: "\n", omittingEmptySubsequences: false) {
    if line.hasPrefix("@@ ") {
      flush()
      id = String(line.dropFirst(3))
      lines = []
    } else {
      lines.append(line)
    }
  }
  flush()
  return records.sorted { $0.id < $1.id }
}
