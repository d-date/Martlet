// Regenerates Sources/MartletLicenses/SPDXLicenseList.swift and SPDXLicenseTemplates.swift from a pinned
// release of spdx/license-list-data and spdx/license-list-XML's equivalentwords.txt.
//
// Usage (from the repository root, macOS or Linux): swift scripts/generate-spdx-license-list.swift
//
// The tag matches the SPDX License List bundled with the validator Martlet is checked against (spdx-tools
// 0.8.5 via license-expression 30.4.4: list 3.27). Do not move it past the validator's list, or newly added
// IDs would be written as is and rejected there. Moving it also means updating both SHA-256 values below.
//
// The ID lists hold every license and exception (they validate declared expressions), and each license's
// name and see-also URLs (they map a Maven POM's license name or URL to an ID). Templates are bundled only
// for the curated lists below; a license missing from them is never concluded.
import Foundation

let tag = "v3.27.0"
let tarballURL = "https://github.com/spdx/license-list-data/archive/refs/tags/\(tag).tar.gz"
let tarballSHA256 = "7a1eade71449d2ff3ae42957452f6e3a660a3704b477d0e72afc2b43be94c907"
let equivalentWordsURL = "https://raw.githubusercontent.com/spdx/license-list-XML/\(tag)/equivalentwords.txt"
let equivalentWordsSHA256 = "05cbd81aa7c6d8881891b49e812a972c10a137f6c017405fcb049d2619585e96"
let maxTemplateFileBytes = 800_000

// Licenses and exceptions whose templates are bundled. Edit these and rerun to change the set. The plan's
// list less MPL-2.0-no-copyleft-exception: its text is MPL-2.0's, so bundling both would leave MPL-2.0
// never concluded, and spdx-tools rejects the ID (see rejectedBySPDXTools).
let curatedLicenseIDs: [String] = [
  "0BSD", "AFL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-1.1", "Apache-2.0", "Artistic-2.0",
  "BlueOak-1.0.0", "BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause", "BSD-3-Clause-Clear",
  "BSD-4-Clause", "BSL-1.0", "CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-4.0", "CC0-1.0", "CDDL-1.0", "CDDL-1.1", "curl",
  "ECL-2.0", "EPL-1.0", "EPL-2.0", "EUPL-1.2", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
  "GPL-3.0-or-later", "HPND", "ISC", "JSON", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1-only",
  "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MIT-0", "MPL-1.1", "MPL-2.0", "MS-PL",
  "MS-RL", "NCSA", "OFL-1.1", "OpenSSL", "PostgreSQL", "PSF-2.0",
  "Python-2.0", "Ruby", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "UPL-1.0", "WTFPL", "X11", "Zlib",
].sorted()
let curatedExceptionIDs: [String] = [
  "Classpath-exception-2.0", "GCC-exception-3.1", "LLVM-exception", "OpenJDK-assembly-exception-1.0",
  "Swift-exception",
].sorted()

// Deprecated license IDs that spdx-tools (license-expression) classifies as exceptions and rejects as
// licenses. Writing them as is would make the document fail validation, so they become LicenseRefs.
let rejectedBySPDXTools: Set<String> = [
  "ecos-2.0", "gpl-2.0-with-autoconf-exception", "gpl-2.0-with-bison-exception",
  "gpl-2.0-with-classpath-exception", "gpl-2.0-with-font-exception", "gpl-2.0-with-gcc-exception",
  "gpl-3.0-with-autoconf-exception", "gpl-3.0-with-gcc-exception", "mpl-2.0-no-copyleft-exception",
]

struct ScriptError: Error, CustomStringConvertible {
  let description: String
  init(_ description: String) { self.description = description }
}

/// Runs a command found on PATH and returns its standard output. Throws when it exits nonzero.
@discardableResult
func run(_ arguments: [String]) throws -> String {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
  process.arguments = arguments
  let pipe = Pipe()
  process.standardOutput = pipe
  try process.run()
  let output = pipe.fileHandleForReading.readDataToEndOfFile()
  process.waitUntilExit()
  guard process.terminationStatus == 0 else {
    throw ScriptError("\(arguments.joined(separator: " ")) exited with \(process.terminationStatus)")
  }
  return String(decoding: output, as: UTF8.self)
}

func sha256(_ path: String) throws -> String {
  let output = try (try? run(["sha256sum", path])) ?? run(["shasum", "-a", "256", path])
  return String(output.prefix { !$0.isWhitespace })
}

func download(_ url: String, to path: String, sha: String) throws {
  try run(["curl", "-sSfL", "-o", path, url])
  let actual = try sha256(path)
  guard actual == sha else { throw ScriptError("\(url): SHA-256 \(actual), expected \(sha)") }
}

func json(_ path: String) throws -> [String: Any] {
  let data = try Data(contentsOf: URL(fileURLWithPath: path))
  guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
    throw ScriptError("\(path) is not a JSON object")
  }
  return object
}

/// CRLF to LF, trailing whitespace dropped from each line, runs of spaces and tabs collapsed to one space,
/// and blank lines at either end dropped. Matching ignores whitespace, so this changes no result.
func normalized(_ text: String) -> String {
  text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
    .split(separator: "\n", omittingEmptySubsequences: false)
    .map { line in
      var out = ""
      var lastWasBlank = false
      for c in line {
        let blank = c == " " || c == "\t"
        if blank && lastWasBlank { continue }
        out.append(blank ? " " : c)
        lastWasBlank = blank
      }
      while out.last == " " { out.removeLast() }
      return out
    }
    .joined(separator: "\n")
    .trimmingCharacters(in: .newlines)
}

/// Stops when the text could end the raw string it is embedded in or be read as a record marker.
func checkEmbeddable(_ text: String, _ name: String) throws {
  if text.contains("#####") { throw ScriptError("\(name) contains the raw string delimiter") }
  if text.split(separator: "\n").contains(where: { $0.hasPrefix("@@ ") }) {
    throw ScriptError("\(name) has a line starting with the record marker")
  }
}

/// Records as `@@ <ID>` followed by the normalized template text. Stops on an ID the list lacks or deprecates.
func records(_ ids: [String], directory: String, deprecated: [String: Bool], kind: String) throws -> String {
  try ids.map { id in
    guard let isDeprecated = deprecated[id] else { throw ScriptError("curated \(kind) \(id) is not in list \(tag)") }
    guard !isDeprecated else { throw ScriptError("curated \(kind) \(id) is deprecated in list \(tag)") }
    let text = normalized(try String(contentsOfFile: "\(directory)/\(id).template.txt", encoding: .utf8))
    try checkEmbeddable(text, id)
    return "@@ \(id)\n\(text)"
  }.joined(separator: "\n")
}

func deprecation(_ entries: [[String: Any]], key: String) -> [String: Bool] {
  Dictionary(entries.map { ($0[key] as! String, $0["isDeprecatedLicenseId"] as? Bool ?? false) }) { a, _ in a }
}

let work = FileManager.default.temporaryDirectory.appendingPathComponent("martlet-spdx-\(UUID().uuidString)").path
try FileManager.default.createDirectory(atPath: work, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(atPath: work) }

try download(tarballURL, to: "\(work)/data.tar.gz", sha: tarballSHA256)
try download(equivalentWordsURL, to: "\(work)/equivalentwords.txt", sha: equivalentWordsSHA256)
try run(["tar", "-xzf", "\(work)/data.tar.gz", "-C", work])
let data = "\(work)/license-list-data-\(tag.dropFirst())"

let licenses = try json("\(data)/json/licenses.json")
let exceptions = try json("\(data)/json/exceptions.json")
guard let version = licenses["licenseListVersion"] as? String, "v\(version)" == tag else {
  throw ScriptError("licenses.json does not describe list \(tag)")
}
let licenseEntries = licenses["licenses"] as! [[String: Any]]
let exceptionEntries = exceptions["exceptions"] as! [[String: Any]]

// Other deprecated IDs stay: existing metadata still uses them (for example GPL-2.0+).
let licenseIDs = licenseEntries.map { ($0["licenseId"] as! String).lowercased() }
  .filter { !rejectedBySPDXTools.contains($0) }
let exceptionIDs = exceptionEntries.map { ($0["licenseExceptionId"] as! String).lowercased() }

let licenseMetadata = try licenseEntries
  .filter { !rejectedBySPDXTools.contains(($0["licenseId"] as! String).lowercased()) }
  .sorted { ($0["licenseId"] as! String).lowercased() < ($1["licenseId"] as! String).lowercased() }
  .map { entry in
    let id = entry["licenseId"] as! String
    let fields =
      [id, entry["isDeprecatedLicenseId"] as? Bool ?? false ? "deprecated" : "current", entry["name"] as! String]
      + (entry["seeAlso"] as? [String] ?? [])
    for field in fields where field.isEmpty || field.contains(where: { $0 == "\t" || $0.isNewline }) {
      throw ScriptError("license \(id) has an empty field or one with a tab or line break: \(field)")
    }
    return fields.joined(separator: "\t")
  }
  .joined(separator: "\n")
try checkEmbeddable(licenseMetadata, "license metadata")

let licenseTemplates = try records(
  curatedLicenseIDs, directory: "\(data)/template",
  deprecated: deprecation(licenseEntries, key: "licenseId"), kind: "license")
let exceptionTemplates = try records(
  curatedExceptionIDs, directory: "\(data)/template",
  deprecated: deprecation(exceptionEntries, key: "licenseExceptionId"), kind: "exception")
let equivalentWords = normalized(try String(contentsOfFile: "\(work)/equivalentwords.txt", encoding: .utf8))
try checkEmbeddable(equivalentWords, "equivalentwords.txt")

func literal(_ ids: [String]) -> String {
  Set(ids).sorted().map { "  \"\($0)\"," }.joined(separator: "\n")
}

let idSource = """
  // Generated by scripts/generate-spdx-license-list.swift from spdx/license-list-data \(tag)
  // (SPDX License List \(version)). Do not edit by hand.

  /// The SPDX License List version the IDs and the bundled templates come from.
  public let spdxLicenseListVersion = "\(version)"

  /// Lowercased SPDX license IDs, deprecated ones included except those spdx-tools rejects as licenses.
  public let spdxLicenseIDs: Set<String> = [
  \(literal(licenseIDs))
  ]

  /// Lowercased SPDX license exception IDs, deprecated ones included.
  public let spdxExceptionIDs: Set<String> = [
  \(literal(exceptionIDs))
  ]

  """

let delimiter = String(repeating: "#", count: 5)
func rawLiteral(_ name: String, _ text: String) -> String {
  "let \(name): String = \(delimiter)\"\"\"\n\(text)\n\"\"\"\(delimiter)\n"
}

let listSource =
  idSource
  + "\n/// One line per license in `spdxLicenseIDs`, sorted by ID: the ID, `current` or `deprecated`, the name\n"
  + "/// and the see-also URLs, separated by tabs.\n"
  + rawLiteral("spdxLicenseMetadataSource", licenseMetadata)

let templateSource = """
  // Generated by scripts/generate-spdx-license-list.swift. Do not edit by hand.
  //
  // Sources (SPDX License List \(version)):
  //   \(tarballURL)
  //     SHA-256 \(tarballSHA256)
  //   \(equivalentWordsURL)
  //     SHA-256 \(equivalentWordsSHA256)
  //
  // Data license: neither spdx/license-list-data nor spdx/license-list-XML carries a LICENSE file (checked
  // 2026-11-28). The IDs and metadata are widely treated as published by SPDX under CC0-1.0, but no primary
  // statement was found. The copyright in each license and exception text belongs to its authors.
  //
  // Each template source holds records: a line `@@ <ID>` followed by that template's text, with CRLF made
  // LF, trailing whitespace dropped and runs of spaces and tabs collapsed (matching ignores whitespace).
  // Only the curated IDs listed in the script are bundled.


  """
  + rawLiteral("licenseTemplateSource", licenseTemplates) + "\n"
  + rawLiteral("exceptionTemplateSource", exceptionTemplates) + "\n"
  + rawLiteral("equivalentWordsSource", equivalentWords)

let templatePath = "Sources/MartletLicenses/SPDXLicenseTemplates.swift"
guard templateSource.utf8.count <= maxTemplateFileBytes else {
  throw ScriptError("\(templatePath) would be \(templateSource.utf8.count) bytes, over \(maxTemplateFileBytes)")
}
try listSource.write(toFile: "Sources/MartletLicenses/SPDXLicenseList.swift", atomically: true, encoding: .utf8)
try templateSource.write(toFile: templatePath, atomically: true, encoding: .utf8)
print(
  "Wrote \(Set(licenseIDs).count) license IDs and \(Set(exceptionIDs).count) exception IDs (list \(version)); "
    + "\(curatedLicenseIDs.count) license and \(curatedExceptionIDs.count) exception templates "
    + "(\(templateSource.utf8.count) bytes).")
