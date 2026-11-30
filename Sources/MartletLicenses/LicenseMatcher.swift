import Foundation

/// Identifies a license file by matching its whole text against the bundled SPDX templates.
public enum LicenseMatcher {
  private static let licenses = templateRecords(licenseTemplateSource).map { LicenseTemplate(id: $0.id, source: $0.text) }
  private static let exceptions = templateRecords(exceptionTemplateSource).map {
    LicenseTemplate(id: $0.id, source: $0.text)
  }

  /// The SPDX expression (`MIT`, `Apache-2.0 WITH Swift-exception`) whose template alone matches the file,
  /// or nil when none or more than one does.
  public static func identify(_ data: Data) -> String? { identify(LicenseText.string(data)) }

  public static func identify(_ text: String) -> String? {
    let words = LicenseText.words(text, stripLeadingCopyright: true)
    let present = Set(words)
    let candidates = licenses.filter { $0.requiredWords.isSubset(of: present) }
    let alone = matchingIDs(candidates, words)
    guard alone.isEmpty else { return unambiguous(alone) }
    let exceptionCandidates = exceptions.filter { $0.requiredWords.isSubset(of: present) }
    return unambiguous(
      matchingIDs(candidates.flatMap { license in exceptionCandidates.map { license.followed(by: $0) } }, words))
  }

  private static func matchingIDs(_ templates: [LicenseTemplate], _ words: [String]) -> Set<String> {
    Set(templates.filter { $0.matches(words) }.map(\.id))
  }

  /// The one matched ID, unless it is one of an `-only` / `-or-later` pair: both share the license text
  /// (the choice lives in each source file's notice), so matching one of them never tells which applies.
  private static func unambiguous(_ ids: Set<String>) -> String? {
    guard ids.count == 1, let id = ids.first else { return nil }
    let license = id.components(separatedBy: " WITH ")[0]
    let sibling =
      license.hasSuffix("-only")
      ? license.dropLast("-only".count) + "-or-later"
      : license.hasSuffix("-or-later") ? license.dropLast("-or-later".count) + "-only" : nil
    if let sibling, licenseIDs.contains(String(sibling)) { return nil }
    return id
  }

  private static let licenseIDs = Set(licenses.map(\.id))
}
