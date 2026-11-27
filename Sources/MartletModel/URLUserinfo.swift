/// `url` without its userinfo, which can carry credentials (`https://user:token@host/...`), so it is safe to
/// publish or log. scp-style `user[:password]@host:path` loses it too. `git@` on an ssh or scp-style remote
/// is kept: it is the conventional account name and no secret. Anything else is returned unchanged.
public func removingUserinfo(_ url: String) -> String {
  guard let schemeEnd = url.range(of: "://") else { return removingSCPUserinfo(url) }
  // The authority ends at the path, query or fragment, any of which may hold an `@`.
  let authorityEnd = url[schemeEnd.upperBound...].firstIndex { "/?#".contains($0) } ?? url.endIndex
  guard let at = url[schemeEnd.upperBound..<authorityEnd].lastIndex(of: "@") else { return url }
  let scheme = url[..<schemeEnd.lowerBound].lowercased()
  if scheme == "ssh", url[schemeEnd.upperBound..<at] == "git" { return url }
  return String(url[..<schemeEnd.upperBound] + url[url.index(after: at)...])
}

/// `[userinfo@]host:path` without the userinfo, unless it is `git`. The userinfo and host come before the
/// first `/`. The userinfo ends at an `@` followed by a non-empty host free of `@` and `:` and then `:`; the
/// path may hold `@` too (`host:team@work/repo`), and the password may hold `@` and `:`. When several `@`
/// qualify, as in `a@b:c@d:e`, the last one wins, so a possible credential is removed rather than kept.
private func removingSCPUserinfo(_ location: String) -> String {
  let beforePath = location.prefix { $0 != "/" }
  let at = beforePath.indices.last { index in
    guard beforePath[index] == "@" else { return false }
    let host = beforePath[beforePath.index(after: index)...].prefix { $0 != "@" && $0 != ":" }
    return !host.isEmpty && host.endIndex < beforePath.endIndex && beforePath[host.endIndex] == ":"
  }
  guard let at, location[..<at] != "git" else { return location }
  return String(location[location.index(after: at)...])
}

/// `text` with the userinfo of every `scheme://` URL and scp-style remote in it removed as
/// `removingUserinfo` removes it, for free text such as a tool's error output. The host after the `@` may be
/// a bracketed IPv6 literal (`user@[::1]:path`).
public func removingURLUserinfo(in text: String) -> String {
  text.replacing(#/[A-Za-z][A-Za-z0-9+.\-]*:\/\/[^\s\/?#]*/#) { removingUserinfo(String($0.output)) }
    .replacing(#/[^\s'"()<>\[\]]+@(?:\[[^\s'"()<>\[\]]*\][^\s'"()<>\[\]]*|[^\s'"()<>\[\]]+)/#) { match in
      let span = String(match.output)
      return span.contains("://") ? span : removingUserinfo(span)
    }
}
