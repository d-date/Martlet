/// `url` without its userinfo, which can carry credentials (`https://user:token@host/...`), so it is safe to
/// publish or log. scp-style `user[:password]@host:path` loses it too. `git@` on an ssh or scp-style remote
/// is kept: it is the conventional account name and no secret. Anything else is returned unchanged.
public func removingUserinfo(_ url: String) -> String {
  guard let schemeEnd = schemeSeparator(url) else { return removingSCPUserinfo(url) }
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
/// a bracketed IPv6 literal (`user@[::1]:path`). An scp-style userinfo may hold a quote, as a password can,
/// unless the quote ends a quoted item (before whitespace, `,`, `;`, `)`, `]` or the end), so
/// `'a:s@h:p','b:t@k:q'` stays two remotes. A URL's authority stops where another `scheme://` starts,
/// so adjacent URLs (`'https://a:s@x','https://b:t@y'`) are scrubbed one by one.
public func removingURLUserinfo(in text: String) -> String {
  text.replacing(#/[A-Za-z][A-Za-z0-9+.\-]*:\/\/(?:(?![A-Za-z][A-Za-z0-9+.\-]*:\/\/)[^\s\/?#])*/#) {
    removingUserinfo(String($0.output))
  }
    .replacing(#/[^\s'"()<>\[\],](?:[^\s'"()<>\[\]]|['"](?![\s,;)\]]|$))*@(?:\[[^\s'"()<>\[\]]*\][^\s'"()<>\[\]]*|[^\s'"()<>\[\]]+)/#) { match in
      let span = String(match.output)
      return schemeSeparator(span) != nil ? span : removingUserinfo(span)
    }
}

/// The `[userinfo@]host` and path of an scp-style git location `[userinfo@]host:path`, or nil when `location`
/// is not one: it has a scheme (`scheme://`), a `/` before the `:`, an empty host, or a single-letter host, which is
/// a Windows drive (`C:/src`). A bracketed IPv6 host (`[::1]:path`) does not end at its own `:`. The path is
/// not a URI, so `?`, `#` and `%` in it are ordinary characters.
public func scpParts(_ location: String) -> (authority: Substring, path: Substring)? {
  guard schemeSeparator(location) == nil, let colon = firstIndex(of: ":", outsideBracketsIn: location[...]) else { return nil }
  let authority = location[..<colon]
  if authority.isEmpty || authority.contains("/") { return nil }
  if authority.count == 1, authority.first!.isASCII, authority.first!.isLetter { return nil }
  return (authority, location[location.index(after: colon)...])
}

/// The `://` that ends `location`'s scheme, or nil when `location` does not start with `scheme://`. A `://`
/// after anything else, such as in the scp-style `host:team/a://b`, is not one.
public func schemeSeparator(_ location: String) -> Range<String.Index>? {
  guard let separator = location.firstRange(of: "://") else { return nil }
  let scheme = location[..<separator.lowerBound]
  guard let first = scheme.first, first.isASCII, first.isLetter,
    scheme.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+.-".contains($0)) })
  else { return nil }
  return separator
}

/// The first `character` in `text` outside a bracketed IPv6 literal such as `[::1]`.
func firstIndex(of character: Character, outsideBracketsIn text: Substring) -> Substring.Index? {
  var inBrackets = false
  return text.firstIndex { c in
    if c == "[" { inBrackets = true } else if c == "]" { inBrackets = false }
    return c == character && !inBrackets
  }
}
