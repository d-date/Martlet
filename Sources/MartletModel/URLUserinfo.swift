/// `url` without its userinfo, which can carry credentials (`https://user:token@host/...`), so it is safe to
/// publish or log. `git@` on an ssh URL is kept: it is the conventional account name and no secret. A
/// string without `://` is returned unchanged.
public func removingUserinfo(_ url: String) -> String {
  guard let schemeEnd = url.range(of: "://") else { return url }
  let authorityEnd = url[schemeEnd.upperBound...].firstIndex(of: "/") ?? url.endIndex
  guard let at = url[schemeEnd.upperBound..<authorityEnd].lastIndex(of: "@") else { return url }
  let scheme = url[..<schemeEnd.lowerBound].lowercased()
  if scheme == "ssh", url[schemeEnd.upperBound..<at] == "git" { return url }
  return String(url[..<schemeEnd.upperBound] + url[url.index(after: at)...])
}
