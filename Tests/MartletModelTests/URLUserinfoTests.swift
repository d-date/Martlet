import Testing

@testable import MartletModel

@Test(arguments: [
  ("https://user:token@github.com/o/r.git", "https://github.com/o/r.git"),
  ("https://token@host", "https://host"),
  ("HTTPS://a@b@host/p@q", "HTTPS://host/p@q"),
  ("ssh://git@github.com/o/r.git", "ssh://git@github.com/o/r.git"),
  ("ssh://deploy@github.com/o/r.git", "ssh://github.com/o/r.git"),
  ("git@github.com:o/r.git", "git@github.com:o/r.git"),
  // scp-style userinfo goes too, apart from `git@`.
  ("deploy:secret@github.com:o/r.git", "github.com:o/r.git"),
  ("deploy@github.com:o/r.git", "github.com:o/r.git"),
  // An '@' in the path does not end the userinfo; the host is the text between it and the ':'.
  ("deploy:secret@host:team@work/repo.git", "host:team@work/repo.git"),
  ("deploy@host:team@work/repo.git", "host:team@work/repo.git"),
  ("git@host:team@work/repo.git", "git@host:team@work/repo.git"),
  ("deploy:p@ss:word@host:o/r.git", "host:o/r.git"),
  ("deploy:a:b:c@host:team@work", "host:team@work"),
  // Ambiguous: `a@b:c` may be a password, so it goes.
  ("a@b:c@d:e", "d:e"),
  ("deploy:secret@[::1]:o/r.git", "[::1]:o/r.git"),
  ("host:team@work/repo.git", "host:team@work/repo.git"),
  ("https://user:p:w@host/team@work/r.git", "https://host/team@work/r.git"),
  ("ssh://deploy:p@ss@host:2222/team@work/r.git", "ssh://host:2222/team@work/r.git"),
  ("dir@x/y:z", "dir@x/y:z"),
  ("C:/a@b", "C:/a@b"),
  ("https://github.com/o/r", "https://github.com/o/r"),
  // The authority ends at the query or fragment too, so an '@' there is not userinfo.
  ("https://host.example?ref=a@b", "https://host.example?ref=a@b"),
  ("https://host.example#a@b", "https://host.example#a@b"),
  ("https://u:p@host?ref=a@b", "https://host?ref=a@b"),
  ("https://u:p@host#a@b", "https://host#a@b"),
  ("/abs/path", "/abs/path"),
  ("", ""),
])
func removingUserinfoDropsCredentials(url: String, expected: String) {
  #expect(removingUserinfo(url) == expected)
}

@Test(arguments: [
  (
    "error: Failed to clone repository https://user:token@github.com/o/r.git:\n    fatal: 'https://token@host' denied",
    "error: Failed to clone repository https://github.com/o/r.git:\n    fatal: 'https://host' denied"
  ),
  ("fetching ssh://deploy:secret@host/r and git+ssh://git@host/r", "fetching ssh://host/r and git+ssh://host/r"),
  ("ssh://git@github.com/o/r.git stays", "ssh://git@github.com/o/r.git stays"),
  ("fatal: deploy:secret@host:o/r.git not found", "fatal: host:o/r.git not found"),
  ("fatal: 'deploy:secret@host:team@work/repo.git' not found", "fatal: 'host:team@work/repo.git' not found"),
  ("at https://u:p:w@host/team@work/r and git@host:team@work/r", "at https://host/team@work/r and git@host:team@work/r"),
  ("'user@host:path' and git@github.com:o/r.git", "'host:path' and git@github.com:o/r.git"),
  ("mail me@example.com about it", "mail me@example.com about it"),
  ("(https://a:b@x)", "(https://x)"),
  ("see https://host.example?ref=a@b and https://u:p@host#a@b", "see https://host.example?ref=a@b and https://host#a@b"),
])
func removingURLUserinfoScrubsEveryURLInText(text: String, expected: String) {
  #expect(removingURLUserinfo(in: text) == expected)
}
