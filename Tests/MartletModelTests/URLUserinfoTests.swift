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
  ("dir@x/y:z", "dir@x/y:z"),
  ("C:/a@b", "C:/a@b"),
  ("https://github.com/o/r", "https://github.com/o/r"),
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
  ("'user@host:path' and git@github.com:o/r.git", "'host:path' and git@github.com:o/r.git"),
  ("mail me@example.com about it", "mail me@example.com about it"),
  ("(https://a:b@x)", "(https://x)"),
])
func removingURLUserinfoScrubsEveryURLInText(text: String, expected: String) {
  #expect(removingURLUserinfo(in: text) == expected)
}
