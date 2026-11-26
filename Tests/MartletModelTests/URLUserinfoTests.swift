import Testing

@testable import MartletModel

@Test(arguments: [
  ("https://user:token@github.com/o/r.git", "https://github.com/o/r.git"),
  ("https://token@host", "https://host"),
  ("HTTPS://a@b@host/p@q", "HTTPS://host/p@q"),
  ("ssh://git@github.com/o/r.git", "ssh://git@github.com/o/r.git"),
  ("ssh://deploy@github.com/o/r.git", "ssh://github.com/o/r.git"),
  ("git@github.com:o/r.git", "git@github.com:o/r.git"),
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
  ("no URL here; user@host:path is not one", "no URL here; user@host:path is not one"),
  ("(https://a:b@x)", "(https://x)"),
])
func removingURLUserinfoScrubsEveryURLInText(text: String, expected: String) {
  #expect(removingURLUserinfo(in: text) == expected)
}
