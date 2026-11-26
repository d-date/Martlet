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
