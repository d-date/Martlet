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
  // IPv6 hosts, `~user` and absolute scp paths, and `#`, `?`, `%` and spaces in a path.
  ("https://u:p@[::1]:8443/o/r.git?x=a@b#c", "https://[::1]:8443/o/r.git?x=a@b#c"),
  ("ssh://git@[::1]:2222/o/r.git", "ssh://git@[::1]:2222/o/r.git"),
  ("ssh://deploy@[::1]/o/r.git", "ssh://[::1]/o/r.git"),
  ("git@[::1]:o/r.git", "git@[::1]:o/r.git"),
  ("deploy@[::1]:o/r.git", "[::1]:o/r.git"),
  ("deploy@host:~deploy/r.git", "host:~deploy/r.git"),
  ("deploy:s@host:/srv/r.git", "host:/srv/r.git"),
  ("deploy@host:team/lib#a@b.git", "host:team/lib#a@b.git"),
  ("deploy@host:team/my repo?%20.git", "host:team/my repo?%20.git"),
  // A `://` that does not follow a scheme is part of an scp path.
  ("deploy:s@host:team/a://b.git", "host:team/a://b.git"),
  ("git+ssh://deploy@host/r.git", "git+ssh://host/r.git"),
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
  // A bracketed IPv6 host, with or without a scheme.
  ("fatal: 'user:pass@[::1]:o/r.git' not found", "fatal: '[::1]:o/r.git' not found"),
  ("fatal: deploy@[fe80::1]:o/r.git and git@[::1]:o/r.git", "fatal: [fe80::1]:o/r.git and git@[::1]:o/r.git"),
  ("at https://u:p@[::1]:8443/o/r", "at https://[::1]:8443/o/r"),
  ("at deploy@host:~deploy/r.git and deploy@host:/srv/r#a@b", "at host:~deploy/r.git and host:/srv/r#a@b"),
  ("fatal: deploy:s@host:team/a://b.git", "fatal: host:team/a://b.git"),
  // Adjacent quoted URLs: one match must not run into the next URL.
  ("['https://one:secret1@alpha.example','https://two:secret2@beta.example/repo']",
   "['https://alpha.example','https://beta.example/repo']"),
  (#"["https://one:secret1@alpha.example","https://two:secret2@beta.example/repo"]"#,
   #"["https://alpha.example","https://beta.example/repo"]"#),
  // A quote is valid in userinfo, so it does not end the authority.
  ("at https://u:pa'ss@host/r", "at https://host/r"),
  // The same for an scp-style remote, while adjacent quoted remotes stay apart.
  ("fatal: 'deploy:secret'suffix@host:o/r.git' denied", "fatal: 'host:o/r.git' denied"),
  ("['a:s@h:o/r','b:t@k:p/q']", "['h:o/r','k:p/q']"),
  (#"["a:s@h:o/r", "b:t@k:p/q"]"#, #"["h:o/r", "k:p/q"]"#),
])
func removingURLUserinfoScrubsEveryURLInText(text: String, expected: String) {
  #expect(removingURLUserinfo(in: text) == expected)
}
