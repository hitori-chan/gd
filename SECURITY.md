# Security

Only the latest release gets fixes.

**Report privately**, with [GitHub's
form](https://github.com/hitori-chan/gd/security/advisories/new), what lets
somebody else's file or program reach beyond the analysis:

- a binary or a workspace's `.gd.toml` that makes gd run a program, or read
  or write files it wasn't asked to
- another user of the machine getting answers from your bridge, whose socket
  wants a token only you can read
- `gd setup` installing anything but Ghidra's own release

A crash, a hang or a wrong answer, also of a malformed file, is [an ordinary
issue](https://github.com/hitori-chan/gd/issues/new/choose); a flaw in
Ghidra itself goes [to
Ghidra](https://github.com/NationalSecurityAgency/ghidra/security/policy).

`gd java`, `gd script run` and `gd batch` run what you give them, with your
rights. Read a file of commands that somebody sent you before you run it:
any line of it may be `java`.
