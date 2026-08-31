# claude-mux fork provenance

The `0.1.37-cmux.1` release line descends from the following immutable source:

```text
upstream repository: https://github.com/christopherkarani/Wax.git
upstream commit:     9a5163a77d069382891f43f165fc3ee8a7bcdb14
upstream tag:        waxmcp-v0.1.37 (points to 2d0f327d9ff70d951ba6104a02a52570e94b6583)
npm package:         waxmcp@0.1.37
npm shasum:          81a953e921a9b1ffd6d7a3611055db8bf7715912
fork repository:     https://github.com/dwinter3/Wax.git
authorization:       https://github.com/dwinter3/claude-mux/issues/3483
```

The selected base is the upstream post-release Homebrew checksum commit, one
commit after the `0.1.37` release tag. Every fork divergence is listed in the
root [`FORK_DELTA.md`](../../FORK_DELTA.md).

The earlier isolated acceptance baseline used upstream commit
`eb7cbd70051a27d8a941c9571a411ded21cfd839` and `waxmcp@0.1.32`. The eight
security properties were rechecked against the selected `0.1.37` base before
fork implementation; all remained failing.

No `latest` selector is an acceptable provenance or deployment input.

