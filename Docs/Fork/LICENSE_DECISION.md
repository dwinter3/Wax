# License metadata decision

The repository source and README identify Wax as Apache License 2.0, while the
published `waxmcp@0.1.37` npm manifest and matching Homebrew formula identified
the package as MIT. No MIT license text was present in the selected source tree.

For this fork, the repository's Apache-2.0 license is authoritative. Fork npm
and Homebrew metadata therefore use SPDX identifier `Apache-2.0`, and immutable
fork artifacts include the repository `LICENSE` plus `NOTICE`. This is metadata
reconciliation, not a relicensing of upstream work.

The fork package remains unpublished during Phase 1. A later operator decision
may choose a private npm name or a claude-mux-hosted immutable artifact; neither
choice changes the Apache-2.0 notice obligations.

