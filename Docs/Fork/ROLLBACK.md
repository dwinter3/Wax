# Rollback procedure

Production consumers must pin both the fork commit and the immutable artifact
SHA-256 recorded in the release receipt. They must not use a moving branch,
tag without a digest, or an npm `latest` selector.

To roll back:

1. Stop the supervised Wax consumer before changing its executable.
2. Preserve the current store using a sparse-aware archive or copy operation.
3. Verify the rollback artifact SHA-256 against its immutable release receipt.
4. Replace only the executable/package artifact; do not rewrite or delete the
   store, session root, or backup.
5. Start against a disposable copy of the store and run stats, recall observer,
   crash-recovery, and exclusive-lock checks.
6. Promote the rollback only after the disposable check passes.

The exact rollback commit and artifact digest are populated in the Phase 1
release receipt after the security suite passes. Rollback does not authorize pod
traffic or a Jerry/Mercury rollout.

