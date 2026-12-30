# IronTrace 1.5.1

This patch fixes six issues reported against 1.5.0. No workspace migration is required.

- Opposing claims with identical scope now produce CONFLICT even when installed firmware is missing. The explanation flags unresolved applicability. Different releases alone do not establish conflict.
- Verification and restore name and skip abandoned .stage-* directories. They remain on disk for inspection. Unexpected entries and staging symlinks still stop verification.
- Missing OpenSSL now produces a dependency error. Verification still stops.
- The explain command shows which reports were excluded by version and why.
- Closing a pipe early no longer causes a Rust panic.
- Diagnostics preserve ordinary quotes and escape unsafe terminal characters.

Reassess previous snapshots if you relied on REVIEW counts. Replay uses the current matching logic. Existing workspaces still need externally protected keys and a checkpoint for controlled review. See TRUST.md before using sensitive data.

The Apple Silicon archive has no Developer ID signature or notarisation.
