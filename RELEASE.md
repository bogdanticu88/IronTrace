<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/horizontal-reversed.svg">
  <img src="brand/horizontal-primary.svg" alt="IronTrace" width="155">
</picture>

# IronTrace 1.6.1

The interactive menu, documentation and printable reports now use the Signal Beam logo. Both reports follow the screen colour scheme and print on white. Workspace formats and matching rules are unchanged.

## IronTrace 1.6.0

The new intel command combines snapshot changes, source support, operational context, evidence gaps and follow-up checks. Add an ICS catalogue to investigate historical campaign attributions and possible malware relevance. Use intel-html for a printable offline brief or append --json to intel for automation.

No workspace migration is required. Existing records without reviewed context or operational consequences show gaps. The optional catalogue is separate from signed workspace data. Use IRONTRACE_CATALOG_SHA256 to pin an approved copy. Keyword matches do not establish targeting or compromise.

The Mac archive includes fictional examples in examples/intelligence.html and examples/catalog.csv. The Apple Silicon binaries have no Developer ID signature or notarisation.

## Previous release

### IronTrace 1.5.1

This patch fixes six issues reported against 1.5.0. No workspace migration is required.

- Opposing claims with identical scope now produce CONFLICT even when installed firmware is missing. The explanation flags unresolved applicability. Different releases alone do not establish conflict.
- Verification and restore name and skip abandoned .stage-* directories. They remain on disk for inspection. Unexpected entries and staging symlinks still stop verification.
- Missing OpenSSL now produces a dependency error. Verification still stops.
- The explain command shows which reports were excluded by version and why.
- Closing a pipe early no longer causes a Rust panic.
- Diagnostics preserve ordinary quotes and escape unsafe terminal characters.

Reassess previous snapshots if you relied on REVIEW counts. Replay uses the current matching logic. Existing workspaces still need externally protected keys and a checkpoint for controlled review. See TRUST.md before using sensitive data.

The Apple Silicon archive has no Developer ID signature or notarisation.
