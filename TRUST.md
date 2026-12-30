<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/horizontal-reversed.svg">
  <img src="brand/horizontal-primary.svg" alt="IronTrace" width="155">
</picture>

# Controlled deployment

Use the demo to learn the commands. For site work, keep a separate approved workspace per site. This procedure assumes a trusted analyst host, a controlled launch environment and independent approval of inputs. Use only a copy of the inventory. No field device access is required.

## 1. Prepare the inputs

The inventory owner and intelligence publisher each need their own signing key. Never copy either private signing key to the analysis host. Use a separate encryption certificate and private key for the analyst. Verify all public keys out of band. See [SECURITY.md](SECURITY.md) for the formats.

On the inventory owner's system, choose a positive revision higher than the last approved inventory revision. Review the normalised output before signing.

    irontrace revision inventory 1 assets.csv inventory-1.csv
    openssl dgst -sha256 -sign inventory.key -out inventory-1.sig inventory-1.csv

On the publishing system, review the complete set of retained advisories and their sources. Report revisions advance independently.

    irontrace revision reports 1 review/reports.csv reports-1.csv
    openssl dgst -sha256 -sign publisher.key -out reports-1.sig reports-1.csv

If a CSV already has a revision column, supply the approved revision in that column on every row and sign the file directly. The revision command refuses to overwrite an existing revision. It normalises column order, whitespace, quoting and placeholder values. It cannot verify freshness or who approved the data.

## 2. Stage and verify

The following paths are examples. Use absolute paths to protected files. The report public key must match the workspace copy byte for byte. The inventory key stays external. Restrict access to the recipient private key to its owner. Run staging commands in a dedicated session without an active checkpoint.

    export IRONTRACE_INVENTORY_KEY=/protected/inventory.pub
    export IRONTRACE_REPORT_KEY=/protected/publisher.pub
    export IRONTRACE_KEY=/protected/recipient.key
    irontrace --workspace site-1 vault recipient.pem "$IRONTRACE_REPORT_KEY"
    irontrace --workspace site-1 inventory inventory-1.csv inventory-1.sig
    irontrace --workspace site-1 import reports-1.csv reports-1.sig
    irontrace --workspace site-1 doctor
    irontrace --workspace site-1 coverage
    irontrace --workspace site-1 freshness 90
    irontrace --workspace site-1 validate expected.csv
    irontrace --workspace site-1 checkpoint candidate-1.sha256

Use an independently labelled expected.csv for this site's inventory and report set. Resolve differences with the site engineer. Never approve a checkpoint solely because the same machine can read it. Confirm the source revisions and expected changes, then have the approver copy the manifest to a protected location outside the workspace. The analysis account should have read access only to the approved manifest and its parent directory.

## 3. Run a read-only review

Keep the three key paths set. Configure the approved checkpoint in the analyst's trusted launch environment. It must be an absolute path to a regular file with a single link and no group or public write permission.

    export IRONTRACE_CHECKPOINT=/protected/site-1.sha256
    irontrace --workspace site-1 preflight
    irontrace --workspace site-1 queue
    irontrace --workspace site-1 handover shift-1.html

Preflight returns 2 if the checkpoint, encryption, distinct external verification keys, signed inputs or revisions are missing or invalid. It checks the entire approved history. Run it before relying on any result. It cannot check the identity of the approver, host integrity, advisory completeness or the accuracy of the inventory.

While pinned, IronTrace checks the manifest before each workspace command and takes a shared lock. A mismatch stops the command. Do not regenerate the baseline to clear an error. Preserve the suspect copy and investigate against a trusted backup. Case edits and imports are disabled. The handover is a separate, unencrypted, unsigned file. Keep it in an approved location and verify its transfer separately.

## 4. Approve an update

Start from the pinned workspace. Restore into an unused sibling directory. In a separate staging session, keep all three key settings and omit the checkpoint setting. The example uses a subshell so the original session stays pinned.

    irontrace --workspace site-1 restore site-2 "$IRONTRACE_CHECKPOINT"
    (
        set -e
        unset IRONTRACE_CHECKPOINT
        irontrace --workspace site-2 import reports-2.csv reports-2.sig
        irontrace --workspace site-2 changes
        irontrace --workspace site-2 doctor
        irontrace --workspace site-2 validate expected-2.csv
        irontrace --workspace site-2 checkpoint candidate-2.sha256
    )

After approval, update the protected manifest path and workspace together. Run preflight again. Preserve the previous approved pair for recovery. Never point a current workspace at an older baseline to bypass a mismatch.

The checkpoint protects against rollback only while the host enforces the current independent baseline. Anyone able to change the launch environment or replace both the baseline and workspace can defeat that control. CLI locks coordinate cooperating processes. Use filesystem permissions or a read-only snapshot to prevent concurrent changes by other programs.
