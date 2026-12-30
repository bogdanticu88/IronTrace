<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/horizontal-reversed.svg">
  <img src="brand/horizontal-primary.svg" alt="IronTrace" width="155">
</picture>

# Security and deployment

Use a trusted analyst workstation. Start with fictional or public inputs. Follow [the controlled deployment procedure](TRUST.md) to enforce signed inventories, separate publisher keys and an approved checkpoint. Keep it off control networks. The application does not contact field devices. The CLI and collector are separate executables. Running both as one user does not enforce separation.

## Recommended boundaries

1. Download public feeds under a separate low-privilege account with no access to inventories, signing keys or vaults. Restrict its egress to the approved publishers.
2. Stage input in a disposable environment. Inspect raw content and normalised records before signing. Treat titles, descriptions, URLs and suggested actions as untrusted data.
3. Sign a reviewed report set on a separate system. Verify the public key out of band. Keep the analysis workstation offline, restrict its PATH to trusted programs, use an encrypted disk and restrict the workspace to its owner.
4. Save an external checkpoint after approved updates. Retain the checkpoint separately in a protected store. Export only the records required by the recipient.

## Disposable JSON parser

The default local converter runs jq with no inherited environment. For untrusted JSON, build the image from the source checkout under an approved Docker installation and select the isolated mode.

    docker build -f packaging/parser.Dockerfile -t irontrace-parser:1 packaging
    export IRONTRACE_PARSER=isolated
    irontrace catalog examples/ics.json test-index.csv

The broker passes a fixed filter and JSON over stdin. Docker runs without network, host mounts or capabilities, with a read-only filesystem, a non-root identity, CPU, PID and memory limits. It will not pull an image at execution time. Missing Docker, an invalid mode or a missing local image fails conversion. Only JSON conversion uses this boundary. The host still reads CSV, validates parser output, performs analysis and runs OpenSSL. Review and pin the image in your own deployment. Containers share a kernel. The local Docker path needs validation on your target system.

## Signed import

    irontrace --workspace .irontrace-verified init publisher.pem
    irontrace --workspace .irontrace-verified import reports.csv reports.sig
    irontrace --workspace .irontrace-verified doctor

Use a PEM public key beginning with BEGIN PUBLIC KEY. On the separate publishing system create a detached signature over the exact CSV using openssl dgst -sha256 -sign publisher.key -out reports.sig reports.csv. The CLI checks the report bytes before parsing them on import and snapshot reads. Unsigned workspaces never authenticate publisher identity.

If the current signed CSV carries a revision, the next signed import must have a strictly greater revision. A first import without a revision has no sequencing protection. Replacing the complete local history or trust configuration is outside that protection. A valid signature cannot establish the truth of a claim.

## Inventory signatures

For each new vault, use a dedicated inventory signing key separate from the encryption recipient and report publisher. Keep the private signing key on the authorised inventory export system. With an existing RSA signing key, export the public key once and sign the exact CSV after each approved change.

    openssl pkey -in inventory-signing.key -pubout -out inventory.pub
    openssl dgst -sha256 -sign inventory-signing.key -out assets.sig assets.csv

Verify the public key out of band. Install it at an absolute path outside the workspace protected from changes by workspace writers. Configure the analysis account to supply the path on every invocation, including recovery. The environment setting enforces verification even if someone changes the workspace mode.

    export IRONTRACE_INVENTORY_KEY=/protected/inventory.pub

With the variable set, plain init also requires signed inventory. Each snapshot carries the detached signature, verified over the original CSV bytes after decryption and before parsing. Doctor checks every snapshot. Anyone with the recipient certificate can create ciphertext, but a replacement inventory also needs a valid inventory signature.

Once a signed inventory has a revision, each subsequent inventory import must strictly increase it. A signature alone does not bind the inventory to a date or workspace. A previous valid history can still be substituted without an independent checkpoint. Use separate site keys and retain external checkpoints. Case notes and event records are outside the inventory signature. A compromised workstation can change the program, environment, keys or output.

Existing unsigned workspaces retain their original policy. To inspect one, use a separate session without the inventory key setting and verify a previously trusted checkpoint. Do not sign data solely because the legacy workspace opens. Reconcile against an authoritative inventory export and import freshly signed files into a new vault. Retain the old history separately. Rekey preserves the source signature policy and cannot authenticate old unsigned inventories.

## Encrypted workspace

Use OpenSSL 3 or newer with CMS support. Supply your own matching RSA recipient certificate and unencrypted PEM key accessible only to the owner, outside the workspace. The environment variable holds the path only. Protect the private key separately. Never commit keys. Back up the key and test recovery before use. A lost key makes the contents inaccessible.

    export IRONTRACE_INVENTORY_KEY=/protected/inventory.pub
    export IRONTRACE_KEY=/protected/recipient.key
    irontrace --workspace .irontrace-vault vault recipient.pem publisher.pem
    irontrace --workspace .irontrace-vault inventory assets.csv assets.sig
    irontrace --workspace .irontrace-vault import reports.csv reports.sig

Omit publisher.pem only when intentionally accepting unsigned reports. The certificate is checked by encrypting and decrypting a sample. Validate certificate identity separately. Snapshots and case contents use OpenSSL CMS with AES-256-GCM and RSA-OAEP. Filenames, case names, mode, signatures, public keys, event times, original input files, terminal output, exports and external manifests are outside encryption. Local processes with access to the private key can decrypt the data. Encryption does not establish who wrote a file.

## Integrity and recovery

    irontrace checkpoint /protected/baseline.sha256
    irontrace verify /protected/baseline.sha256

These commands use the default workspace unless --workspace DIR precedes the command. Verification compares a fresh manifest against the external baseline. Any legitimate change also requires a fresh checkpoint. The manifest includes filenames. It is not a protected audit service. An attacker able to alter both the baseline and the workspace can invalidate the assurance.

Back up the full workspace while idle. Restore to a new owner-only directory, validate against a separately retained checkpoint and run doctor. Case files and snapshots are local. File locks coordinate CLI writers, not hostile local processes. Doctor checks snapshot readability and report signatures where configured. It does not certify key ownership, source freshness or system isolation.

### Restore an idle backup

    irontrace --workspace backup restore recovered /protected/baseline.sha256
    irontrace --workspace recovered verify /protected/baseline.sha256
    irontrace --workspace recovered doctor

Use a writable backup copy because recovery takes a writer lock. For encrypted data, set IRONTRACE_KEY to the original key path. Recovery checks the external manifest before copying and checks the new copy again before publishing the directory. A checkpoint alone cannot reconstruct missing files.

### Rotate a recipient key

    export IRONTRACE_KEY=/protected/old.key
    export IRONTRACE_NEW_KEY=/protected/new.key
    irontrace --workspace backup rekey rotated /protected/baseline.sha256 new.pem
    export IRONTRACE_KEY="$IRONTRACE_NEW_KEY"
    unset IRONTRACE_NEW_KEY
    irontrace --workspace rotated doctor
    irontrace --workspace rotated checkpoint /protected/rotated.sha256

Use a fresh destination outside the original workspace. Rekey verifies the new key against the certificate, re-encrypts inventory, reports and cases, and checks each decrypted result. It also supports migration from plaintext. Retain the old key until all required backups are migrated and checked. Old copies remain readable with their original keys. If a process is killed, inspect any leftover staging directories in the destination parent as sensitive data.

## Exports and untrusted input

Inventory, reports and cases can contain sensitive site information. The HTML handover escapes data as text and blocks active content. HTML, JSON, CSV and terminal output leave the encrypted workspace in plaintext. Keep them on protected storage. Treat CSV fields as untrusted text when importing into spreadsheet software. Quoting alone cannot prevent spreadsheet formula evaluation.

## Interrupted imports

A directory named .stage- followed by letters, digits, underscores or hyphens is uncommitted staging data. Verification names it on stderr and checks only the committed records. Restore leaves it behind. Inspect it separately when the workspace is idle. IronTrace never follows a staging symlink or automatically deletes an abandoned directory. Unknown workspace entries still stop verification.

If OpenSSL cannot start, check PATH and the local installation before investigating signatures. An unavailable verifier does not establish that a signature was invalid. Both cases stop the operation.

## Before deployment

Exercise the Docker profile, publisher endpoints, key rotation and recovery using the exact build and runtime intended for deployment. Check package provenance and vendor-specific firmware rules. Run an independent security review and a representative accuracy evaluation. No externally protected audit backend, automatic source trust scoring or hardware-backed key store is included. Report security issues privately to the maintainer. Never include a real inventory or credentials in a public issue.
