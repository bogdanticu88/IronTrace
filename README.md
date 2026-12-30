# IronTrace

IronTrace compares an OT inventory with security advisories. It shows which assets need review, when sources disagree and what changed between imports. The Rust CLI runs offline. A separate collector downloads public intelligence.

**1.5.1** is the offline analyst CLI for macOS and Linux. It uses supplied inventory and advisory files. It does not discover equipment, monitor network traffic or issue device commands.

[MIT licence](LICENSE) · [Release notes](RELEASE.md) · [Command inventory](COMMANDS.txt) · [Controlled deployment](TRUST.md) · [Security and recovery](SECURITY.md)

Start with fictional data. For sensitive work, qualify the build on your target host and use the controlled deployment procedure. Plain local workspaces are unencrypted.

## Try it in a minute

For a source checkout, run these commands from the repository root with stable Rust installed.

    cargo build --release --locked --offline
    export PATH="$PWD/target/release:$PATH"

For the macOS binary package, open Start.command or run the following from the extracted directory.

    export PATH="$PWD/bin:$PATH"

Start in a directory with no existing .irontrace workspace.

    irontrace demo
    irontrace assess
    irontrace explain R-11
    irontrace evidence SIM-100
    irontrace changes 1 2
    irontrace replay 1
    irontrace queue
    irontrace validate examples/expected.csv
    irontrace handover shift.html

In the first snapshot two publications link to the same original bulletin. A second lab disputes that bulletin in snapshot 2. Relay R-11 moves from MATCH to CONFLICT. All example sites, products and claims are fictional.

Run irontrace for the menu, type /report to search commands, or enter a number. The menu takes one filter at a time. Use the shell to combine filters. [COMMANDS.txt](COMMANDS.txt) lists the commands. Run irontrace help import for the input format.

Open shift.html in a browser to read or print the handover. The page has no scripts or external resources. It groups findings by status, shows source records and declared origins, and lists assets without a matching product. Use a filter such as `irontrace handover north.html site=North` to limit the scope. Treat every export as sensitive plaintext.

## Load a different site

    mkdir -p workspaces
    irontrace --workspace workspaces/line-a init
    irontrace --workspace workspaces/line-a inventory examples/minimal.csv
    irontrace --workspace workspaces/line-a import examples/reports.csv
    irontrace --workspace workspaces/line-a assess
    irontrace --workspace workspaces/line-a coverage

A workspace is a directory. The default is .irontrace under the working directory. Imports replace one entire table and keep a complete snapshot of both tables. Use an empty directory name for each new workspace. Set up a vault first if you need encrypted storage. The demo and plain init store plaintext. New vaults require an external inventory verification key and a detached signature for each inventory. Follow [the signing instructions](SECURITY.md) before creating one. Report signatures are configured separately.

### Inventory fields

Start with [minimal.csv](examples/minimal.csv) or [assets.csv](examples/assets.csv). Provide one row per component with a unique id, vendor and product. Choose any sector, site or device type. Additional columns can be filtered. Include version, site, process, owner, criticality and exposure where known. Use blank, unknown, n/a, - or ? for missing versions.

Vendor and product must match after trimming and ignoring case. To recognise a documented alternative name, add alias_vendor and alias_product together. Either complete pair can match. IronTrace does not guess model equivalence.

Run `irontrace coverage` after every inventory or report update. It suggests names that differ only by spacing, hyphens, underscores or periods. A suggestion never affects the assessment. Confirm model equivalence from an authoritative source before editing aliases and signing a replacement inventory.

Assessment JSON includes `inventory_verified`, `reports_verified`, `checkpoint_verified` and `unmatched_assets`. The latter lists asset IDs without a matching product in the loaded reports, even if other assets have findings. A product record alone says nothing about completeness. Missing advisories, stale inventory and undocumented names can still hide relevant issues.

### Advisory fields

Use [reports.csv](examples/reports.csv) as a template. Each row needs id, subject, title, vendor, product, source, published and claim. Assign a unique ID to each assertion. Keep the same subject across reports on the same issue. Dates use YYYY-MM-DD. Claims are affected, unaffected or review.

- A literal version such as 2.4 covers that exact spelling.
- For ordered dot-separated numeric releases, use a comparator such as <2.10 or quote a CSV interval like ">=2.0,<2.10". Bounds use AND. Numeric comparisons ignore a leading v and trailing zero components. Only use these for product families that follow this convention.
- For vendor-specific ordering, leave version blank and put the original constraint in summary. Blank or unrecognised comparisons cannot confirm applicability.
- Origin identifies the original publisher. Parent links to another report ID and takes precedence over origin. Missing links and cycles fail import. Counts reflect declared sources only.
- An optional revision is a positive integer repeated across the entire report set. See [signed import](SECURITY.md).

Use UTF-8 CSV with a header. Quote fields containing commas. Double embedded quotes. Keep files below 16 MiB, 50,000 rows, 600,000 cells, 96 columns and 32 KiB per field. Identity fields are limited to 512 bytes. Split inventories by site above 200,000 candidate pairs. Treat exported data as untrusted text. Spreadsheet applications may interpret formula-like fields.

## Interpret results

| Result | Meaning | Next check |
| --- | --- | --- |
| CONFLICT | Opposing claims cover the installed version or share a reported scope | Reconcile original reports with the equipment owner |
| MATCH | An affected claim covers the installed version | Verify model, maintenance records and advisory conditions |
| REVIEW | Product identity matches but applicability needs checking | Confirm firmware and missing conditions |

A conflict can exist even when installed firmware is unknown. The reason distinguishes disagreement about the same scope from confirmed overlap at an installed version. Claims for different releases alone do not prove a conflict. Run `irontrace explain B-17` in the demo to see why firmware 7.1 excludes the claim for 6.9.

The queue orders conflicts, matches and reviews, then essential and high criticality, then external exposure. These are review priorities. No match establishes compromise or safety. An unaffected claim by itself creates no finding. Coverage counts product overlaps. The conflicts command compares identical declared scopes. Assess can also detect distinct overlapping intervals at an installed version.

## Review and acceptance

Run `irontrace queue`. Search with `/relay`, select a row by number and press Return to go back. Use `n` and `p` to change pages, `/` to clear the filter and `q` to exit. Open `irontrace menu` to search the command list and enter arguments one at a time.

Before using a new mapping or release, have an engineer label a representative inventory against the same report set. Use the format in examples/expected.csv. Include each asset at least once and every expected finding. Record NONE for a pair that should produce no finding. NONE says nothing about the safety of that asset. Include missing versions, similar product names and conflicting advisories.

    irontrace validate expected.csv

The command prints missing, changed and unexpected results. It returns 2 if anything differs, a label is duplicated, an asset is omitted or a reference is unknown. The example applies to snapshot 2 of the demo. Keep site-specific labels outside this repository.

## Investigate

    irontrace assets sector=Power OR sector=Buildings
    irontrace query 'published>=2026-01-04' 'title~relay'
    irontrace assess 'site=Line 3' --json
    irontrace freshness 90 2026-01-31
    irontrace diff 1 2
    irontrace timeline SIM-100
    irontrace brief sector=Power
    irontrace case new relay
    irontrace case add relay LAB-01
    irontrace case note relay "Check the service record"
    irontrace case show relay

Terms use AND within each OR group. Compare with =, != or ~ for substring. Publication dates also support <, <=, > and >=. Quote shell operators and spaces. Assess, assets, query and replay support --json. Case notes on the command line can persist in shell history. Use the menu for sensitive notes.

Diff compares input records. Changes compares finding states. A disappeared finding can mean an asset or report was removed. Replay uses the current engine on older inputs. Timeline lists observed revisions, including removals. History timestamps use Unix seconds. Freshness groups publication dates by source, using 90 days and today in UTC by default. It never suppresses a finding.

## Bring in intelligence

Run the collector on a connected workstation with curl. It accepts a fixed feed name or a single Siemens advisory ID. Move reviewed inputs through your approved transfer process. JSON conversion needs jq or the isolated parser described in SECURITY.md. Start with the fictional files for an offline trial.

    irontrace csaf vendor.csv examples/advisory.json
    irontrace combine combined.csv examples/reports.csv vendor.csv
    irontrace catalog examples/ics.json index.csv
    irontrace lookup index.csv Night

For a complete delivery, run the first command on the collection host. Move the raw directory through the approved transfer process. Run prepare in the review environment. It accepts a dedicated directory of up to 256 regular files, 64 MiB total, with a 16 MiB limit per input and for the combined report set. Reserve ics.json for the ATT&CK catalogue. Other JSON files must be supported CSAF documents.

    irontrace-collect sync raw kev ics ssa-104023
    irontrace prepare raw review
    (cd raw && shasum -a 256 -c ../review/sources.sha256)
    irontrace lookup review/catalog.csv S1045

Each report carries the SHA-256 digest of its original input. The manifest checks the bytes received and cannot authenticate the publisher. Review the normalised records, including configuration and range restrictions, before signing or importing. For an unsigned local test workspace with an inventory already loaded, run the following.

    irontrace import review/reports.csv
    irontrace changes
    irontrace queue

Import replaces the previous report set. Include all retained advisories in each delivery. Both sync and prepare require a new destination. A failed batch leaves the previous delivery in place.

For individual feeds, choose fresh output names. Commands refuse to overwrite existing outputs.

    irontrace-collect kev kev.csv
    irontrace kev kev.csv review.csv
    irontrace-collect ics attack.json
    irontrace catalog attack.json actors.csv
    irontrace lookup actors.csv malware
    irontrace-collect ssa-104023 advisory.json
    irontrace csaf siemens.csv advisory.json

[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) dateAdded is the catalogue inclusion date. KEV supplies product-level review leads. [ATT&CK for ICS](https://github.com/mitre-attack/attack-stix-data) provides a separate research index of groups, campaigns, malware, tools, techniques and relationships. Lookup searches name, type, ID and aliases. Descriptions are abbreviated. An indexed relationship does not establish local activity.

The [Siemens ProductCERT](https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json) adapter retrieves individual advisories by ID. Automatic CSAF scope requires a final advisory, a vendor, product and exact version branch, a consistent display name and a supported status. Additional configuration branches, uncertain statuses and version ranges go to review. Drafts are rejected. Contradictory numeric intervals and ambiguous firmware literals cannot establish an affected match. Unsupported references fail conversion. Check source completeness before import. Combine requires unique IDs across reviewed feeds. A signed combined set needs its own signature.

## Engineering checks

    cargo fmt --check
    cargo clippy --locked --offline --all-targets -- -D warnings
    cargo test --locked --offline
    cargo build --release --locked --offline
    python3 packaging/acceptance.py target/release/irontrace
    python3 packaging/rejection.py target/release/irontrace
    python3 packaging/benchmark.py target/release/irontrace

The core has no third-party Rust dependencies. Tests require jq and OpenSSL 3 or newer on PATH. The benchmark uses Python 3 for measurement only. The CLI returns 0 on success and 2 for handled errors. Test the actual binary, OS and approved data formats before deployment.


Run `sh packaging/package.sh target/packages` to build a native ZIP, unpack it, verify checksums and test the launcher against the demo. It requires zip, unzip and shasum. Without a Developer ID signing identity, Mac binaries have only linker signatures. Set IRONTRACE_SIGN_IDENTITY to a valid signing identity to sign both binaries during packaging. The script does not notarise archives. Verify the archive digest separately before extracting.

For a connected test host with the isolated parser image installed, run `IRONTRACE_PARSER=isolated python3 packaging/feeds.py target/release/irontrace`. The manual Check publisher feeds workflow runs the same check. Append a directory containing kev.csv, ics.json and ssa-104023.json to use local copies instead. The test checks source digests, advisory counts, catalogue links and the expected review outcome on a fictional asset. Investigate publisher revisions if the expected scope changes.
