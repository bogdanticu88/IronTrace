# IronTrace

IronTrace compares an OT inventory with security advisories. It shows which assets need review, when sources disagree and what changed between imports. The Rust CLI runs offline. A separate collector downloads public intelligence.

**1.5.0-alpha.2** is an evaluation build. Use test data on a trusted workstation. Read [Security and deployment](SECURITY.md) before considering sensitive data.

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

In the first snapshot two publications link to the same original bulletin. A second lab disputes that bulletin in snapshot 2. Relay R-11 moves from MATCH to CONFLICT. All example sites, products and claims are fictional.

Run irontrace for the menu, type /report to search commands, or enter a number. The menu takes one filter at a time. Use the shell to combine filters. [COMMANDS.txt](COMMANDS.txt) lists the commands. Run irontrace help import for the input format.

## Load a different site

    mkdir -p workspaces
    irontrace --workspace workspaces/line-a init
    irontrace --workspace workspaces/line-a inventory examples/minimal.csv
    irontrace --workspace workspaces/line-a import examples/reports.csv
    irontrace --workspace workspaces/line-a assess
    irontrace --workspace workspaces/line-a coverage

A workspace is a directory. The default is .irontrace under the working directory. Imports replace one entire table and keep a complete snapshot of both tables. Use an empty directory name for each new workspace. Set up a vault first if you need encrypted storage. The demo and plain init store plaintext.

### Inventory fields

Start with [minimal.csv](examples/minimal.csv) or [assets.csv](examples/assets.csv). Provide one row per component with a unique id, vendor and product. Choose any sector, site or device type. Additional columns can be filtered. Include version, site, process, owner, criticality and exposure where known. Use blank, unknown, n/a, - or ? for missing versions.

Vendor and product must match after trimming and ignoring case. To recognise a documented alternative name, add alias_vendor and alias_product together. Either complete pair can match. IronTrace does not guess model equivalence.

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
| CONFLICT | Opposing claims cover the installed version | Reconcile original reports with the equipment owner |
| MATCH | An affected claim covers the installed version | Verify model, maintenance records and advisory conditions |
| REVIEW | Product identity matches but applicability needs checking | Confirm firmware and missing conditions |

The queue orders conflicts, matches and reviews, then essential and high criticality, then external exposure. These are review priorities. No match establishes compromise or safety. An unaffected claim by itself creates no finding. Coverage counts product overlaps. The conflicts command compares identical declared scopes. Assess can also detect distinct overlapping intervals at an installed version.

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

For real feeds, choose fresh output names. Commands refuse to overwrite existing outputs.

    irontrace-collect kev kev.csv
    irontrace kev kev.csv review.csv
    irontrace-collect ics attack.json
    irontrace catalog attack.json actors.csv
    irontrace lookup actors.csv malware
    irontrace-collect ssa-104023 advisory.json
    irontrace csaf siemens.csv advisory.json

[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) dateAdded is the catalogue inclusion date. KEV supplies product-level review leads. [ATT&CK for ICS](https://github.com/mitre-attack/attack-stix-data) provides a separate research index of groups, campaigns, malware, tools, techniques and relationships. Lookup searches name, type, ID and aliases. Descriptions are abbreviated. An indexed relationship does not establish local activity.

The [Siemens ProductCERT](https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json) adapter retrieves individual advisories by ID. The converter supports CSAF branch-based product IDs and explicit product versions. Other status values and missing version branches go to review. Unsupported references fail conversion. Check source completeness before import. Combine requires unique IDs across reviewed feeds. A signed combined set needs its own signature.

## Engineering checks

    cargo fmt --check
    cargo clippy --locked --offline --all-targets -- -D warnings
    cargo test --locked --offline
    cargo build --release --locked --offline
    python3 packaging/benchmark.py target/release/irontrace

The core has no third-party Rust dependencies. Tests require jq and OpenSSL 3 or newer on PATH. The benchmark uses Python 3 for measurement only. The CLI returns 0 on success and 2 for handled errors. Test the actual binary, OS and approved data formats before deployment.
