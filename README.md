# IronTrace

IronTrace is a Rust CLI for comparing OT inventories with threat reports. It groups evidence by asset and issue, flags conflicting claims and keeps previous imports available for review.

**1.5.0-alpha.1** · Use fictional or non-sensitive data on a trusted workstation. See [security limits](#signed-reports) before evaluating a real inventory.

## Quick start

Build both binaries with stable Rust. The offline CLI has no third-party crate dependencies. The collector uses curl. Signed workspaces require OpenSSL.

    git clone https://github.com/bogdanticu88/IronTrace.git
    cd IronTrace
    cargo build --release --locked --offline
    export PATH="$PWD/target/release:$PATH"

Try the bundled example from the repository root.

    irontrace demo
    irontrace assess
    irontrace explain R-11
    irontrace evidence SIM-100
    irontrace replay 1
    irontrace diff

The first snapshot has two reports that share one original source. In the second, a different lab disputes the same version. The relay moves from MATCH to CONFLICT. All example names and events are fictional.

Run irontrace for the menu. Type a command or number, then answer the prompts. Leave optional fields blank. Use irontrace help for the full list and irontrace help import for one command. See [COMMANDS.txt](COMMANDS.txt) for a printable reference.

## Use another inventory

Run these commands from the same directory. The workspace path precedes the command. Use a fresh directory name for each engagement. The default is .irontrace in the current directory.

    mkdir -p workspaces
    irontrace --workspace workspaces/line-a init
    irontrace --workspace workspaces/line-a inventory examples/minimal.csv
    irontrace --workspace workspaces/line-a import examples/reports.csv
    irontrace --workspace workspaces/line-a assess
    irontrace --workspace workspaces/line-a coverage

Each inventory or report import replaces that entire table in a new snapshot. Previous snapshots remain on disk. Combine feeds with unique IDs before importing. Keep one writer per workspace. A snapshot stores a full copy of both tables where available. Plan for disk use and secure disposal.

Inventory requires id, vendor and product. Choose any sector, asset class or process. Optional fields include site, process, sector, owner, exposure, criticality and version. Extra columns are searchable. Use one row per component with a unique ID. Preserve leading zeros. Missing version, unknown, n/a, - and ? indicate uncertainty.

Reports require id, subject, title, vendor, product, source, published and claim. Use a stable subject for the same issue across publications and a distinct ID for each report. Dates use YYYY-MM-DD. Use affected, unaffected or review. Add version for a single exact version. For ranges leave version blank, use review and put the range in summary. Origin names the original publisher. Parent links to another report ID in the same file. Links override origin. Missing links and cycles fail import.

Use UTF-8 CSV with a header. Quote fields containing commas. Double embedded quotes. Files are limited to 16 MiB, under 50,000 rows, 96 columns and 32 KiB per field. Avoid control characters. Keep converted feeds in text tools, since third-party fields may contain spreadsheet formulas.

## Find and explain

    irontrace assets sector=Power
    irontrace assess 'site=Line 3'
    irontrace query 'published>=2026-01-04' 'title~relay'
    irontrace query 'claim!=review' --json
    irontrace conflicts
    irontrace timeline SIM-100
    irontrace brief sector=Power
    irontrace case new relay
    irontrace case add relay LAB-01
    irontrace case note relay "Check the service record"
    irontrace case show relay

Filters are combined with AND. Use = for equality, != for inequality, ~ for substring and comparison operators for publication dates. Quote each expression that contains spaces or shell operators. Use the CLI for multiple filters. Case logs are local text files. Case add pins the report ID and title to the current snapshot number. History timestamps are Unix seconds. Replay uses the current engine on previously stored inputs.

Vendor and product must match exactly after trimming and ignoring case. Version comparisons are literal. A different known version is excluded. MATCH requires an affected claim and the same known version. REVIEW means the scope needs checking. CONFLICT requires opposing claims on the same subject, product and version scope. Reports marked unaffected alone create no finding. Source counts follow declared links and cannot establish independence.

Results sort by conflict, match and review, then by essential, high and other criticality values. These are review priorities. No result establishes compromise or safety. No equipment changes are authorised. Missed aliases, general product families, firmware ranges and incomplete inventories can hide relevant reports. Coverage measures product overlap only.

## CISA KEV

Run the collector on a connected workstation with curl. Alternatively use the official CSV export at https://www.cisa.gov/known-exploited-vulnerabilities-catalog.

    irontrace-collect kev.csv
    irontrace kev kev.csv review.csv
    irontrace --workspace .irontrace-kev init
    irontrace --workspace .irontrace-kev import review.csv
    irontrace --workspace .irontrace-kev query 'vendor~siemens'

KEV dateAdded becomes published, meaning catalogue inclusion. Records use review and contain no inferred version range. The collector contacts one fixed URL. The offline CLI makes no feed requests. The two processes share user privileges unless deployed separately.

## Signed reports

Obtain the publisher's trusted public key separately. For testing, use a detached OpenSSL SHA-256 signature made with an RSA key over the original CSV bytes. Keep signing keys off the analysis host.

    irontrace --workspace .irontrace-verified init publisher.pem
    irontrace --workspace .irontrace-verified import reports.csv reports.sig
    irontrace --workspace .irontrace-verified doctor

Signed mode requires OpenSSL on PATH. It checks report signatures on import and snapshot reads. Local and demo modes accept unsigned CSV. A signature authenticates the signed bytes only. Workspace files, public keys, inventories and notes rely on host security. This build lacks rollback protection, OS sandbox enforcement, storage encryption, independently protected logs and automated source verification. Doctor checks readable snapshots and signature validity in signed mode. It cannot certify host isolation. Do not deploy on a control network.

## Build and test

Tested on macOS arm64 with Rust 1.101.0. No external Rust crates. The signature integration test needs OpenSSL.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test --locked --offline
    cargo build --release --locked --offline

The binaries are written to target/release. Successful operations return zero. The main CLI returns 2 on handled errors. Assess, replay, assets and query accept --json. Treat JSON and printed briefs as sensitive.
