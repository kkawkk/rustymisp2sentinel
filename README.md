# MISP2Sentinel

High-performance Rust implementation for syncing threat intelligence from MISP to Microsoft Sentinel.

## Changes in this fork

This fork of [lnfernux/rustymisp2sentinel](https://github.com/lnfernux/rustymisp2sentinel) adds:

| Change | What it does |
|---|---|
| Lower memory use | Events are freed right after STIX conversion, and indicators are moved into upload batches instead of copied. |
| Page streaming | MISP pages are fetched, converted and uploaded a few at a time (`stream_pages`, on by default). Peak memory depends on `page_limit` × `concurrent_page_fetches`, not on the total number of events: about 270 MB for 1M attributes instead of 4.2 GB. |
| 429 handling | A rate-limited batch is retried after `Retry-After`, and all upload workers pause together. Upstream counts a 429 batch as failed and drops it. |
| MISP page recovery | A failed page is retried with backoff (`page_retries`, default 3), and pages that still fail are fetched again at the end of the run. If any page is still missing, the run exits with an error that lists it. |
| Expiry from `valid_from` | `valid_until` is `valid_from` (MISP `first_seen`, else the attribute timestamp) plus `days_to_expire` or the per-type value from `type_expiration`. Indicators that have already expired are not uploaded. `days_to_expire_start = "current_date"` restores counting from the run date. |
| `to_ids` revocation (opt-in) | With `SYNC_REVOKE_DISABLED_TO_IDS=true`, attributes with `to_ids` turned off in the events the sync selects (same MISP filters and time window) are uploaded again as `revoked` indicators with the same ID. This uses the upload API only, with no extra permissions. |
| Environment always overrides | Every setting can be set by an environment variable, and the variables override a config file (including one given with `--config`). Upstream ignored 15 of them when a file was loaded. `MISP_FILTER_CUSTOM` is new. |
| Attribute type selection | Send `all` supported MISP attribute types or only a chosen list (`include_types`, `exclude_types`), as a string or array in the config file or as environment variables. Type names are checked at startup. |
| Time window required | There is no default window (upstream used `publish_timestamp = 14d`). Set `publish_timestamp`, `timestamp` or `from`, or the run stops with an error. An empty value in the config file counts as unset, like an empty environment variable. |
| Oldest events first | MISP is asked for events in ascending order of the window field (`publish_timestamp asc, id asc`, or `timestamp asc, id asc`; `id asc` for a `from` window). A run that stops early then leaves the newest events unsent, which are the ones the next run's window still covers, and paging is stable. An `order` key in `MISP_FILTER_CUSTOM` replaces the default. |
| `last` filter removed | MISP matches `last` against the same field as `publish_timestamp`, so only `publish_timestamp` is kept. A config that still sets `last` or `MISP_FILTER_LAST` stops with an error instead of silently falling back to the default window. |
| Key Vault without the Azure SDK | Secrets are read with plain HTTPS calls, using the app registration, managed identity (Container Apps, App Service, VMs) or the Azure CLI. Upstream only supported Azure CLI / azd logins, which do not exist in a container. Dropping the SDK removes OpenSSL and 48 crates. |
| API version | The example config uses the STIX Objects API version `2024-02-01-preview`. |
| Container image and CI | Static distroless non-root image built with `cargo-auditable`, published to GHCR on tags with SBOM and provenance. Release binaries, Trivy scanning, and Dependabot for Cargo, Actions and Docker. |

## Prerequisites

This project supports the [STIX Objects version of the Microsoft Sentinel Upload Indicators API](https://learn.microsoft.com/en-us/azure/sentinel/stix-objects-api/?wt.mc_id=SEC-MVP-5005030) and requires the following to be setup

### Entra ID app registration

Application registration in Entra ID with Microsoft Sentinel Contributor on the resource group where Microsoft Sentinel is deployed.

* You should have the following values from this step:
    * **client_id** - the application id of the application registration
    * **client_secret** - the secret (value) of the application registration, must be created
    * **tenant_id** - the azure tenant id
    * **workspace_id** - the id of sentinels underlying log analytics workspace

*For more guidance the Entra ID aspects:*
- **[Setting up app registrations](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app/?wt.mc_id=SEC-MVP-5005030)**
- **[Add credentials to an app registration](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials?tabs=client-secret/?wt.mc_id=SEC-MVP-5005030)**

### MISP server configured

This one is probably pretty obvious, but we need a MISP-server with a valid URI and auth key.

* You should have the following values from this step:
    * **MISP URI** - the url of the MISP server
    * **api key** - misp auth key

*For more guidance on MISP, check out:*
- **[MISP Documentation](https://www.misp-project.org/documentation/)**
- **[MISP Github](https://github.com/MISP/MISP)**
- **[MISP Install script for Ubuntu 24.04](https://github.com/MISP/MISP/blob/2.5/INSTALL/INSTALL.ubuntu2404.sh)**

## Quick Start

1. Download the appropriate binary for your platform from [GitHub Releases](https://github.com/kkawkk/rustymisp2sentinel/releases/latest)
2. Copy the `config.toml.example` file and place it in the same directory as the binary (or you can use environment variables)

```bash
cp config.toml.example config.toml
```

3. Fill out the config file with values from the prereqs and then check the config file 

```bash
./misp2sentinel-cli --config config.toml --check-config
```

4. Run the binary

```bash
# Base config from file
./misp2sentinel-cli --config config.toml

# With env override for API key (e.g., from secret manager)
MISP_API_KEY=$(vault read -field=key secret/misp) ./misp2sentinel-cli --config config.toml
```

### Example run

Running locally on my Windows desktop against remote MISP-server, the `config.toml` file is placed in the same folder:

```bash
[misp]
url = "https://misp.example"
api_key = "if your eyes arent real"
verify_tls = false


[misp.filters]
publish_timestamp = "1d"
published = true
to_ids = true


[sentinel]
workspace_id = "what"
tenant_id = "do"
client_id = "tigers"
client_secret = "dream of?"

[sync]
dry_run = false
batch_size = 100
requests_per_minute = 100
write_parsed_indicators = true
write_parsed_event_ids = true
```

Run `.exe` in `pwsh`:

```bash
.\misp2sentinel-cli-windows-x64.exe
```

Output as follows:

![](/example_run.png)

## Container image

Images are published to GitHub Container Registry for every release:

```bash
docker run --rm \
  -e MISP_URL=https://misp.example -e MISP_API_KEY=... \
  -e SENTINEL_WORKSPACE_ID=... -e AZURE_TENANT_ID=... \
  -e AZURE_CLIENT_ID=... -e AZURE_CLIENT_SECRET=... \
  -e LOG_JSON=true \
  ghcr.io/kkawkk/rustymisp2sentinel:latest
```

The image is `distroless/static` with a statically linked (musl) binary: no libc,
no OpenSSL, no shell, and it runs as a non-root user. If MISP uses a certificate from a
private CA, mount the CA bundle and point `SSL_CERT_FILE` at it. Configure it with
the environment variables below, or mount a `config.toml` and set `CONFIG_PATH`.
Environment variables always override the file, so a shared base config can be
mounted and adjusted per deployment.
The process runs one sync and exits, which suits a scheduled job (for example a
Kubernetes CronJob or an Azure Container Apps job). Do not let runs overlap: they
share the Sentinel API rate limit of the workspace.

Tags: `1.2.3`, `1.2`, `1` and `latest` follow releases, `edge` follows `main`.

## Documentation

- **[Filter Configuration Guide](docs/FILTERS.md)** - How to configure MISP event filters

## Components

| Crate | Description |
|-------|-------------|
| `misp2sentinel-core` | Core library |
| `misp2sentinel-cli` | CLI tool |

## Configuration

### Core Settings

| Variable | Required | Description |
|----------|----------|-------------|
| `MISP_URL` | Yes | MISP instance URL |
| `MISP_API_KEY` | Yes | MISP API key |
| `MISP_VERIFY_TLS` | No | Verify SSL certificates (default: true, set to false for self-signed) |
| `SENTINEL_WORKSPACE_ID` | Yes | Sentinel workspace ID |
| `AZURE_TENANT_ID` | Yes | The Azure Tenant ID |
| `AZURE_CLIENT_ID` | Yes | Application ID of the app registration |
| `AZURE_CLIENT_SECRET` | Yes | Application secret of the app registration |

### MISP Filters

Control which events are synced using environment variables.

**Built-in defaults** (can be changed in config.toml or via env):
- `published: true` - Only syncs published events
- `to_ids: true` - Only IDS-flagged attributes

**Time window (required):** set at least one of `MISP_FILTER_PUBLISH_TIMESTAMP`
(recommended), `MISP_FILTER_TIMESTAMP` or `MISP_FILTER_FROM`; there is no default.
All filters that are set are sent together and an event must match every one, so
setting a second time filter narrows the result rather than replacing the first.

**Optional overrides:**

| Variable | Example | Description |
|----------|---------|-------------|
| `MISP_FILTER_TAGS` | `tlp:white,type:malware` | Include events with these tags (OR logic) |
| `MISP_FILTER_NOT_TAGS` | `tlp:red,false-positive` | Exclude events with these tags |
| `MISP_FILTER_ORGS` | `CIRCL,MISP Project` | Include events from these organizations |
| `MISP_FILTER_NOT_ORGS` | `Test Org` | Exclude events from these organizations |
| `MISP_FILTER_PUBLISH_TIMESTAMP` | `7d` or `2024-01-01` | Events published on this instance after this time |
| `MISP_FILTER_PUBLISHED` | `true` | Only published events (default: true) |
| `MISP_FILTER_TO_IDS` | `true` | Only IDS-flagged attributes (default: true) |
| `MISP_FILTER_THREAT_LEVEL` | `1,2` | Filter by threat level (1=High, 2=Medium, 3=Low) |
| `MISP_FILTER_EVENT_INFO` | `phishing` | Search in event description |
| `MISP_FILTER_TIMESTAMP` | `1d` | Events modified after this time (prefer `MISP_FILTER_PUBLISH_TIMESTAMP`, see below) |
| `MISP_FILTER_FROM` | `2024-01-01` | Events whose `date` field (an editable day, set to the creation day by default) is on or after this day |
| `MISP_FILTER_TO` | `2024-12-31` | Events whose `date` field is on or before this day; does not count as a time window on its own |
| `MISP_FILTER_ENFORCE_WARNINGLIST` | `true` | Let MISP drop attributes that match a warninglist (default: false) |
| `MISP_FILTER_INCLUDE_EVENT_TAGS` | `false` | Include event tags in the MISP response (default: true) |
| `MISP_FILTER_CUSTOM` | `eventid=42,category=Network activity` or `{"category": ["Network activity", "Payload delivery"]}` | Extra MISP `restSearch` parameters, as `key=value` pairs or a JSON object (use JSON for lists) |

An empty value clears an optional filter. An invalid value stops the run with an error
before anything is fetched: a number that is not a whole number
(`SYNC_BATCH_SIZE=abc`), a page, batch, rate or concurrency limit of 0, a boolean other than `true`/`false` (`SYNC_DRY_RUN=yes`),
a threat level outside 1-4, a `days_to_expire_start` other than `valid_from` or
`current_date`, or an unknown attribute or STIX type.

See [docs/FILTERS.md](docs/FILTERS.md) for full configuration options.

### Scheduled incremental runs

To sync continuously, run the tool on a short schedule (for example every 15
minutes) with a window a few times longer than the interval, for example
`MISP_FILTER_PUBLISH_TIMESTAMP=1h`. Indicator IDs are derived from the attribute
UUID, so anything sent twice by overlapping windows updates the existing indicator.
Because expiry counts from `valid_from`, older indicators do not need to be sent
again to stay valid. Events are fetched oldest first, so if a run is interrupted
the events it did not send are the newest ones, which the next run's window still
covers; make the window longer than the interval plus the longest run to be sure.

Use `MISP_FILTER_PUBLISH_TIMESTAMP` for the window, not `MISP_FILTER_TIMESTAMP`:

- `publish_timestamp` is set to the local time whenever the event is published on
  this instance. That includes events received through MISP server sync: MISP
  publishes a pulled event again locally, so it falls inside a short window when it
  arrives, even if it was published on the remote server long before.
- `timestamp` is the event's last modification time, and server sync keeps the
  remote value. Pulled events can be older than the window and would be missed.
- Editing an attribute (for example its `to_ids` flag) unpublishes the event and
  does not change `publish_timestamp`. With `published: true` (the default) the
  change is picked up once the event is published again.

### Azure Key Vault

The MISP API key and the Sentinel client secret can be read from Key Vault
instead of being passed in. A secret is read only when its value is not
already set.

| Variable | Description |
|----------|-------------|
| `AZURE_KEYVAULT_URL` | Vault URL, e.g. `https://my-vault.vault.azure.net` |
| `KEYVAULT_MISP_API_KEY_SECRET` | Name of the secret holding the MISP API key |
| `KEYVAULT_SENTINEL_CLIENT_SECRET` | Name of the secret holding the app registration's client secret |
| `KEYVAULT_CREDENTIAL` | `auto` (default), `client_secret`, `managed_identity` or `azure_cli` |
| `KEYVAULT_MANAGED_IDENTITY_CLIENT_ID` | Client ID of a user-assigned managed identity (default: system-assigned) |

With `auto`, the tool uses the first credential that works:

1. the app registration, when its client secret is already set (for example
   when only the MISP API key is kept in Key Vault);
2. managed identity: the identity endpoint of Azure Container Apps, App
   Service and Functions, or the instance metadata service on Azure VMs;
3. the Azure CLI, after `az login`, for local runs.

The identity needs the *Key Vault Secrets User* role (or a get-secret access
policy) on the vault. On Azure Container Apps you can also skip this and
reference the Key Vault secrets as container app secrets mapped to
`MISP_API_KEY` and `AZURE_CLIENT_SECRET`.

### How indicator validity is calculated

Every indicator gets a `valid_from` and a `valid_until`:

1. **`valid_from`** is the attribute's `first_seen` when it is set; otherwise
   the attribute's `timestamp` (its last modification in MISP); otherwise the
   event's `timestamp`.
2. **Lifetime in days** is the `SYNC_TYPE_EXPIRATION` value for the
   indicator's STIX type if there is one, else `SYNC_DAYS_TO_EXPIRE` (50).
   Type keys are the STIX object types patterns start with: `ipv4-addr`,
   `ipv6-addr`, `domain-name`, `url`, `file`, `email-addr`, `email-message`,
   `autonomous-system`, `mac-addr`, `mutex`, `network-traffic`, `process`,
   `user-account`, `windows-registry-key`, `x509-certificate`. A malformed
   entry, an unknown type or 0 days stops the run with an error.
3. **`valid_until`** is `valid_from` plus the lifetime
   (`SYNC_DAYS_TO_EXPIRE_START=valid_from`, the default), or the time of the
   run plus the lifetime (`SYNC_DAYS_TO_EXPIRE_START=current_date`).
4. Indicators whose `valid_until` is already in the past are not uploaded;
   the run summary counts them.

With the default, validity is fixed by MISP data: running the tool again does
not extend it, so a scheduled run only needs to send what changed. Editing an
attribute updates its `timestamp` and therefore restarts its lifetime, unless
`first_seen` is set. With `first_seen` set, an old indicator can already be
expired and is skipped. With `current_date`, every run that sends an indicator
extends it, so indicators stay valid only as long as their events are inside
the MISP time window of the runs. MISP's `last_seen` is not used.

In `config.toml` the same settings are `days_to_expire`, `days_to_expire_start`
and a `[sync.type_expiration]` table:

```toml
[sync]
days_to_expire = 50
days_to_expire_start = "valid_from"

[sync.type_expiration]
"ipv4-addr" = 180
"ipv6-addr" = 180
"domain-name" = 180
"url" = 365
```

### Sync settings added in this fork

| Variable | Default | Description |
|----------|---------|-------------|
| `SYNC_INCLUDE_TYPES` | `all` | MISP attribute types to send: `all`, or a comma-separated list such as `ip-dst,domain,url,sha256`. Unknown types stop the run with an error |
| `SYNC_EXCLUDE_TYPES` | empty | MISP attribute types never to send, applied after `SYNC_INCLUDE_TYPES` |
| `SYNC_STREAM_PAGES` | `true` | Process MISP pages as they arrive instead of loading all events first |
| `MISP_PAGE_RETRIES` | `3` | Retries per failed MISP page (backoff 2, 4, 8 s), plus one final pass |
| `SYNC_DAYS_TO_EXPIRE` | `50` | Indicator lifetime in days, unless `SYNC_TYPE_EXPIRATION` sets one for the type |
| `SYNC_TYPE_EXPIRATION` | empty | Per-type lifetime in days, as `type:days` pairs, e.g. `ipv4-addr:180,ipv6-addr:180,domain-name:180,url:365` |
| `SYNC_DAYS_TO_EXPIRE_START` | `valid_from` | Count the lifetime from `valid_from`, or from the run date with `current_date` |
| `SYNC_REQUESTS_PER_MINUTE` | `100` | Client-side upload rate; 429 responses are retried either way |
| `SYNC_REVOKE_DISABLED_TO_IDS` | `false` | Set to `true` to revoke indicators whose `to_ids` was turned off, in the events selected by the MISP filters |

### Runtime and other settings

| Variable | Default | Description |
|----------|---------|-------------|
| `CONFIG_PATH` | none | Path to a `config.toml`; environment variables still override it |
| `SYNC_DRY_RUN` | `false` | Fetch and convert, but upload nothing |
| `LOG_JSON` | `false` | Write logs as JSON lines |
| `VERBOSE` | `false` | Debug-level logging (`RUST_LOG` also works) |
| `MISP_PAGE_LIMIT` | `100` | Events per MISP page. With `SYNC_STREAM_PAGES`, peak memory scales with this times `SYNC_CONCURRENT_PAGE_FETCHES` |
| `MISP_MAX_EVENTS` | unlimited | Stop after this many events (for testing) |
| `SENTINEL_SOURCE_SYSTEM` | `MISP` | Source system name set on uploaded indicators |
| `SENTINEL_API_VERSION` | `2024-02-01-preview` | STIX Objects upload API version |
| `SYNC_BATCH_SIZE` | `100` | Indicators per upload request (capped at 100, the API limit) |
| `SYNC_CONCURRENT_PAGE_FETCHES` | `4` | MISP pages fetched in parallel |
| `SYNC_CONCURRENT_UPLOADS` | `4` | Upload requests in flight at once; the total rate stays within `SYNC_REQUESTS_PER_MINUTE` |
| `SYNC_PARALLEL_CONVERSION` | `true` | Convert events to STIX on all CPU cores |
| `SYNC_DEFAULT_CONFIDENCE` | `50` | Confidence (0-100) set on uploaded indicators |

These are accepted for compatibility but currently have no effect:
`SYNC_VERBOSE`, `SYNC_FLATTEN_ATTRIBUTES`, `SYNC_IGNORE_LOCAL_TAGS`,
`SYNC_WRITE_PARSED_INDICATORS` and `SYNC_WRITE_PARSED_EVENT_IDS`.

## Performance & Benchmarks

The upstream tool (`rusty`, commit `d034463`), [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel)
(`cudeso`, commit `adb066a`) and this fork were run against the same mock services:
a MISP `restSearch` with paging, an Entra ID token endpoint and the Sentinel STIX
Objects upload endpoint. The mock can add latency per request and enforce the real
limit of 100 requests per minute with 429 responses. The dataset is generated:
mixed attribute types, about 5 % not `to_ids`, about 3 % duplicate values, 20 % of
attributes inside objects. Each tool ran unmodified in its own container, with wall
time and peak RSS taken from `/usr/bin/time -v`.

MISP's own query time is not included, and the mock checks only the required STIX
fields, not that Sentinel accepts every pattern.

### Time and memory, no API limit

This shows each tool's own speed, with no latency and no rate limit.

| Attributes | cudeso | rusty (upstream) | this fork |
|---|---|---|---|
| 10k | 7.3 s / 75 MB | 0.8 s / 53 MB | 0.8 s / 42 MB |
| 50k | 42 s / 176 MB | 1.3 s / 234 MB | 1.3 s / 142 MB |
| 100k | 109 s / 219 MB | 1.8 s / 448 MB | 1.8 s / 168 MB |
| 200k | 394 s / 234 MB | 3.0 s / 883 MB | 2.8 s / 189 MB |
| 500k | not run | 6.5 s / 2.1 GB | 5.7 s / 219 MB |
| 1M | not run | 12.2 s / 4.2 GB | 12.1 s / 273 MB |

- cudeso's run time grows quadratically, because it deduplicates with a list lookup
  (`value not in list`). It was not run above 200k.
- Upstream rusty keeps the raw events, all indicators and a copy split into batches
  in memory at once, about 4.5 KB per indicator.
- This fork streams pages, so memory stays almost flat as volume grows.
- cudeso uploads about 10 % fewer indicators by design: it skips `email-src` and
  turns `filename|sha256` into a filename-only pattern.

### Real API limit (100 requests per minute), about 18.5k indicators

| Scenario | cudeso | rusty (upstream) | this fork |
|---|---|---|---|
| 300 ms per request | 97 s, 99 lost (one 429) | 112 s, none lost | 112 s, none lost |
| 1.5 s per request | 265 s | 113 s | 113 s |
| Client set to 200 requests/min, API allows 100 | 84 s, 99 lost (one 429) | 56 s, **8,473 of 18,473 lost** (85 × 429), exit 1 | 90 s, none lost (one 429, retried) |

On a 429, cudeso throws away the rest of the current batch (99 indicators). Upstream
rusty marks the batch as failed and does not retry it. In practice, the upload API
limit of 100 requests × 100 indicators per minute (about 10k indicators per minute)
sets the speed of a full sync for every tool. The difference between tools is
memory, and whether anything is lost along the way.

## License

MIT. See [LICENSE](LICENSE).

Based on [misp2sentinel](https://github.com/cudeso/misp2sentinel) by Koen Van Impe, also MIT-licensed.
