//! Configuration management for MISP2Sentinel
//!
//! Configuration can be loaded from:
//! 1. Environment variables (highest priority)
//! 2. Configuration file (config.toml)
//! 3. Azure Key Vault (for secrets)
//! 4. Default values (lowest priority)

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::path::Path;
use tracing::info;

use crate::error::{Error, Result};
use crate::misp::ACTIONABLE_TYPES;

/// Main configuration struct
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// MISP configuration
    pub misp: MispConfig,

    /// Microsoft Sentinel configuration
    pub sentinel: SentinelConfig,

    /// Sync behavior configuration
    pub sync: SyncConfig,

    /// Optional Key Vault configuration for secrets
    #[serde(default)]
    pub keyvault: Option<KeyVaultConfig>,
}

/// MISP server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MispConfig {
    /// MISP server URL (e.g., https://misp.example.com)
    pub url: String,

    /// MISP API key (can be loaded from Key Vault)
    pub api_key: String,

    /// Verify TLS certificates (default: true)
    #[serde(default = "default_true")]
    pub verify_tls: bool,

    /// Event filters in MISP query format
    #[serde(default)]
    pub filters: MispFilters,

    /// Number of events per page (default: 100)
    #[serde(default = "default_page_limit")]
    pub page_limit: u32,

    /// Maximum number of events to fetch (None = unlimited)
    #[serde(default)]
    pub max_events: Option<u32>,

    /// Retries for a MISP page after a network error, timeout, 5xx/429/408 or a
    /// broken response, with 2 s, 4 s, 8 s ... backoff (default: 3)
    #[serde(default = "default_page_retries")]
    pub page_retries: u32,
}

/// MISP event filters
/// These align with the MISP restSearch API parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MispFilters {
    /// Only published events (default: true)
    #[serde(default = "default_true")]
    pub published: bool,

    /// Filter by tags to INCLUDE (OR logic) - e.g., ["tlp:white", "type:malware"]
    #[serde(default)]
    pub tags: Vec<String>,

    /// Tags to EXCLUDE (NOT logic) - e.g., ["tlp:red", "false-positive"]
    #[serde(default)]
    pub not_tags: Vec<String>,

    /// Organizations to INCLUDE (by name or UUID)
    #[serde(default)]
    pub orgs: Vec<String>,

    /// Organizations to EXCLUDE (by name or UUID)
    #[serde(default)]
    pub not_orgs: Vec<String>,

    /// Publish timestamp filter - events published AFTER this time
    /// Formats: "14d", "30d", "90d", "2024-01-01", Unix timestamp
    /// No default: one of publish_timestamp, timestamp or from must be set
    #[serde(default)]
    pub publish_timestamp: Option<String>,

    /// Event timestamp filter - events modified AFTER this time
    /// Default: None (no filtering by modification time, matches Python behavior)
    #[serde(default)]
    pub timestamp: Option<String>,

    /// From date filter (YYYY-MM-DD) - events with date >= from
    #[serde(default)]
    pub from: Option<String>,

    /// To date filter (YYYY-MM-DD) - events with date <= to
    #[serde(default)]
    pub to: Option<String>,

    /// Removed: MISP matches `last` against the same field as
    /// `publish_timestamp`. Kept only to reject old configs that still set it.
    #[serde(default, skip_serializing)]
    pub last: Option<String>,

    /// Event info search - search in event info/description
    #[serde(default)]
    pub event_info: Option<String>,

    /// Threat level filter (1=High, 2=Medium, 3=Low, 4=Undefined)
    #[serde(default)]
    pub threat_level_id: Option<Vec<u8>>,

    /// Only events with IDS-flagged attributes (default: true)
    #[serde(default = "default_true")]
    pub to_ids: bool,

    /// Enforce warninglist filtering on MISP side (default: false, matches Python)
    #[serde(default)]
    pub enforce_warninglist: bool,

    /// Include event tags in response (default: true, matches Python)
    #[serde(default = "default_true")]
    pub include_event_tags: bool,

    /// Additional custom filters (passed directly to MISP API)
    #[serde(default)]
    pub custom: HashMap<String, serde_json::Value>,
}

/// Microsoft Sentinel configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelConfig {
    /// Azure tenant ID
    pub tenant_id: String,

    /// Azure AD application (client) ID
    pub client_id: String,

    /// Azure AD application client secret (can be loaded from Key Vault)
    pub client_secret: String,

    /// Log Analytics workspace ID where Sentinel is deployed
    pub workspace_id: String,

    /// Source system name for uploaded indicators
    #[serde(default = "default_source_system")]
    pub source_system: String,

    /// API version (default: 2024-02-01-preview)
    #[serde(default = "default_api_version")]
    pub api_version: String,
}

/// Sync behavior configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    /// Days until indicators expire (default: 50, matches Python)
    #[serde(default = "default_days_to_expire")]
    pub days_to_expire: u32,

    /// Start counting expiration from "valid_from" (the attribute's first_seen,
    /// else its MISP timestamp) or "current_date" (every run extends the
    /// indicator again). Default: "valid_from"
    #[serde(default = "default_days_to_expire_start")]
    pub days_to_expire_start: String,

    /// Per-type expiration overrides in days, keyed by STIX object type (see
    /// `STIX_OBJECT_TYPES`). Example: {"ipv4-addr": 180, "domain-name": 365}
    #[serde(default)]
    pub type_expiration: HashMap<String, u32>,

    /// Default confidence level (0-100, default: 50)
    #[serde(default = "default_confidence")]
    pub default_confidence: u8,

    /// MISP attribute types to send: "all" (default) or a list such as
    /// ["ip-dst", "domain", "sha256"]. Only types in `ACTIONABLE_TYPES` are valid.
    #[serde(default, deserialize_with = "deserialize_type_list")]
    pub include_types: Vec<String>,

    /// MISP attribute types never to send (applied after `include_types`)
    #[serde(default, deserialize_with = "deserialize_type_list")]
    pub exclude_types: Vec<String>,

    /// Dry run mode - parse without uploading
    #[serde(default)]
    pub dry_run: bool,

    /// Maximum indicators per batch (max 100)
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,

    /// Requests per minute limit (max 100)
    #[serde(default = "default_rate_limit")]
    pub requests_per_minute: u32,

    // === Performance Tuning ===
    /// Number of concurrent MISP page fetches (default: 4)
    #[serde(default = "default_concurrent_page_fetches")]
    pub concurrent_page_fetches: usize,

    /// Number of concurrent Sentinel upload batches (default: 4)
    #[serde(default = "default_concurrent_uploads")]
    pub concurrent_uploads: usize,

    /// Enable parallel conversion of events to STIX (default: true)
    #[serde(default = "default_true")]
    pub parallel_conversion: bool,

    /// Fetch, convert and upload one group of MISP pages at a time (default: true).
    /// Peak memory then depends on page_limit x concurrent_page_fetches, not on
    /// the total number of events. Set to false to load everything first.
    #[serde(default = "default_true")]
    pub stream_pages: bool,

    /// After the sync, revoke the indicators of attributes whose to_ids flag is
    /// off in the events the sync selects (same MISP filters, such as the
    /// publish_timestamp window). Off by default; enable with
    /// `revoke_disabled_to_ids = true` or SYNC_REVOKE_DISABLED_TO_IDS=true
    #[serde(default)]
    pub revoke_disabled_to_ids: bool,

    /// Enable verbose logging
    #[serde(default)]
    pub verbose: bool,

    /// Flatten MISP object attributes to atomic attributes (default: true, matches Python)
    /// Helps when attributes are not "mapped" in misp-stix converter
    #[serde(default = "default_true")]
    pub flatten_attributes: bool,

    /// Ignore local tags (org-specific) when processing (default: true, matches Python)
    #[serde(default = "default_true")]
    pub ignore_local_tags: bool,

    /// Write parsed indicators to file for debugging (default: false)
    #[serde(default)]
    pub write_parsed_indicators: bool,

    /// Write event IDs to file for debugging (default: false)
    #[serde(default)]
    pub write_parsed_event_ids: bool,
}

/// Azure Key Vault configuration for secret management
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyVaultConfig {
    /// Key Vault URL (e.g., https://myvault.vault.azure.net/)
    pub vault_url: String,

    /// Secret name for MISP API key
    pub misp_api_key_secret: Option<String>,

    /// Secret name for Sentinel client secret
    pub sentinel_client_secret: Option<String>,

    /// How to authenticate to Key Vault: "auto" (default: client secret if
    /// set, then managed identity, then Azure CLI), "client_secret",
    /// "managed_identity" or "azure_cli"
    #[serde(default)]
    pub credential: Option<String>,

    /// Client ID of a user-assigned managed identity (default: system-assigned)
    #[serde(default)]
    pub managed_identity_client_id: Option<String>,
}

// Default value functions

fn default_page_retries() -> u32 {
    3
}

fn default_true() -> bool {
    true
}
fn default_page_limit() -> u32 {
    100
}
fn default_source_system() -> String {
    "MISP".to_string()
}
fn default_api_version() -> String {
    "2024-02-01-preview".to_string()
} // Latest Sentinel TI API
fn default_days_to_expire() -> u32 {
    50
} // Match Python default
fn default_days_to_expire_start() -> String {
    "valid_from".to_string()
} // Expiry counts from when the IoC became valid, not from each run
fn default_confidence() -> u8 {
    50
}
fn default_batch_size() -> usize {
    100
}
fn default_rate_limit() -> u32 {
    100
}
fn default_concurrent_page_fetches() -> usize {
    4
}
fn default_concurrent_uploads() -> usize {
    4
}

#[allow(clippy::derivable_impls)] // Explicit impl is clearer for nested structs
impl Default for Config {
    fn default() -> Self {
        Config {
            misp: MispConfig::default(),
            sentinel: SentinelConfig::default(),
            sync: SyncConfig::default(),
            keyvault: None,
        }
    }
}

impl Default for MispConfig {
    fn default() -> Self {
        MispConfig {
            url: String::new(),
            api_key: String::new(),
            verify_tls: true,
            filters: MispFilters::default(),
            page_limit: default_page_limit(),
            max_events: None,
            page_retries: default_page_retries(),
        }
    }
}

impl MispFilters {
    /// Treat an empty string in the config file like an unset value, as an
    /// empty environment variable already is.
    pub fn clear_empty(&mut self) {
        for v in [
            &mut self.publish_timestamp,
            &mut self.timestamp,
            &mut self.from,
            &mut self.to,
            &mut self.event_info,
        ] {
            if v.as_deref().is_some_and(|s| s.trim().is_empty()) {
                *v = None;
            }
        }
    }

    /// Whether a lower time bound is set, directly or in `custom`.
    pub fn has_time_window(&self) -> bool {
        self.publish_timestamp.is_some()
            || self.timestamp.is_some()
            || self.from.is_some()
            || ["publish_timestamp", "timestamp", "from"]
                .iter()
                .any(|k| self.custom.contains_key(*k))
    }
}

/// Same values as an empty `[misp.filters]` section in the config file
impl Default for MispFilters {
    fn default() -> Self {
        MispFilters {
            published: true,
            tags: Vec::new(),
            not_tags: Vec::new(),
            orgs: Vec::new(),
            not_orgs: Vec::new(),
            publish_timestamp: None,
            timestamp: None,
            from: None,
            to: None,
            last: None,
            event_info: None,
            threat_level_id: None,
            to_ids: true,
            enforce_warninglist: false,
            include_event_tags: true,
            custom: HashMap::new(),
        }
    }
}

impl Default for SentinelConfig {
    fn default() -> Self {
        SentinelConfig {
            tenant_id: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            workspace_id: String::new(),
            source_system: default_source_system(),
            api_version: default_api_version(),
        }
    }
}

impl Default for SyncConfig {
    fn default() -> Self {
        SyncConfig {
            days_to_expire: default_days_to_expire(),
            days_to_expire_start: default_days_to_expire_start(),
            type_expiration: HashMap::new(),
            default_confidence: default_confidence(),
            include_types: Vec::new(),
            exclude_types: Vec::new(),
            dry_run: false,
            batch_size: default_batch_size(),
            requests_per_minute: default_rate_limit(),
            concurrent_page_fetches: default_concurrent_page_fetches(),
            concurrent_uploads: default_concurrent_uploads(),
            parallel_conversion: true,
            stream_pages: true,
            revoke_disabled_to_ids: false,
            verbose: false,
            flatten_attributes: true,
            ignore_local_tags: true,
            write_parsed_indicators: false,
            write_parsed_event_ids: false,
        }
    }
}

impl Config {
    /// Load configuration from environment variables only, on top of the
    /// built-in defaults (the same defaults as an empty config file).
    pub fn from_env() -> Result<Self> {
        let mut config = Config::default();
        config.apply_env()?;
        Ok(config)
    }

    /// Load configuration from a TOML file, without environment overrides
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("Failed to read config file: {}", e)))?;
        toml::from_str(&content)
            .map_err(|e| Error::Config(format!("Failed to parse config file: {}", e)))
    }

    /// Load configuration: the file at CONFIG_PATH (default `config.toml`) if it
    /// exists, else the built-in defaults; then every environment variable that
    /// is set overrides it.
    pub fn load() -> Result<Self> {
        Self::load_from(None)
    }

    /// Like `load`, with an explicit config file path. An explicit path that does
    /// not exist is an error; the default path is optional.
    pub fn load_from(path: Option<&str>) -> Result<Self> {
        let (config_path, explicit) = match path {
            Some(p) => (p.to_string(), true),
            None => match env::var("CONFIG_PATH") {
                Ok(p) => (p, true),
                Err(_) => ("config.toml".to_string(), false),
            },
        };

        let mut config = if Path::new(&config_path).exists() {
            info!("Loading configuration from {}", config_path);
            Self::from_file(&config_path)?
        } else if explicit {
            return Err(Error::Config(format!(
                "Config file {} does not exist",
                config_path
            )));
        } else {
            info!("Loading configuration from environment variables");
            Config::default()
        };

        config.apply_env()?;
        Ok(config)
    }

    /// Apply every supported environment variable that is set. This is the only
    /// place environment variables are read, so each setting can be overridden
    /// the same way whether or not a config file was loaded.
    pub fn apply_env(&mut self) -> Result<()> {
        // MISP connection
        env_string("MISP_URL", &mut self.misp.url);
        env_string("MISP_API_KEY", &mut self.misp.api_key);
        env_parse("MISP_VERIFY_TLS", &mut self.misp.verify_tls)?;
        env_parse("MISP_PAGE_LIMIT", &mut self.misp.page_limit)?;
        env_opt_parse("MISP_MAX_EVENTS", &mut self.misp.max_events)?;
        env_parse("MISP_PAGE_RETRIES", &mut self.misp.page_retries)?;

        // MISP filters
        let f = &mut self.misp.filters;
        env_parse("MISP_FILTER_PUBLISHED", &mut f.published)?;
        env_list("MISP_FILTER_TAGS", &mut f.tags);
        env_list("MISP_FILTER_NOT_TAGS", &mut f.not_tags);
        env_list("MISP_FILTER_ORGS", &mut f.orgs);
        env_list("MISP_FILTER_NOT_ORGS", &mut f.not_orgs);
        env_opt_string("MISP_FILTER_PUBLISH_TIMESTAMP", &mut f.publish_timestamp);
        env_opt_string("MISP_FILTER_TIMESTAMP", &mut f.timestamp);
        env_opt_string("MISP_FILTER_FROM", &mut f.from);
        env_opt_string("MISP_FILTER_TO", &mut f.to);
        if env::var("MISP_FILTER_LAST").is_ok() {
            return Err(Error::Config(
                "MISP_FILTER_LAST was removed: use MISP_FILTER_PUBLISH_TIMESTAMP, which MISP matches against the same field".into(),
            ));
        }
        env_opt_string("MISP_FILTER_EVENT_INFO", &mut f.event_info);
        if let Ok(val) = env::var("MISP_FILTER_THREAT_LEVEL") {
            let bad = || {
                Error::Config(format!(
                    "MISP_FILTER_THREAT_LEVEL={:?}: expected levels 1-4, e.g. 1,2",
                    val
                ))
            };
            let mut levels = Vec::new();
            for part in val.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                match part.parse::<u8>() {
                    Ok(l @ 1..=4) => levels.push(l),
                    _ => return Err(bad()),
                }
            }
            f.threat_level_id = if levels.is_empty() {
                None
            } else {
                Some(levels)
            };
        }
        env_parse("MISP_FILTER_TO_IDS", &mut f.to_ids)?;
        env_parse(
            "MISP_FILTER_ENFORCE_WARNINGLIST",
            &mut f.enforce_warninglist,
        )?;
        env_parse("MISP_FILTER_INCLUDE_EVENT_TAGS", &mut f.include_event_tags)?;
        if let Ok(val) = env::var("MISP_FILTER_CUSTOM") {
            f.custom = parse_custom_filters(&val)?;
        }

        // Sentinel
        env_string("AZURE_TENANT_ID", &mut self.sentinel.tenant_id);
        env_string("AZURE_CLIENT_ID", &mut self.sentinel.client_id);
        env_string("AZURE_CLIENT_SECRET", &mut self.sentinel.client_secret);
        env_string("SENTINEL_WORKSPACE_ID", &mut self.sentinel.workspace_id);
        env_string("SENTINEL_SOURCE_SYSTEM", &mut self.sentinel.source_system);
        env_string("SENTINEL_API_VERSION", &mut self.sentinel.api_version);

        // Sync
        let s = &mut self.sync;
        env_parse("SYNC_DAYS_TO_EXPIRE", &mut s.days_to_expire)?;
        env_string("SYNC_DAYS_TO_EXPIRE_START", &mut s.days_to_expire_start);
        if let Ok(val) = env::var("SYNC_TYPE_EXPIRATION") {
            s.type_expiration = parse_type_expiration(&val)?;
        }
        env_parse("SYNC_DEFAULT_CONFIDENCE", &mut s.default_confidence)?;
        if let Ok(val) = env::var("SYNC_INCLUDE_TYPES") {
            s.include_types = parse_type_list(&val);
        }
        if let Ok(val) = env::var("SYNC_EXCLUDE_TYPES") {
            s.exclude_types = parse_type_list(&val);
        }
        env_parse("SYNC_DRY_RUN", &mut s.dry_run)?;
        env_parse("SYNC_BATCH_SIZE", &mut s.batch_size)?;
        env_parse("SYNC_REQUESTS_PER_MINUTE", &mut s.requests_per_minute)?;
        env_parse(
            "SYNC_CONCURRENT_PAGE_FETCHES",
            &mut s.concurrent_page_fetches,
        )?;
        env_parse("SYNC_CONCURRENT_UPLOADS", &mut s.concurrent_uploads)?;
        env_parse("SYNC_PARALLEL_CONVERSION", &mut s.parallel_conversion)?;
        env_parse("SYNC_STREAM_PAGES", &mut s.stream_pages)?;
        env_parse("SYNC_REVOKE_DISABLED_TO_IDS", &mut s.revoke_disabled_to_ids)?;
        env_parse("SYNC_VERBOSE", &mut s.verbose)?;
        env_parse("SYNC_FLATTEN_ATTRIBUTES", &mut s.flatten_attributes)?;
        env_parse("SYNC_IGNORE_LOCAL_TAGS", &mut s.ignore_local_tags)?;
        env_parse(
            "SYNC_WRITE_PARSED_INDICATORS",
            &mut s.write_parsed_indicators,
        )?;
        env_parse("SYNC_WRITE_PARSED_EVENT_IDS", &mut s.write_parsed_event_ids)?;
        // The upload API takes at most 100 objects per request and 100 requests
        // per minute, whatever the source of the setting.
        s.batch_size = s.batch_size.min(100);
        s.requests_per_minute = s.requests_per_minute.min(100);
        self.misp.filters.clear_empty();

        // Key Vault
        if let Ok(url) = env::var("AZURE_KEYVAULT_URL") {
            match self.keyvault.as_mut() {
                Some(kv) => kv.vault_url = url,
                None => {
                    self.keyvault = Some(KeyVaultConfig {
                        vault_url: url,
                        misp_api_key_secret: None,
                        sentinel_client_secret: None,
                        credential: None,
                        managed_identity_client_id: None,
                    })
                }
            }
        }
        if let Some(kv) = self.keyvault.as_mut() {
            env_opt_string("KEYVAULT_MISP_API_KEY_SECRET", &mut kv.misp_api_key_secret);
            env_opt_string(
                "KEYVAULT_SENTINEL_CLIENT_SECRET",
                &mut kv.sentinel_client_secret,
            );
            env_opt_string("KEYVAULT_CREDENTIAL", &mut kv.credential);
            env_opt_string(
                "KEYVAULT_MANAGED_IDENTITY_CLIENT_ID",
                &mut kv.managed_identity_client_id,
            );
        }

        Ok(())
    }

    /// Load the MISP API key and the Sentinel client secret from Azure Key
    /// Vault, for each one that has a secret name configured and is not set yet.
    pub async fn load_keyvault_secrets(&mut self) -> Result<()> {
        let kv_config = match &self.keyvault {
            Some(kv) => kv.clone(),
            None => return Ok(()),
        };
        let need_misp = kv_config.misp_api_key_secret.is_some() && self.misp.api_key.is_empty();
        let need_sentinel =
            kv_config.sentinel_client_secret.is_some() && self.sentinel.client_secret.is_empty();
        if !need_misp && !need_sentinel {
            return Ok(());
        }

        info!(
            "Loading secrets from Azure Key Vault: {}",
            kv_config.vault_url
        );
        let client = crate::keyvault::KeyVaultClient::connect(&kv_config, &self.sentinel).await?;

        if need_misp {
            if let Some(name) = &kv_config.misp_api_key_secret {
                self.misp.api_key = client.get_secret(name).await?;
                info!("Loaded MISP API key from Key Vault");
            }
        }
        if need_sentinel {
            if let Some(name) = &kv_config.sentinel_client_secret {
                self.sentinel.client_secret = client.get_secret(name).await?;
                info!("Loaded Sentinel client secret from Key Vault");
            }
        }
        Ok(())
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<()> {
        if self.misp.url.is_empty() {
            return Err(Error::Config("MISP URL is required".into()));
        }
        if self.misp.api_key.is_empty() {
            return Err(Error::Config("MISP API key is required".into()));
        }
        if self.sentinel.tenant_id.is_empty() {
            return Err(Error::Config("Azure tenant ID is required".into()));
        }
        if self.sentinel.client_id.is_empty() {
            return Err(Error::Config("Azure client ID is required".into()));
        }
        if self.sentinel.client_secret.is_empty() {
            return Err(Error::Config("Azure client secret is required".into()));
        }
        if self.sentinel.workspace_id.is_empty() {
            return Err(Error::Config("Sentinel workspace ID is required".into()));
        }
        for (name, is_zero) in [
            ("page_limit", self.misp.page_limit == 0),
            ("batch_size", self.sync.batch_size == 0),
            ("requests_per_minute", self.sync.requests_per_minute == 0),
            (
                "concurrent_page_fetches",
                self.sync.concurrent_page_fetches == 0,
            ),
            ("concurrent_uploads", self.sync.concurrent_uploads == 0),
        ] {
            if is_zero {
                return Err(Error::Config(format!("{} must be at least 1", name)));
            }
        }
        validate_type_expiration(&self.sync.type_expiration)?;
        let start = self.sync.days_to_expire_start.trim().to_ascii_lowercase();
        if start != "valid_from" && start != "current_date" {
            return Err(Error::Config(format!(
                "days_to_expire_start must be valid_from or current_date, not {:?}",
                self.sync.days_to_expire_start
            )));
        }
        if self.misp.filters.last.is_some() {
            return Err(Error::Config(
                "misp.filters.last was removed: use publish_timestamp, which MISP matches against the same field".into(),
            ));
        }
        if !self.misp.filters.has_time_window() {
            return Err(Error::Config(
                "No MISP time window: set publish_timestamp (MISP_FILTER_PUBLISH_TIMESTAMP, \
                 recommended), timestamp (MISP_FILTER_TIMESTAMP) or from (MISP_FILTER_FROM)"
                    .into(),
            ));
        }
        for (name, list) in [
            ("include_types", &self.sync.include_types),
            ("exclude_types", &self.sync.exclude_types),
        ] {
            let unknown: Vec<&str> = list
                .iter()
                .map(String::as_str)
                .filter(|t| !ACTIONABLE_TYPES.contains(t))
                .collect();
            if !unknown.is_empty() {
                return Err(Error::Config(format!(
                    "{} has unsupported MISP attribute types: {} (supported: {})",
                    name,
                    unknown.join(", "),
                    ACTIONABLE_TYPES.join(", ")
                )));
            }
        }
        Ok(())
    }
}

/// Parse a comma-separated list of MISP attribute types. "all" or an empty
/// value means every supported type, stored as an empty list.
pub fn parse_type_list(s: &str) -> Vec<String> {
    if s.trim().eq_ignore_ascii_case("all") {
        return Vec::new();
    }
    s.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Set a string from an environment variable, if set.
fn env_string(name: &str, target: &mut String) {
    if let Ok(val) = env::var(name) {
        *target = val;
    }
}

/// Set an optional string from an environment variable. An empty value clears
/// it, for example MISP_FILTER_PUBLISH_TIMESTAMP= removes the default window.
fn env_opt_string(name: &str, target: &mut Option<String>) {
    if let Ok(val) = env::var(name) {
        let val = val.trim();
        *target = if val.is_empty() {
            None
        } else {
            Some(val.to_string())
        };
    }
}

/// Parse a value from an environment variable, if set. An invalid value is an
/// error, so a typo stops the run instead of silently using another value.
fn env_parse<T: std::str::FromStr>(name: &str, target: &mut T) -> Result<()> {
    if let Ok(val) = env::var(name) {
        *target = val
            .trim()
            .parse()
            .map_err(|_| invalid_env(name, &val, std::any::type_name::<T>()))?;
    }
    Ok(())
}

/// Like `env_parse` for an optional number; an empty value clears it.
fn env_opt_parse<T: std::str::FromStr>(name: &str, target: &mut Option<T>) -> Result<()> {
    if let Ok(val) = env::var(name) {
        let trimmed = val.trim();
        *target = if trimmed.is_empty() {
            None
        } else {
            Some(
                trimmed
                    .parse()
                    .map_err(|_| invalid_env(name, &val, std::any::type_name::<T>()))?,
            )
        };
    }
    Ok(())
}

fn invalid_env(name: &str, val: &str, type_name: &str) -> Error {
    let expected = match type_name {
        "bool" => "true or false",
        "u8" | "u16" | "u32" | "u64" | "usize" => "a whole number",
        _ => "a valid value",
    };
    Error::Config(format!(
        "{}={:?} is not valid: expected {}",
        name, val, expected
    ))
}

/// Set a comma-separated list from an environment variable, if set.
fn env_list(name: &str, target: &mut Vec<String>) {
    if let Ok(val) = env::var(name) {
        *target = val
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
}

/// Parse MISP_FILTER_CUSTOM: either a JSON object, such as
/// `{"category": ["Network activity", "Payload delivery"], "eventid": 42}`,
/// or `key=value` pairs separated by commas, such as `category=Network activity,eventid=42`.
/// A pair's value is read as JSON when it parses (numbers, true/false), and as
/// a string otherwise. Use the JSON object form for lists.
pub fn parse_custom_filters(s: &str) -> Result<HashMap<String, serde_json::Value>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(HashMap::new());
    }
    if s.starts_with('{') {
        return serde_json::from_str(s)
            .map_err(|e| Error::Config(format!("MISP_FILTER_CUSTOM is not a JSON object: {}", e)));
    }
    let mut out = HashMap::new();
    for pair in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').ok_or_else(|| {
            Error::Config(format!(
                "MISP_FILTER_CUSTOM entry {:?} is not key=value",
                pair
            ))
        })?;
        let value = value.trim();
        let json = serde_json::from_str(value)
            .unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
        out.insert(key.trim().to_string(), json);
    }
    Ok(out)
}

/// Accept either the string "all" (or a comma-separated string) or an array.
fn deserialize_type_list<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum TypeList {
        One(String),
        Many(Vec<String>),
    }
    Ok(match TypeList::deserialize(deserializer)? {
        TypeList::One(s) => parse_type_list(&s),
        TypeList::Many(v) => {
            if v.len() == 1 && v[0].trim().eq_ignore_ascii_case("all") {
                Vec::new()
            } else {
                v.into_iter()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect()
            }
        }
    })
}

/// STIX object types that indicator patterns can start with, the valid keys of
/// `type_expiration`.
pub const STIX_OBJECT_TYPES: &[&str] = &[
    "autonomous-system",
    "domain-name",
    "email-addr",
    "email-message",
    "file",
    "ipv4-addr",
    "ipv6-addr",
    "mac-addr",
    "mutex",
    "network-traffic",
    "process",
    "url",
    "user-account",
    "windows-registry-key",
    "x509-certificate",
];

/// Parse SYNC_TYPE_EXPIRATION, e.g. "ipv4-addr:180,url:365". Every entry must
/// be `type:days` with a known STIX object type and a whole number of days of
/// at least 1; anything else is an error, so a typo stops the run.
pub fn parse_type_expiration(s: &str) -> Result<HashMap<String, u32>> {
    let mut out = HashMap::new();
    for entry in s.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (key, days) = entry.split_once(':').ok_or_else(|| {
            Error::Config(format!(
                "SYNC_TYPE_EXPIRATION entry {:?} is not type:days (example: ipv4-addr:180)",
                entry
            ))
        })?;
        let key = key.trim().to_string();
        let days: u32 = days.trim().parse().map_err(|_| {
            Error::Config(format!(
                "SYNC_TYPE_EXPIRATION entry {:?}: days must be a whole number",
                entry
            ))
        })?;
        if out.insert(key.clone(), days).is_some() {
            return Err(Error::Config(format!(
                "SYNC_TYPE_EXPIRATION lists {} more than once",
                key
            )));
        }
    }
    validate_type_expiration(&out)?;
    Ok(out)
}

/// Check type_expiration from any source: known STIX types, days >= 1.
fn validate_type_expiration(map: &HashMap<String, u32>) -> Result<()> {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for key in keys {
        if !STIX_OBJECT_TYPES.contains(&key.as_str()) {
            return Err(Error::Config(format!(
                "type_expiration has unknown STIX object type {:?} (valid: {})",
                key,
                STIX_OBJECT_TYPES.join(", ")
            )));
        }
        if map[key] == 0 {
            return Err(Error::Config(format!(
                "type_expiration for {} must be at least 1 day",
                key
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod type_filter_tests {
    use super::*;

    #[test]
    fn all_means_every_type() {
        assert!(parse_type_list("all").is_empty());
        assert!(parse_type_list(" ALL ").is_empty());
        assert!(parse_type_list("").is_empty());
        assert_eq!(
            parse_type_list("ip-dst, domain,,sha256"),
            vec!["ip-dst", "domain", "sha256"]
        );
    }

    #[test]
    fn toml_accepts_string_or_array() {
        let c: SyncConfig = toml::from_str(r#"include_types = "all""#).unwrap();
        assert!(c.include_types.is_empty());
        let c: SyncConfig = toml::from_str(r#"include_types = ["ip-dst", "url"]"#).unwrap();
        assert_eq!(c.include_types, vec!["ip-dst", "url"]);
        let c: SyncConfig = toml::from_str("").unwrap();
        assert!(c.include_types.is_empty() && c.exclude_types.is_empty());
    }

    #[test]
    fn unknown_types_are_rejected() {
        let mut c = Config::default();
        c.misp.url = "https://misp.example".into();
        c.misp.api_key = "k".into();
        c.sentinel.tenant_id = "t".into();
        c.sentinel.client_id = "c".into();
        c.sentinel.client_secret = "s".into();
        c.sentinel.workspace_id = "w".into();
        c.misp.filters.publish_timestamp = Some("1h".into());
        c.sync.include_types = vec!["ip-dst".into(), "sha256".into()];
        assert!(c.validate().is_ok());
        c.sync.include_types = vec!["ipv4-addr".into()];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("ipv4-addr"), "{err}");
    }

    #[test]
    fn zero_limits_are_rejected() {
        let mut valid = Config::default();
        valid.misp.url = "https://misp.example".into();
        valid.misp.api_key = "k".into();
        valid.sentinel.tenant_id = "t".into();
        valid.sentinel.client_id = "c".into();
        valid.sentinel.client_secret = "s".into();
        valid.sentinel.workspace_id = "w".into();
        valid.misp.filters.publish_timestamp = Some("1h".into());
        assert!(valid.validate().is_ok());

        type SetZero = fn(&mut Config);
        let cases: [(&str, SetZero); 5] = [
            ("page_limit", |c| c.misp.page_limit = 0),
            ("batch_size", |c| c.sync.batch_size = 0),
            ("requests_per_minute", |c| c.sync.requests_per_minute = 0),
            ("concurrent_page_fetches", |c| {
                c.sync.concurrent_page_fetches = 0
            }),
            ("concurrent_uploads", |c| c.sync.concurrent_uploads = 0),
        ];
        for (name, set_zero) in cases {
            let mut c = valid.clone();
            set_zero(&mut c);
            let err = c.validate().unwrap_err().to_string();
            assert!(err.contains(name), "{err}");
        }
    }
}

#[cfg(test)]
mod env_tests {
    use super::*;

    #[test]
    fn default_matches_empty_config_file() {
        let from_toml: Config = toml::from_str("[misp]\nurl = \"\"\napi_key = \"\"\n[sentinel]\ntenant_id = \"\"\nclient_id = \"\"\nclient_secret = \"\"\nworkspace_id = \"\"\n[sync]\n").unwrap();
        let d = Config::default();
        assert_eq!(
            serde_json::to_value(&from_toml).unwrap(),
            serde_json::to_value(&d).unwrap()
        );
    }

    #[test]
    fn custom_filters_parse() {
        let c =
            parse_custom_filters("category=Network activity, eventid=42, deleted=false").unwrap();
        assert_eq!(c["category"], serde_json::json!("Network activity"));
        assert_eq!(c["eventid"], serde_json::json!(42));
        assert_eq!(c["deleted"], serde_json::json!(false));
        let c = parse_custom_filters(r#"{"category": ["A", "B"]}"#).unwrap();
        assert_eq!(c["category"], serde_json::json!(["A", "B"]));
        assert!(parse_custom_filters("novalue").is_err());
        assert!(parse_custom_filters("").unwrap().is_empty());
    }

    #[test]
    fn type_expiration_format_is_enforced() {
        let m = parse_type_expiration(" ipv4-addr:180, url:365 ,").unwrap();
        assert_eq!(m.get("ipv4-addr"), Some(&180));
        assert_eq!(m.get("url"), Some(&365));
        assert!(parse_type_expiration("").unwrap().is_empty());
        for bad in [
            "url=365",
            "url:abc",
            "url:-1",
            "url:0",
            "ipv4:180",
            "ip-dst:180",
            "url:365,url:30",
            "url",
        ] {
            assert!(parse_type_expiration(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn type_expiration_keys_checked_from_toml() {
        let mut c: Config = toml::from_str(
            "[misp]\nurl = \"u\"\napi_key = \"k\"\n\
             [misp.filters]\npublish_timestamp = \"1h\"\n\
             [sentinel]\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\nworkspace_id = \"w\"\n\
             [sync.type_expiration]\n\"ipv4-addr\" = 180\n",
        )
        .unwrap();
        assert!(c.validate().is_ok());
        c.sync.type_expiration.insert("domain".into(), 30);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("domain"), "{err}");
    }

    #[test]
    fn removed_last_filter_is_rejected() {
        let c: Config = toml::from_str(
            "[misp]\nurl = \"u\"\napi_key = \"k\"\n[misp.filters]\nlast = \"24h\"\n\
             [sentinel]\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\nworkspace_id = \"w\"\n[sync]\n",
        )
        .unwrap();
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("publish_timestamp"), "{err}");
    }

    #[test]
    fn time_window_is_required() {
        let base = "[misp]\nurl = \"u\"\napi_key = \"k\"\n\
             [sentinel]\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\nworkspace_id = \"w\"\n[sync]\n";
        let load = |filters: &str| {
            let mut c: Config =
                toml::from_str(&format!("{base}[misp.filters]\n{filters}")).unwrap();
            c.misp.filters.clear_empty();
            c.validate()
        };
        let err = load("").unwrap_err().to_string();
        assert!(err.contains("MISP_FILTER_PUBLISH_TIMESTAMP"), "{err}");
        assert!(
            load("publish_timestamp = \"\"").is_err(),
            "empty value is unset"
        );
        assert!(
            load("to = \"2024-12-31\"").is_err(),
            "to alone has no lower bound"
        );
        for ok in [
            "publish_timestamp = \"1h\"",
            "timestamp = \"1d\"",
            "from = \"2024-01-01\"",
            "custom = { timestamp = \"1d\" }",
        ] {
            assert!(load(ok).is_ok(), "{ok} was rejected");
        }
    }

    // The only test that touches the process environment, so it cannot race.
    #[test]
    fn env_overrides_file_values() {
        let mut c: Config = toml::from_str(
            "[misp]\nurl = \"https://file\"\napi_key = \"k\"\n[misp.filters]\npublish_timestamp = \"7d\"\n\
             [sentinel]\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\nworkspace_id = \"w\"\n\
             [sync]\ndays_to_expire = 10\nbatch_size = 50\n\
             [keyvault]\nvault_url = \"https://kv-file\"\n",
        )
        .unwrap();
        let vars = [
            ("MISP_URL", "https://env"),
            ("SYNC_DAYS_TO_EXPIRE", "30"),
            ("SENTINEL_SOURCE_SYSTEM", "MyMISP"),
            ("SYNC_TYPE_EXPIRATION", "url:365"),
            ("SYNC_REQUESTS_PER_MINUTE", "500"),
            ("MISP_FILTER_PUBLISH_TIMESTAMP", ""),
            ("MISP_FILTER_CUSTOM", "eventid=42"),
            ("KEYVAULT_MISP_API_KEY_SECRET", "misp-key"),
        ];
        for (k, v) in vars {
            env::set_var(k, v);
        }
        let result = c.apply_env();
        for (k, _) in vars {
            env::remove_var(k);
        }
        result.unwrap();
        assert_eq!(c.misp.url, "https://env");
        assert_eq!(c.sync.days_to_expire, 30);
        assert_eq!(c.sentinel.source_system, "MyMISP");
        assert_eq!(c.sync.type_expiration.get("url"), Some(&365));
        assert_eq!(c.sync.batch_size, 50, "unset variable keeps the file value");
        assert_eq!(c.sync.requests_per_minute, 100, "clamped to the API limit");
        assert_eq!(c.misp.filters.publish_timestamp, None, "empty value clears");
        assert_eq!(c.misp.filters.custom["eventid"], serde_json::json!(42));
        for (k, v) in [
            ("SYNC_BATCH_SIZE", "abc"),
            ("SYNC_DRY_RUN", "yes"),
            ("MISP_MAX_EVENTS", "-1"),
            ("MISP_FILTER_THREAT_LEVEL", "1,x"),
        ] {
            env::set_var(k, v);
            let err = c.clone().apply_env().unwrap_err().to_string();
            env::remove_var(k);
            assert!(err.contains(k), "{err}");
        }
        let kv = c.keyvault.unwrap();
        assert_eq!(kv.vault_url, "https://kv-file");
        assert_eq!(kv.misp_api_key_secret.as_deref(), Some("misp-key"));
    }
}
