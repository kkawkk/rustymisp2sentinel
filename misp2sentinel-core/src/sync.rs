//! Synchronization logic between MISP and Sentinel
//!
//! This module orchestrates the fetching of events from MISP,
//! conversion to STIX format, and upload to Microsoft Sentinel.
//!
//! Optimized for high throughput with:
//! - Parallel event-to-STIX conversion using Rayon
//! - Concurrent Sentinel batch uploads
//! - Efficient deduplication

use chrono::{Duration, Utc};
use rayon::prelude::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tracing::{debug, error, info, warn};

use crate::config::Config;
use crate::error::{Error, Result};
use crate::misp::{MispAttribute, MispClient, MispEvent};
use crate::progress::ProgressTracker;
use crate::sentinel::{SentinelClient, UploadStats};
use crate::stix::{
    create_file_hash_pattern, create_pattern, escape_pattern_value, tlp, ExternalReference,
    ObservableType, StixIndicator,
};

/// Main synchronization orchestrator
pub struct Syncer {
    /// Indicators skipped because their validity already ended
    expired_skipped: AtomicUsize,
    config: Config,
    misp_client: MispClient,
    sentinel_client: Option<SentinelClient>,
    progress: ProgressTracker,
}

impl Syncer {
    /// Create a new syncer with the given configuration
    pub fn new(config: Config) -> Result<Self> {
        Self::with_progress(config, true)
    }

    /// Create a new syncer with optional progress tracking
    pub fn with_progress(config: Config, show_progress: bool) -> Result<Self> {
        let misp_client = MispClient::new(&config.misp)?;

        let sentinel_client = if config.sync.dry_run {
            None
        } else {
            Some(SentinelClient::new(config.sentinel.clone())?)
        };

        Ok(Self {
            expired_skipped: AtomicUsize::new(0),
            config,
            misp_client,
            sentinel_client,
            progress: ProgressTracker::new(show_progress),
        })
    }

    /// Run the synchronization process
    pub async fn run(&mut self) -> Result<SyncResult> {
        if self.config.sync.stream_pages {
            return self.run_streaming().await;
        }

        let total_start = Instant::now();
        info!("Starting MISP to Sentinel synchronization");

        // Phase 1: Fetch events from MISP (with concurrent page fetching)
        let fetch_spinner = self.progress.create_spinner("Fetching events from MISP...");
        let fetch_start = Instant::now();
        let events = self
            .misp_client
            .fetch_events_concurrent(&self.config.misp, self.config.sync.concurrent_page_fetches)
            .await?;
        let fetch_duration = fetch_start.elapsed();
        fetch_spinner.finish_and_clear();

        self.progress.println(&format!(
            "✓ Fetched {} events from MISP in {:.2}s",
            events.len(),
            fetch_duration.as_secs_f64()
        ));
        info!(
            "Fetched {} events from MISP in {:.2}s",
            events.len(),
            fetch_duration.as_secs_f64()
        );

        // Phase 2: Convert to STIX indicators (parallel or sequential based on config)
        let convert_pb = self
            .progress
            .create_conversion_progress(events.len() as u64);
        let convert_start = Instant::now();
        let indicators = if self.config.sync.parallel_conversion {
            self.convert_events_to_indicators_parallel_with_progress(&events, &convert_pb)?
        } else {
            self.convert_events_to_indicators(&events)?
        };
        let convert_duration = convert_start.elapsed();
        convert_pb.finish_and_clear();

        // Raw MISP events are not needed after conversion: free them before the
        // (possibly long, rate-limited) upload phase.
        let events_count = events.len();
        drop(events);

        let conversion_rate = indicators.len() as f64 / convert_duration.as_secs_f64().max(0.001);
        self.progress.println(&format!(
            "✓ Converted to {} STIX indicators in {:.2}s ({:.0} ind/sec)",
            indicators.len(),
            convert_duration.as_secs_f64(),
            conversion_rate
        ));
        info!(
            "Converted to {} STIX indicators in {:.2}s ({:.0} indicators/sec)",
            indicators.len(),
            convert_duration.as_secs_f64(),
            conversion_rate
        );

        if self.config.sync.dry_run {
            let total_duration = total_start.elapsed();
            info!(
                "Dry run mode - skipping upload. Total time: {:.2}s",
                total_duration.as_secs_f64()
            );
            self.progress.print_dry_run_summary(
                events_count,
                indicators.len(),
                total_duration.as_secs_f64(),
            );

            // Print estimated upload time
            let num_batches =
                (indicators.len() as f64 / self.config.sync.batch_size as f64).ceil() as usize;
            let seconds_per_batch = 60.0 / self.config.sync.requests_per_minute as f64;
            let estimated_seconds =
                num_batches as f64 * seconds_per_batch / self.config.sync.concurrent_uploads as f64;
            let estimated_msg = format!(
                "  → Estimated upload time: {:.0}s ({} batches @ {:.2}s each, {} concurrent)",
                estimated_seconds,
                num_batches,
                seconds_per_batch,
                self.config.sync.concurrent_uploads
            );
            self.progress.println(&estimated_msg);
            info!("{}", estimated_msg);

            return Ok(SyncResult {
                events_processed: events_count,
                indicators_created: indicators.len(),
                upload_stats: None,
            });
        }

        // Phase 3: Upload to Sentinel (with concurrent batch uploads)
        let sentinel_client = self
            .sentinel_client
            .as_mut()
            .ok_or_else(|| Error::Config("Sentinel client not initialized".into()))?;

        // Calculate and show estimated time
        let num_batches =
            (indicators.len() as f64 / self.config.sync.batch_size as f64).ceil() as usize;
        let estimated_seconds = num_batches as f64
            * (60.0 / self.config.sync.requests_per_minute as f64)
            / self.config.sync.concurrent_uploads as f64;
        self.progress.println(&format!(
            "→ Starting upload: {} indicators in {} batches (~{:.0}s estimated)",
            indicators.len(),
            num_batches,
            estimated_seconds
        ));

        let upload_pb = self
            .progress
            .create_upload_progress(indicators.len() as u64);
        let batch_pb = self.progress.create_batch_progress(
            (indicators.len() as f64 / self.config.sync.batch_size as f64).ceil() as u64,
        );

        let upload_start = Instant::now();
        let upload_stats = sentinel_client
            .upload_indicators_concurrent_with_progress(
                indicators,
                self.config.sync.batch_size,
                self.config.sync.requests_per_minute,
                self.config.sync.concurrent_uploads,
                upload_pb.clone(),
                batch_pb.clone(),
            )
            .await?;
        let upload_duration = upload_start.elapsed();
        upload_pb.finish_and_clear();
        batch_pb.finish_and_clear();

        let total_duration = total_start.elapsed();
        info!(
            "Upload completed in {:.2}s. Total sync time: {:.2}s",
            upload_duration.as_secs_f64(),
            total_duration.as_secs_f64()
        );

        self.progress.print_summary(
            events_count,
            upload_stats.total_indicators,
            upload_stats.successful,
            upload_stats.failed,
            total_duration.as_secs_f64(),
        );

        Ok(SyncResult {
            events_processed: events_count,
            indicators_created: upload_stats.total_indicators,
            upload_stats: Some(upload_stats),
        })
    }

    /// Fetch, convert and upload one group of MISP pages at a time.
    ///
    /// Only the current group's events and indicators are in memory. Patterns
    /// already sent in this run are remembered as 64-bit hashes, so duplicates
    /// across pages are still skipped.
    ///
    /// A page that fails even after its retries does not stop the run: the
    /// other pages are processed, the failed ones are tried once more at the
    /// end, and if any still fail the run returns an error listing them.
    /// Indicator IDs are derived from MISP attribute UUIDs, so the next run
    /// fills the gap without creating duplicates.
    async fn run_streaming(&mut self) -> Result<SyncResult> {
        let total_start = Instant::now();
        info!("Starting MISP to Sentinel synchronization (streaming pages)");

        let group = self.config.sync.concurrent_page_fetches.max(1);
        let max_events = self.config.misp.max_events.map(|m| m as usize);
        let dry_run = self.config.sync.dry_run;

        let mut st = StreamState {
            seen: HashSet::new(),
            totals: UploadStats::default(),
            events_count: 0,
            indicators_count: 0,
            upload_pb: self.progress.create_upload_progress(0),
            batch_pb: self.progress.create_batch_progress(0),
            revoked: 0,
        };
        let mut failed_pages: Vec<u32> = Vec::new();
        let mut page = 1u32;

        loop {
            let fetched = self
                .misp_client
                .fetch_page_group(&self.config.misp, page, group)
                .await;
            page += group as u32;
            failed_pages.extend(&fetched.failed);

            let mut events = fetched.events;
            let mut more = fetched.more;
            if let Some(max) = max_events {
                if st.events_count + events.len() >= max {
                    events.truncate(max - st.events_count);
                    more = false;
                }
            }
            self.process_events(events, &mut st).await?;
            if !more {
                break;
            }
        }

        // Indicators whose source attribute is no longer an IDS indicator.
        let revoke_error = if self.config.sync.revoke_disabled_to_ids {
            self.revoke_disabled_to_ids(&mut st).await.err()
        } else {
            None
        };

        // Second chance for pages that failed during the main pass.
        let mut still_failed = Vec::new();
        for p in failed_pages {
            info!("Retrying failed MISP page {}", p);
            match self.misp_client.refetch_page(&self.config.misp, p).await {
                Ok(events) => self.process_events(events, &mut st).await?,
                Err(e) => {
                    error!("MISP page {} failed again: {}", p, e);
                    still_failed.push(p);
                }
            }
        }
        st.upload_pb.finish_and_clear();
        st.batch_pb.finish_and_clear();

        let expired = self.expired_skipped.load(Ordering::Relaxed);
        if expired > 0 {
            info!(
                "Skipped {} indicators whose validity already ended",
                expired
            );
        }
        if st.revoked > 0 {
            info!(
                "Revoked {} indicators whose to_ids was turned off",
                st.revoked
            );
        }

        let total_duration = total_start.elapsed();
        if dry_run {
            self.progress.print_dry_run_summary(
                st.events_count,
                st.indicators_count,
                total_duration.as_secs_f64(),
            );
        } else {
            info!("Total sync time: {:.2}s", total_duration.as_secs_f64());
            self.progress.print_summary(
                st.events_count,
                st.totals.total_indicators,
                st.totals.successful,
                st.totals.failed,
                total_duration.as_secs_f64(),
            );
        }

        if let Some(e) = revoke_error {
            return Err(e);
        }
        if !still_failed.is_empty() {
            return Err(Error::MispApi(format!(
                "{} MISP page(s) could not be fetched: {:?}. Everything else was uploaded; \
                 the next run will pick these up.",
                still_failed.len(),
                still_failed
            )));
        }

        Ok(SyncResult {
            events_processed: st.events_count,
            indicators_created: if dry_run {
                st.indicators_count
            } else {
                st.totals.total_indicators
            },
            upload_stats: if dry_run { None } else { Some(st.totals) },
        })
    }

    /// Upload revoked versions of the indicators of attributes whose to_ids is
    /// off in the events selected by the MISP filters. The indicator ID is derived
    /// from the attribute UUID, so the revoked object replaces the one uploaded
    /// while the attribute was still an IDS indicator.
    async fn revoke_disabled_to_ids(&mut self, st: &mut StreamState) -> Result<()> {
        let attrs = self
            .misp_client
            .fetch_disabled_to_ids(&self.config.misp)
            .await?;
        let now = Utc::now();
        let revocations: Vec<StixIndicator> = attrs
            .iter()
            .filter(|a| self.should_include_type(&a.attr_type))
            .filter_map(|a| self.revocation_indicator(a, now))
            .collect();
        info!(
            "Revoking {} indicators whose to_ids was turned off",
            revocations.len()
        );
        st.revoked += revocations.len();
        if revocations.is_empty() || self.config.sync.dry_run {
            return Ok(());
        }
        st.upload_pb.inc_length(revocations.len() as u64);
        let sentinel_client = self
            .sentinel_client
            .as_mut()
            .ok_or_else(|| Error::Config("Sentinel client not initialized".into()))?;
        let stats = sentinel_client
            .upload_indicators_concurrent_with_progress(
                revocations,
                self.config.sync.batch_size,
                self.config.sync.requests_per_minute,
                self.config.sync.concurrent_uploads,
                st.upload_pb.clone(),
                st.batch_pb.clone(),
            )
            .await?;
        if stats.failed > 0 {
            warn!("{} revocations were not accepted by Sentinel", stats.failed);
        }
        Ok(())
    }

    /// Revoked STIX object for an attribute, with the same ID as its indicator.
    fn revocation_indicator(
        &self,
        attr: &MispAttribute,
        now: chrono::DateTime<Utc>,
    ) -> Option<StixIndicator> {
        let pattern = self.create_pattern_for_attribute(attr)?;
        let valid_from = attribute_valid_from(attr, None, now);
        let mut indicator = StixIndicator::new_with_deterministic_id(
            &attr.uuid,
            pattern,
            "stix".to_string(),
            valid_from,
        );
        indicator.revoked = true;
        // valid_until must stay after valid_from
        indicator.valid_until = Some(now.max(valid_from + Duration::seconds(1)));
        Some(indicator)
    }

    /// Convert one batch of events, skip patterns already sent in this run, and
    /// upload the rest (unless dry run).
    async fn process_events(&mut self, events: Vec<MispEvent>, st: &mut StreamState) -> Result<()> {
        st.events_count += events.len();
        let hidden_pb = indicatif::ProgressBar::hidden();
        let converted = if self.config.sync.parallel_conversion {
            self.convert_events_to_indicators_parallel_with_progress(&events, &hidden_pb)?
        } else {
            self.convert_events_to_indicators(&events)?
        };
        drop(events);

        let indicators: Vec<StixIndicator> = converted
            .into_iter()
            .filter(|i| st.seen.insert(pattern_hash(&i.pattern)))
            .collect();
        st.indicators_count += indicators.len();

        if !indicators.is_empty() && !self.config.sync.dry_run {
            st.upload_pb.inc_length(indicators.len() as u64);
            st.batch_pb.inc_length(
                indicators
                    .len()
                    .div_ceil(self.config.sync.batch_size.max(1)) as u64,
            );
            let sentinel_client = self
                .sentinel_client
                .as_mut()
                .ok_or_else(|| Error::Config("Sentinel client not initialized".into()))?;
            let stats = sentinel_client
                .upload_indicators_concurrent_with_progress(
                    indicators,
                    self.config.sync.batch_size,
                    self.config.sync.requests_per_minute,
                    self.config.sync.concurrent_uploads,
                    st.upload_pb.clone(),
                    st.batch_pb.clone(),
                )
                .await?;
            st.totals.total_indicators += stats.total_indicators;
            st.totals.successful += stats.successful;
            st.totals.failed += stats.failed;
            st.totals.requests_made += stats.requests_made;
        }
        info!(
            "Processed {} events so far, {} unique indicators",
            st.events_count, st.indicators_count
        );
        Ok(())
    }

    /// Convert MISP events to STIX indicators (sequential)
    fn convert_events_to_indicators(&self, events: &[MispEvent]) -> Result<Vec<StixIndicator>> {
        let mut indicators = Vec::new();
        let mut seen_patterns: HashSet<String> = HashSet::new();

        for event in events {
            let event_indicators = self.convert_event(event, &mut seen_patterns)?;
            indicators.extend(event_indicators);
        }

        Ok(indicators)
    }

    /// Convert MISP events to STIX indicators with progress tracking
    fn convert_events_to_indicators_parallel_with_progress(
        &self,
        events: &[MispEvent],
        progress: &indicatif::ProgressBar,
    ) -> Result<Vec<StixIndicator>> {
        let counter = Arc::new(AtomicUsize::new(0));
        let total = events.len();

        // Process events in parallel and collect indicators
        let all_indicators: Vec<Vec<StixIndicator>> = events
            .par_iter()
            .filter_map(|event| {
                // Each thread converts its events
                let indicators = self.convert_event_for_parallel(event);

                // Update progress
                let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
                progress.set_position(count as u64);

                match indicators {
                    Ok(ind) if !ind.is_empty() => Some(ind),
                    Ok(_) => None,
                    Err(e) => {
                        warn!("Error converting event {}: {}", event.uuid, e);
                        None
                    }
                }
            })
            .collect();

        progress.set_position(total as u64);

        // Flatten and deduplicate (patterns may overlap between events)
        let mut final_indicators = Vec::with_capacity(all_indicators.iter().map(|v| v.len()).sum());
        let mut final_patterns: HashSet<String> = HashSet::new();

        for indicators in all_indicators {
            for indicator in indicators {
                if !final_patterns.contains(&indicator.pattern) {
                    final_patterns.insert(indicator.pattern.clone());
                    final_indicators.push(indicator);
                }
            }
        }

        Ok(final_indicators)
    }

    /// Convert a single event for parallel processing (no shared mutable state)
    fn convert_event_for_parallel(&self, event: &MispEvent) -> Result<Vec<StixIndicator>> {
        let mut indicators = Vec::new();
        let mut local_patterns: HashSet<String> = HashSet::new();

        // Get event-level metadata
        let event_tlp = event
            .get_tlp()
            .and_then(tlp::from_tag)
            .unwrap_or(tlp::WHITE);
        let event_threat_type = event.get_threat_type();
        let event_labels = event.get_labels(true);

        // Process all actionable attributes
        for attr in event.get_actionable_attributes() {
            if !self.should_include_type(&attr.attr_type) {
                continue;
            }

            let pattern = match self.create_pattern_for_attribute(attr) {
                Some(p) => p,
                None => continue,
            };

            // Local deduplication within event
            if local_patterns.contains(&pattern) {
                continue;
            }
            local_patterns.insert(pattern.clone());

            let indicator = self.create_indicator(
                event,
                attr,
                pattern,
                event_tlp,
                &event_threat_type,
                &event_labels,
            )?;

            if self.is_expired(&indicator) {
                continue;
            }
            if self.validate_indicator(&indicator).is_ok() {
                indicators.push(indicator);
            }
        }

        Ok(indicators)
    }

    /// Convert a single MISP event to STIX indicators
    fn convert_event(
        &self,
        event: &MispEvent,
        seen_patterns: &mut HashSet<String>,
    ) -> Result<Vec<StixIndicator>> {
        let mut indicators = Vec::new();

        // Get event-level metadata
        let event_tlp = event
            .get_tlp()
            .and_then(tlp::from_tag)
            .unwrap_or(tlp::WHITE);
        let event_threat_type = event.get_threat_type();
        let event_labels = event.get_labels(true); // Ignore local tags

        // Process all actionable attributes
        for attr in event.get_actionable_attributes() {
            // Apply include/exclude filters
            if !self.should_include_type(&attr.attr_type) {
                continue;
            }

            // Create STIX pattern
            let pattern = match self.create_pattern_for_attribute(attr) {
                Some(p) => p,
                None => {
                    debug!("Skipping unsupported attribute type: {}", attr.attr_type);
                    continue;
                }
            };

            // Deduplicate by pattern
            if seen_patterns.contains(&pattern) {
                debug!("Skipping duplicate pattern: {}", pattern);
                continue;
            }
            seen_patterns.insert(pattern.clone());

            // Create the indicator
            let indicator = self.create_indicator(
                event,
                attr,
                pattern,
                event_tlp,
                &event_threat_type,
                &event_labels,
            )?;

            if self.is_expired(&indicator) {
                continue;
            }
            // Validate the indicator
            if let Err(e) = self.validate_indicator(&indicator) {
                warn!("Skipping invalid indicator: {}", e);
                continue;
            }

            indicators.push(indicator);
        }

        Ok(indicators)
    }

    /// Create a STIX pattern for a MISP attribute
    fn create_pattern_for_attribute(&self, attr: &MispAttribute) -> Option<String> {
        match attr.attr_type.as_str() {
            // Network indicators - IP addresses
            "ip-src" | "ip-dst" => {
                if attr.value.contains(':') {
                    Some(create_pattern(ObservableType::IPv6Addr, &attr.value))
                } else {
                    Some(create_pattern(ObservableType::IPv4Addr, &attr.value))
                }
            }
            "ip-src|port" | "ip-dst|port" => {
                let ip = attr.value.split('|').next()?;
                if ip.contains(':') {
                    Some(create_pattern(ObservableType::IPv6Addr, ip))
                } else {
                    Some(create_pattern(ObservableType::IPv4Addr, ip))
                }
            }

            // Domain and hostname
            "domain" | "hostname" => {
                Some(create_pattern(ObservableType::DomainName, &attr.value))
            }
            "domain|ip" => {
                let domain = attr.value.split('|').next()?;
                Some(create_pattern(ObservableType::DomainName, domain))
            }
            "hostname|port" => {
                let hostname = attr.value.split('|').next()?;
                Some(create_pattern(ObservableType::DomainName, hostname))
            }

            // URL
            "url" => {
                Some(create_pattern(ObservableType::Url, &attr.value))
            }
            "uri" => {
                // URI is essentially a URL
                Some(create_pattern(ObservableType::Url, &attr.value))
            }

            // Autonomous System Number
            "AS" => {
                // STIX pattern for autonomous-system
                Some(format!("[autonomous-system:number = {}]", attr.value.trim_start_matches("AS")))
            }

            // MAC addresses
            "mac-address" | "mac-eui-64" => {
                // STIX pattern for mac-addr
                Some(format!("[mac-addr:value = '{}']", escape_pattern_value(&attr.value)))
            }

            // Email indicators
            "email-src" | "email-dst" => {
                Some(create_pattern(ObservableType::EmailAddr, &attr.value))
            }
            "email-subject" => {
                Some(format!("[email-message:subject = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-body" => {
                Some(format!("[email-message:body = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-header" => {
                Some(format!("[email-message:raw_email = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-reply-to" => {
                Some(format!("[email-message:additional_header_fields.Reply-To = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-x-mailer" => {
                Some(format!("[email-message:additional_header_fields.X-Mailer = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-message-id" => {
                Some(format!("[email-message:message_id = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-mime-boundary" => {
                Some(format!("[email-message:additional_header_fields.MIME-Boundary = '{}']", escape_pattern_value(&attr.value)))
            }
            "email-thread-index" => {
                Some(format!("[email-message:additional_header_fields.Thread-Index = '{}']", escape_pattern_value(&attr.value)))
            }

            // File name
            "filename" => {
                Some(format!("[file:name = '{}']", escape_pattern_value(&attr.value)))
            }

            // User agent
            "user-agent" => {
                Some(format!("[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{}']", escape_pattern_value(&attr.value)))
            }

            // JA3/JARM/HASSH fingerprints (network traffic extensions)
            "ja3-fingerprint-md5" => {
                Some(format!("[network-traffic:extensions.'ja3-ext'.ja3_hash = '{}']", escape_pattern_value(&attr.value)))
            }
            "jarm-fingerprint" => {
                Some(format!("[network-traffic:extensions.'jarm-ext'.jarm_hash = '{}']", escape_pattern_value(&attr.value)))
            }
            "hassh-md5" => {
                Some(format!("[network-traffic:extensions.'ssh-ext'.hassh = '{}']", escape_pattern_value(&attr.value)))
            }
            "hasshserver-md5" => {
                Some(format!("[network-traffic:extensions.'ssh-ext'.hassh_server = '{}']", escape_pattern_value(&attr.value)))
            }
            "community-id" => {
                // Community ID is a flow hash
                Some(format!("[network-traffic:extensions.'community-id-ext'.community_id = '{}']", escape_pattern_value(&attr.value)))
            }

            // Mutex
            "mutex" => {
                Some(format!("[mutex:name = '{}']", escape_pattern_value(&attr.value)))
            }

            // X.509 certificate fingerprints - convert to x509-certificate STIX object
            "x509-fingerprint-md5" => {
                Some(format!("[x509-certificate:hashes.MD5 = '{}']", escape_pattern_value(&attr.value)))
            }
            "x509-fingerprint-sha1" => {
                Some(format!("[x509-certificate:hashes.'SHA-1' = '{}']", escape_pattern_value(&attr.value)))
            }
            "x509-fingerprint-sha256" => {
                Some(format!("[x509-certificate:hashes.'SHA-256' = '{}']", escape_pattern_value(&attr.value)))
            }

            // Windows-specific indicators
            "windows-scheduled-task" => {
                Some(format!("[process:extensions.'windows-process-ext'.scheduled_task = '{}']", escape_pattern_value(&attr.value)))
            }
            "windows-service-name" => {
                Some(format!("[process:extensions.'windows-service-ext'.service_name = '{}']", escape_pattern_value(&attr.value)))
            }
            "windows-service-displayname" => {
                Some(format!("[process:extensions.'windows-service-ext'.display_name = '{}']", escape_pattern_value(&attr.value)))
            }

            // File hashes (all hash types handled by get_hash_type)
            _ if attr.get_hash_type().is_some() => {
                let hash_type = attr.get_hash_type()?;
                let hash_value = attr.get_hash_value();
                Some(create_file_hash_pattern(hash_type, hash_value))
            }

            // Registry keys
            "regkey" => {
                Some(create_pattern(ObservableType::WindowsRegistryKey, &attr.value))
            }
            "regkey|value" => {
                let key = attr.value.split('|').next()?;
                Some(create_pattern(ObservableType::WindowsRegistryKey, key))
            }

            _ => None,
        }
    }

    /// Create a STIX indicator from MISP attribute
    fn create_indicator(
        &self,
        event: &MispEvent,
        attr: &MispAttribute,
        pattern: String,
        tlp: &str,
        threat_type: &Option<String>,
        event_labels: &[String],
    ) -> Result<StixIndicator> {
        let now = Utc::now();
        let valid_from = indicator_valid_from(event, attr, now);
        let valid_until = expiry(
            valid_from,
            now,
            expiration_days(
                &pattern,
                &self.config.sync.type_expiration,
                self.config.sync.days_to_expire,
            ),
            &self.config.sync.days_to_expire_start,
        );

        // Build indicator with deterministic ID based on MISP attribute UUID
        // This ensures the same attribute always produces the same STIX indicator ID,
        // enabling proper deduplication in Sentinel (updates instead of duplicates)
        let mut indicator = StixIndicator::new_with_deterministic_id(
            &attr.uuid,
            pattern,
            "stix".to_string(),
            valid_from,
        )
        .with_valid_until(valid_until)
        .with_confidence(self.config.sync.default_confidence)
        .with_tlp(tlp);

        // Set name and description
        indicator.name = Some(format!("{} - {}", event.info, attr.attr_type));
        indicator.description = Some(format!(
            "MISP Event: {} (UUID: {}). Attribute type: {}",
            event.info, event.uuid, attr.attr_type
        ));

        // Add indicator types
        if let Some(ref tt) = threat_type {
            indicator.indicator_types.push(tt.clone());
        } else {
            indicator.indicator_types.push("unknown".to_string());
        }

        // Add labels from event and attribute
        let mut labels = event_labels.to_vec();
        for tag in &attr.tags {
            if !labels.contains(&tag.name) {
                labels.push(tag.name.clone());
            }
        }
        indicator.labels = labels;

        // Add external reference to MISP
        indicator.external_references.push(ExternalReference {
            source_name: "MISP".to_string(),
            description: Some(format!("MISP Event: {}", event.info)),
            url: Some(format!(
                "{}/events/view/{}",
                self.config.misp.url, event.uuid
            )),
            external_id: Some(event.uuid.clone()),
            hashes: Default::default(),
        });

        Ok(indicator)
    }

    /// Check if an attribute type should be included
    fn should_include_type(&self, attr_type: &str) -> bool {
        // If include list is specified, only include those
        if !self.config.sync.include_types.is_empty() {
            return self
                .config
                .sync
                .include_types
                .iter()
                .any(|t| t == attr_type);
        }

        // Otherwise, exclude from exclude list
        !self
            .config
            .sync
            .exclude_types
            .iter()
            .any(|t| t == attr_type)
    }

    /// True if the indicator's validity already ended (counted, logged at debug).
    fn is_expired(&self, indicator: &StixIndicator) -> bool {
        match indicator.valid_until {
            Some(until) if until <= Utc::now() => {
                self.expired_skipped.fetch_add(1, Ordering::Relaxed);
                debug!(
                    "Skipping expired indicator {} (valid_until {})",
                    indicator.pattern, until
                );
                true
            }
            _ => false,
        }
    }

    /// Validate an indicator before upload
    fn validate_indicator(&self, indicator: &StixIndicator) -> Result<()> {
        // Check required fields
        if indicator.pattern.is_empty() {
            return Err(Error::StixConversion("Pattern is empty".into()));
        }

        if indicator.pattern_type.is_empty() {
            return Err(Error::StixConversion("Pattern type is empty".into()));
        }

        // Check valid_until is in the future
        if let Some(valid_until) = indicator.valid_until {
            if valid_until <= Utc::now() {
                return Err(Error::StixConversion(format!(
                    "Indicator expired: valid_until {} is in the past",
                    valid_until
                )));
            }
        }

        Ok(())
    }
}

/// Result of a synchronization run
#[derive(Debug)]
pub struct SyncResult {
    pub events_processed: usize,
    pub indicators_created: usize,
    pub upload_stats: Option<UploadStats>,
}

impl SyncResult {
    /// Check if the sync was successful
    pub fn is_success(&self) -> bool {
        match &self.upload_stats {
            Some(stats) => stats.failed == 0,
            None => true, // Dry run is always "successful"
        }
    }

    /// Get a summary string
    pub fn summary(&self) -> String {
        match &self.upload_stats {
            Some(stats) => {
                format!(
                    "Processed {} events, created {} indicators. Upload: {} successful, {} failed ({} requests)",
                    self.events_processed,
                    self.indicators_created,
                    stats.successful,
                    stats.failed,
                    stats.requests_made
                )
            }
            None => {
                format!(
                    "Dry run: processed {} events, created {} indicators (not uploaded)",
                    self.events_processed, self.indicators_created
                )
            }
        }
    }
}

/// Running state of a streaming sync
struct StreamState {
    seen: HashSet<u64>,
    totals: UploadStats,
    events_count: usize,
    indicators_count: usize,
    upload_pb: indicatif::ProgressBar,
    batch_pb: indicatif::ProgressBar,
    revoked: usize,
}

/// 64-bit hash of a STIX pattern, for run-wide de-duplication without keeping
/// every pattern string in memory.
fn pattern_hash(pattern: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    pattern.hash(&mut h);
    h.finish()
}

/// When the IoC became valid: the attribute's first_seen, else its MISP
/// timestamp (last change), else the event timestamp, else `now`.
fn indicator_valid_from(
    event: &MispEvent,
    attr: &MispAttribute,
    now: chrono::DateTime<Utc>,
) -> chrono::DateTime<Utc> {
    attribute_valid_from(attr, Some(&event.timestamp), now)
}

/// valid_from from the attribute alone, with an optional event timestamp fallback.
fn attribute_valid_from(
    attr: &MispAttribute,
    event_timestamp: Option<&str>,
    now: chrono::DateTime<Utc>,
) -> chrono::DateTime<Utc> {
    let from_epoch = |s: &str| {
        s.trim()
            .parse::<i64>()
            .ok()
            .and_then(|secs| chrono::DateTime::<Utc>::from_timestamp(secs, 0))
    };
    attr.first_seen
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|| from_epoch(&attr.timestamp))
        .or_else(|| event_timestamp.and_then(from_epoch))
        .unwrap_or(now)
}

/// STIX object type a pattern starts with: "[ipv6-addr:value = '…']" gives
/// "ipv6-addr". This is the type of what is actually matched, whatever the
/// MISP attribute type was (ip-dst|port, domain|ip, filename|sha256, …).
fn pattern_object_type(pattern: &str) -> Option<&str> {
    let rest = pattern.trim_start().trim_start_matches(['[', '(', ' ']);
    let (object_type, _) = rest.split_once(':')?;
    let valid = !object_type.is_empty()
        && object_type
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    valid.then_some(object_type)
}

/// Lifetime in days: the `type_expiration` value for the pattern's STIX object
/// type, else `default_days`.
fn expiration_days(
    pattern: &str,
    type_expiration: &std::collections::HashMap<String, u32>,
    default_days: u32,
) -> u32 {
    pattern_object_type(pattern)
        .and_then(|t| type_expiration.get(t).copied())
        .unwrap_or(default_days)
}

/// End of validity: `days` after valid_from ("valid_from", the default) or
/// after now ("current_date").
fn expiry(
    valid_from: chrono::DateTime<Utc>,
    now: chrono::DateTime<Utc>,
    days: u32,
    start: &str,
) -> chrono::DateTime<Utc> {
    let base = if start.trim().eq_ignore_ascii_case("current_date") {
        now
    } else {
        valid_from
    };
    base + Duration::days(days as i64)
}

#[cfg(test)]
mod expiry_tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn per_type_days_follow_the_generated_pattern() {
        let map: std::collections::HashMap<String, u32> = [
            ("ipv4-addr", 180),
            ("ipv6-addr", 90),
            ("domain-name", 120),
            ("file", 365),
            ("network-traffic", 30),
            ("url", 365),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let cases = [
            // ip-dst|port keeps only the address
            ("[ipv4-addr:value = '1.2.3.4']", 180),
            // ip-dst with an IPv6 value
            ("[ipv6-addr:value = '2001:db8::1']", 90),
            // domain|ip, hostname|port
            ("[domain-name:value = 'evil.example']", 120),
            // filename|sha256 and plain hashes
            ("[file:hashes.'SHA-256' = 'ab12']", 365),
            ("[file:name = 'a.exe' AND file:hashes.MD5 = 'cd34']", 365),
            (
                "[network-traffic:extensions.'ja3-ext'.ja3_hash = 'ef56']",
                30,
            ),
            // a value containing another type's name does not matter
            ("[domain-name:value = 'curl.se']", 120),
            // no override for the type: default
            ("[mutex:name = 'm']", 50),
            ("not a pattern", 50),
        ];
        for (pattern, days) in cases {
            assert_eq!(expiration_days(pattern, &map, 50), days, "{pattern}");
        }
    }

    #[test]
    fn expiry_counts_from_valid_from_by_default() {
        let from = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let now = Utc.with_ymd_and_hms(2026, 3, 1, 0, 0, 0).unwrap();
        assert_eq!(
            expiry(from, now, 50, "valid_from"),
            from + Duration::days(50)
        );
        assert_eq!(
            expiry(from, now, 50, "current_date"),
            now + Duration::days(50)
        );
        assert_eq!(
            expiry(from, now, 50, "anything-else"),
            from + Duration::days(50)
        );
    }
}
