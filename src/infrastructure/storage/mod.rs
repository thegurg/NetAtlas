//! SQLite persistence.

mod migrations;

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::application::model::{
    DeviceHistoryEntry, DiscoveryMethod, ExistingDevice, ScanResult, ScanScope, SegmentRecord,
    SessionRecord, SessionStatus,
};
use crate::domain::{
    Confidence, DEFAULT_STALE_AFTER_MS, DeviceDetail, DeviceSessionSnapshot, DeviceSummary,
    DnsMeasurement, DnsQuery, DnsRecordType, DnsResponse, DnssecInfo, EvidenceRecord, Freshness,
    IdentifierKind, IdentifierRecord, IdentityLink, InferenceRecord, InferenceSnapshot,
    InferenceStatus, InferenceView, MacAddress, ObservationRecord, ResolverEndpoint, RouteHop,
    RouteProbeMethod, RouteRun, RouteSample, ServiceRecord, UnknownReason, ids::new_id,
    time::now_ms,
};
use crate::infrastructure::oui::{self, OuiEntry, OuiError, OuiParseResult, OuiSourceMeta};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("migration error: {0}")]
    Migration(#[from] migrations::MigrationError),
    #[error("OUI data error: {0}")]
    Oui(#[from] OuiError),
    #[error("invalid stored value: {0}")]
    InvalidValue(String),
}

/// Outcome of merging one imported record (a session bundle or a device).
#[derive(Debug, Clone, Default)]
pub struct MergeOutcome {
    /// True when the top-level record did not exist and was inserted.
    pub inserted: bool,
    /// Child records (snapshots/identifiers/...) added or merged in.
    pub merged: usize,
    /// Records already present with identical content.
    pub skipped_existing: usize,
    /// Differences that were reported but never overwritten.
    pub conflicts: Vec<MergeConflict>,
}

/// One difference found while merging imported records.
///
/// Conflicts are reported, never resolved silently: the stored value wins and
/// the caller decides what to do.
#[derive(Debug, Clone)]
pub struct MergeConflict {
    pub kind: &'static str,
    pub id: String,
    pub message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OuiSourceRow {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    pub source_url: Option<String>,
    pub content_sha256: String,
    pub imported_at_ms: i64,
    pub record_count: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OuiMatchRow {
    pub prefix_hex: String,
    pub prefix_bits: u8,
    pub organization: String,
    pub source_version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OuiImportReport {
    pub source_id: String,
    pub record_count: usize,
    pub skipped: usize,
    pub version: String,
    pub content_sha256: String,
}

#[derive(Debug, Clone)]
pub struct MonitorRunRow {
    pub id: String,
    pub kind: String,
    pub status: String,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub target: Option<String>,
    pub config_json: String,
    pub summary_json: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NetworkEventRow {
    pub id: String,
    pub run_id: Option<String>,
    pub kind: String,
    pub severity: String,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub message: String,
    pub details_json: String,
    pub observed_at_ms: i64,
}

pub struct Store {
    connection: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                StorageError::InvalidValue(format!(
                    "creating database directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let connection = Connection::open(path)?;
        let mut store = Self::from_connection(connection)?;
        store.ensure_embedded_oui()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let connection = Connection::open_in_memory()?;
        Self::from_connection(connection)
    }

    fn from_connection(mut connection: Connection) -> Result<Self, StorageError> {
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;
        migrations::migrate(&mut connection)?;
        let mut store = Self { connection };
        store.mark_stale_running_sessions_interrupted()?;
        Ok(store)
    }

    /// Mark scan sessions left in `running` state by a previous process as `interrupted`.
    /// Their observations remain valid; only the session lifecycle state is corrected.
    fn mark_stale_running_sessions_interrupted(&mut self) -> Result<(), StorageError> {
        let now = crate::domain::time::now_ms();
        self.connection.execute(
            "UPDATE scan_sessions
             SET status = 'interrupted', finished_at_ms = COALESCE(finished_at_ms, ?1)
             WHERE status = 'running'",
            params![now],
        )?;
        self.connection.execute(
            "UPDATE monitor_runs
             SET status = 'interrupted', finished_at_ms = COALESCE(finished_at_ms, ?1)
             WHERE status = 'running'",
            params![now],
        )?;
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64, StorageError> {
        Ok(self
            .connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    pub fn integrity_check(&self) -> Result<String, StorageError> {
        Ok(self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?)
    }

    pub fn backup_to(&self, destination: &Path) -> Result<(), StorageError> {
        self.connection
            .backup(
                rusqlite::MAIN_DB,
                destination,
                None::<fn(rusqlite::backup::Progress)>,
            )
            .map_err(StorageError::from)
    }

    pub fn ensure_embedded_oui(&mut self) -> Result<(), StorageError> {
        if self.oui_source()?.is_some() {
            return Ok(());
        }
        let parsed = oui::embedded_entries()?;
        let meta = oui::embedded_source_meta(parsed.entries.len());
        self.insert_oui_entries(&parsed.entries, &meta)?;
        Ok(())
    }

    pub fn import_oui_csv(
        &mut self,
        contents: &str,
        version: Option<&str>,
    ) -> Result<OuiImportReport, StorageError> {
        let parsed: OuiParseResult = oui::parse_csv(contents)?;
        let hash = sha256_hex(contents.as_bytes());
        let version = version.unwrap_or("user-import").to_string();
        let meta = OuiSourceMeta {
            name: "IEEE OUI registry (user import)".to_string(),
            version: version.clone(),
            source_url: "user-supplied file".to_string(),
            content_sha256: hash.clone(),
            record_count: parsed.entries.len(),
        };
        let source_id = self.insert_oui_entries(&parsed.entries, &meta)?;
        Ok(OuiImportReport {
            source_id,
            record_count: parsed.entries.len(),
            skipped: parsed.skipped,
            version,
            content_sha256: hash,
        })
    }

    fn insert_oui_entries(
        &mut self,
        entries: &[OuiEntry],
        meta: &OuiSourceMeta,
    ) -> Result<String, StorageError> {
        let transaction = self.connection.transaction()?;
        let source_id = new_id().to_string();
        transaction.execute(
            "INSERT INTO oui_sources
             (id, name, version, source_url, content_sha256, imported_at_ms, record_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                source_id,
                meta.name,
                meta.version,
                meta.source_url,
                meta.content_sha256,
                now_ms(),
                meta.record_count as i64
            ],
        )?;
        {
            let mut statement = transaction.prepare(
                "INSERT INTO oui_prefixes
                 (prefix_hex, prefix_bits, organization, source_id)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for entry in entries {
                statement.execute(params![
                    entry.prefix_hex,
                    entry.prefix_bits as i64,
                    entry.organization,
                    source_id
                ])?;
            }
        }
        transaction.commit()?;
        Ok(source_id)
    }

    pub fn oui_source(&self) -> Result<Option<OuiSourceRow>, StorageError> {
        self.connection
            .query_row(
                "SELECT id, name, version, source_url, content_sha256, imported_at_ms, record_count
                 FROM oui_sources ORDER BY imported_at_ms DESC, id DESC LIMIT 1",
                [],
                |row| {
                    Ok(OuiSourceRow {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        version: row.get(2)?,
                        source_url: row.get(3)?,
                        content_sha256: row.get(4)?,
                        imported_at_ms: row.get(5)?,
                        record_count: row.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn lookup_oui(&self, mac: MacAddress) -> Result<Option<OuiMatchRow>, StorageError> {
        if mac.is_locally_administered() {
            return Ok(None);
        }
        for bits in [36_u8, 28, 24] {
            let prefix = mac
                .prefix_hex(bits)
                .map_err(|error| StorageError::InvalidValue(error.to_string()))?;
            let found = self
                .connection
                .query_row(
                    "SELECT p.prefix_hex, p.prefix_bits, p.organization, s.version
                     FROM oui_prefixes p
                     JOIN oui_sources s ON s.id = p.source_id
                     WHERE p.prefix_bits = ?1 AND p.prefix_hex = ?2
                     ORDER BY s.imported_at_ms DESC, s.id DESC LIMIT 1",
                    params![bits as i64, prefix],
                    |row| {
                        Ok(OuiMatchRow {
                            prefix_hex: row.get(0)?,
                            prefix_bits: row.get::<_, i64>(1)? as u8,
                            organization: row.get(2)?,
                            source_version: row.get(3)?,
                        })
                    },
                )
                .optional()?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Load the prefixes from the most recent OUI source for in-memory lookup.
    pub fn oui_entries(&self) -> Result<Vec<OuiEntry>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT prefix_hex, prefix_bits, organization
             FROM oui_prefixes
             WHERE source_id = (SELECT id FROM oui_sources ORDER BY imported_at_ms DESC, id DESC LIMIT 1)",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(OuiEntry {
                prefix_hex: row.get(0)?,
                prefix_bits: row.get::<_, i64>(1)? as u8,
                organization: row.get(2)?,
            })
        })?;
        let mut unique: HashMap<(String, u8), OuiEntry> = HashMap::new();
        for row in rows {
            let entry = row?;
            unique.insert((entry.prefix_hex.clone(), entry.prefix_bits), entry);
        }
        let mut entries: Vec<OuiEntry> = unique.into_values().collect();
        entries.sort_by(|left, right| {
            right
                .prefix_bits
                .cmp(&left.prefix_bits)
                .then_with(|| left.prefix_hex.cmp(&right.prefix_hex))
        });
        Ok(entries)
    }

    pub fn load_existing_devices(
        &self,
        now_ms: i64,
        mac_window_ms: i64,
    ) -> Result<Vec<ExistingDevice>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT d.id, d.label, d.first_seen_ms, d.last_seen_ms,
                    i.kind, i.value, i.normalized, i.last_seen_ms
             FROM devices d
             LEFT JOIN device_identifiers i ON i.device_id = d.id
             WHERE d.merged_into IS NULL
             ORDER BY d.id",
        )?;
        let mut rows = statement.query([])?;
        let mut devices: HashMap<String, ExistingDevice> = HashMap::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let label: Option<String> = row.get(1)?;
            let first_seen_ms: i64 = row.get(2)?;
            let last_seen_ms: i64 = row.get(3)?;
            let entry = devices.entry(id.clone()).or_insert_with(|| ExistingDevice {
                id: Uuid::parse_str(&id).unwrap_or_default(),
                label,
                first_seen_ms,
                last_seen_ms,
                macs: Vec::new(),
                ips: Vec::new(),
                hostnames: Vec::new(),
                upnp_udns: Vec::new(),
                mdns_instances: Vec::new(),
                tls_certificates: Vec::new(),
            });

            let Some(kind) = row.get::<_, Option<String>>(4)? else {
                continue;
            };
            let Some(value) = row.get::<_, Option<String>>(5)? else {
                continue;
            };
            let Some(normalized) = row.get::<_, Option<String>>(6)? else {
                continue;
            };
            let Some(identifier_last_seen) = row.get::<_, Option<i64>>(7)? else {
                continue;
            };

            match kind.as_str() {
                "mac" => {
                    if identifier_last_seen >= now_ms - mac_window_ms
                        && let Ok(mac) = value.parse::<MacAddress>()
                    {
                        entry.macs.push((mac, identifier_last_seen));
                    }
                }
                "ip" => {
                    if let Ok(ip) = value.parse() {
                        entry.ips.push((ip, identifier_last_seen));
                    }
                }
                "hostname" | "dns_name" => {
                    entry.hostnames.push((normalized, identifier_last_seen));
                }
                "upnp_udn" => {
                    entry.upnp_udns.push((normalized, identifier_last_seen));
                }
                "mdns_instance" => {
                    entry
                        .mdns_instances
                        .push((normalized, identifier_last_seen));
                }
                "tls_certificate" => {
                    entry
                        .tls_certificates
                        .push((normalized, identifier_last_seen));
                }
                _ => {}
            }
        }
        Ok(devices.into_values().collect())
    }

    pub fn save_scan(&mut self, scan: &ScanResult) -> Result<(), StorageError> {
        let transaction = self.connection.transaction()?;
        Self::persist_context(&transaction, scan)?;
        Self::persist_session(&transaction, scan)?;

        for device in &scan.devices {
            transaction.execute(
                "INSERT INTO devices (id, label, first_seen_ms, last_seen_ms, merged_into)
                 VALUES (?1, ?2, ?3, ?4, NULL)
                 ON CONFLICT(id) DO UPDATE SET
                    label = COALESCE(excluded.label, devices.label),
                    last_seen_ms = MAX(devices.last_seen_ms, excluded.last_seen_ms)",
                params![
                    device.id.to_string(),
                    device.label,
                    device.first_seen_ms,
                    device.last_seen_ms
                ],
            )?;

            for identifier in &device.identifiers {
                Self::upsert_identifier(&transaction, identifier)?;
            }
        }

        for observation in &scan.observations {
            Self::insert_observation(&transaction, observation)?;
        }
        for service in &scan.services {
            Self::insert_service(&transaction, service)?;
        }
        for evidence in &scan.evidence {
            Self::insert_evidence(&transaction, evidence)?;
        }
        for inference in &scan.inferences {
            Self::insert_inference(&transaction, inference)?;
        }
        Self::insert_device_sessions(&transaction, scan)?;
        for link in &scan.identity_links {
            transaction.execute(
                "INSERT OR IGNORE INTO identity_links
                 (id, from_device_id, to_device_id, basis, confidence, status, rationale, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    link.id.to_string(),
                    link.from_device_id.to_string(),
                    link.to_device_id.to_string(),
                    link.basis,
                    link.confidence.as_str(),
                    link.status.as_str(),
                    link.rationale,
                    link.created_at_ms
                ],
            )?;
        }

        transaction.commit()?;
        Ok(())
    }

    fn persist_context(
        transaction: &Transaction<'_>,
        scan: &ScanResult,
    ) -> Result<(), StorageError> {
        let now = scan.started_at_ms;
        let mut interface_ids: HashMap<String, String> = HashMap::new();
        for interface in &scan.context.interfaces {
            let existing: Option<String> = transaction
                .query_row(
                    "SELECT id FROM interfaces WHERE name = ?1",
                    params![interface.name],
                    |row| row.get(0),
                )
                .optional()?;
            let interface_id = existing.unwrap_or_else(|| new_id().to_string());
            transaction.execute(
                "INSERT INTO interfaces
                 (id, name, index_no, mac, mtu, is_up, is_loopback, first_seen_ms, last_seen_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(name) DO UPDATE SET
                    index_no = excluded.index_no,
                    mac = excluded.mac,
                    mtu = excluded.mtu,
                    is_up = excluded.is_up,
                    is_loopback = excluded.is_loopback,
                    last_seen_ms = excluded.last_seen_ms",
                params![
                    interface_id,
                    interface.name,
                    interface.index as i64,
                    interface.mac.map(|mac| mac.to_string()),
                    interface.mtu.map(|mtu| mtu as i64),
                    interface.is_up as i64,
                    interface.is_loopback as i64,
                    now,
                    now
                ],
            )?;
            interface_ids.insert(interface.name.clone(), interface_id.clone());

            for address in &interface.addresses {
                let existing_address: Option<String> = transaction
                    .query_row(
                        "SELECT id FROM interface_addresses
                         WHERE interface_id = ?1 AND address = ?2 AND prefix_len = ?3",
                        params![
                            interface_id,
                            address.address.to_string(),
                            address.prefix_len as i64
                        ],
                        |row| row.get(0),
                    )
                    .optional()?;
                match existing_address {
                    Some(id) => {
                        transaction.execute(
                            "UPDATE interface_addresses SET last_seen_ms = ?1 WHERE id = ?2",
                            params![now, id],
                        )?;
                    }
                    None => {
                        transaction.execute(
                            "INSERT INTO interface_addresses
                             (id, interface_id, address, prefix_len, family, scope, first_seen_ms, last_seen_ms)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            params![
                                new_id().to_string(),
                                interface_id,
                                address.address.to_string(),
                                address.prefix_len as i64,
                                address.family as i64,
                                address.scope,
                                now,
                                now
                            ],
                        )?;
                    }
                }
            }
        }

        for segment in scan.context.segments() {
            let Some(interface_id) = interface_ids.get(&segment.interface) else {
                continue;
            };
            transaction.execute(
                "INSERT INTO network_segments
                 (id, interface_id, prefix, gateway, first_seen_ms, last_seen_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(interface_id, prefix) DO UPDATE SET
                    gateway = excluded.gateway,
                    last_seen_ms = excluded.last_seen_ms",
                params![
                    new_id().to_string(),
                    interface_id,
                    segment.prefix.to_string(),
                    segment.gateway.map(|gateway| gateway.to_string()),
                    now,
                    now
                ],
            )?;
        }

        Ok(())
    }

    fn persist_session(
        transaction: &Transaction<'_>,
        scan: &ScanResult,
    ) -> Result<(), StorageError> {
        let errors: Vec<_> = scan
            .provider_reports
            .iter()
            .filter_map(|report| report.error.clone())
            .collect();
        transaction.execute(
            "INSERT INTO scan_sessions
             (id, scope_json, methods_json, config_json, started_at_ms, finished_at_ms, status, errors_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                finished_at_ms = excluded.finished_at_ms,
                status = excluded.status,
                errors_json = excluded.errors_json",
            params![
                scan.session_id.to_string(),
                json_string(&scan.scope),
                json_string(&scan.config.methods),
                json_string(&scan.config),
                scan.started_at_ms,
                scan.finished_at_ms,
                scan.status.as_str(),
                json_string(&errors)
            ],
        )?;
        Ok(())
    }

    fn upsert_identifier(
        transaction: &Transaction<'_>,
        identifier: &IdentifierRecord,
    ) -> Result<(), StorageError> {
        let existing: Option<String> = transaction
            .query_row(
                "SELECT id FROM device_identifiers
                 WHERE device_id = ?1 AND kind = ?2 AND normalized = ?3
                 ORDER BY last_seen_ms DESC LIMIT 1",
                params![
                    identifier.device_id.to_string(),
                    identifier.kind.as_str(),
                    identifier.normalized
                ],
                |row| row.get(0),
            )
            .optional()?;

        match existing {
            Some(id) => {
                transaction.execute(
                    "UPDATE device_identifiers SET
                        value = ?1, source = ?2, last_seen_ms = ?3,
                        confidence = ?4, details_json = ?5
                     WHERE id = ?6",
                    params![
                        identifier.value,
                        identifier.source.as_str(),
                        identifier.last_seen_ms,
                        identifier.confidence.as_str(),
                        json_string(&identifier.details),
                        id
                    ],
                )?;
            }
            None => {
                transaction.execute(
                    "INSERT INTO device_identifiers
                     (id, device_id, kind, value, normalized, source,
                      first_seen_ms, last_seen_ms, confidence, details_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        identifier.id.to_string(),
                        identifier.device_id.to_string(),
                        identifier.kind.as_str(),
                        identifier.value,
                        identifier.normalized,
                        identifier.source.as_str(),
                        identifier.first_seen_ms,
                        identifier.last_seen_ms,
                        identifier.confidence.as_str(),
                        json_string(&identifier.details)
                    ],
                )?;
            }
        }
        Ok(())
    }

    fn insert_observation(
        transaction: &Transaction<'_>,
        observation: &ObservationRecord,
    ) -> Result<(), StorageError> {
        transaction.execute(
            "INSERT OR IGNORE INTO observations
             (id, session_id, subject_type, subject_id, kind, property,
              value_json, source, method, observed_at_ms, expires_at_ms, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                observation.id.to_string(),
                observation.session_id.map(|id| id.to_string()),
                observation.subject_type.as_str(),
                observation.subject_id,
                observation.kind.as_str(),
                observation.property,
                json_string(&observation.value),
                observation.source.as_str(),
                observation.method,
                observation.observed_at_ms,
                observation.expires_at_ms,
                json_string(&observation.details)
            ],
        )?;
        Ok(())
    }

    fn insert_service(
        transaction: &Transaction<'_>,
        service: &ServiceRecord,
    ) -> Result<(), StorageError> {
        let tls_json = service.tls.as_ref().map(json_string);
        transaction.execute(
            "INSERT OR IGNORE INTO services
             (id, device_id, ip, port, transport, protocol, product, version,
              banner, tls_json, source, observed_at_ms, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                service.id.to_string(),
                service.device_id.to_string(),
                service.ip.to_string(),
                service.port as i64,
                service.transport.as_str(),
                service.protocol,
                service.product,
                service.version,
                service.banner,
                tls_json,
                service.source.as_str(),
                service.observed_at_ms,
                json_string(&service.details)
            ],
        )?;
        Ok(())
    }

    fn insert_evidence(
        transaction: &Transaction<'_>,
        evidence: &EvidenceRecord,
    ) -> Result<(), StorageError> {
        transaction.execute(
            "INSERT OR IGNORE INTO evidence
             (id, observation_id, device_id, property, candidate_json, source,
              source_unit, confidence, rationale, observed_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                evidence.id.to_string(),
                evidence.observation_id.to_string(),
                evidence.device_id.to_string(),
                evidence.property.as_str(),
                json_string(&evidence.candidate),
                evidence.source.as_str(),
                evidence.source_unit,
                evidence.confidence.as_str(),
                evidence.rationale,
                evidence.observed_at_ms,
                evidence.expires_at_ms
            ],
        )?;
        Ok(())
    }

    fn insert_inference(
        transaction: &Transaction<'_>,
        inference: &InferenceRecord,
    ) -> Result<(), StorageError> {
        transaction.execute(
            "INSERT OR IGNORE INTO inferences
             (id, device_id, property, value_json, confidence, status,
              rationale, evidence_ids_json, unknown_reason, computed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                inference.id.to_string(),
                inference.device_id.to_string(),
                inference.property.as_str(),
                inference.value.as_ref().map(json_string),
                inference.confidence.as_str(),
                inference.status.as_str(),
                inference.rationale,
                json_string(&inference.evidence_ids),
                inference.unknown_reason.map(|reason| reason.as_str()),
                inference.computed_at_ms
            ],
        )?;
        Ok(())
    }

    fn insert_device_sessions(
        transaction: &Transaction<'_>,
        scan: &ScanResult,
    ) -> Result<(), StorageError> {
        for device in &scan.devices {
            let mut ips = Vec::new();
            let mut macs = Vec::new();
            let mut hostnames = Vec::new();
            let mut tls_certificates = Vec::new();
            for identifier in &device.identifiers {
                match identifier.kind {
                    IdentifierKind::Ip => ips.push(identifier.value.clone()),
                    IdentifierKind::Mac => macs.push(identifier.value.clone()),
                    IdentifierKind::Hostname | IdentifierKind::DnsName => {
                        hostnames.push(identifier.value.clone());
                    }
                    IdentifierKind::TlsCertificate => {
                        tls_certificates.push(identifier.value.clone());
                    }
                    _ => {}
                }
            }
            ips.sort();
            ips.dedup();
            macs.sort();
            macs.dedup();
            hostnames.sort();
            hostnames.dedup();
            tls_certificates.sort();
            tls_certificates.dedup();

            let mut inferences: Vec<InferenceSnapshot> = scan
                .inferences
                .iter()
                .filter(|inference| inference.device_id == device.id)
                .map(InferenceSnapshot::from)
                .collect();
            inferences.sort_by_key(|inference| inference.property.as_str());

            transaction.execute(
                "INSERT INTO device_sessions
                 (session_id, device_id, first_seen_ms, last_seen_ms,
                  ips_json, macs_json, hostnames_json, tls_certificates_json, inferences_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(session_id, device_id) DO UPDATE SET
                    first_seen_ms = excluded.first_seen_ms,
                    last_seen_ms = excluded.last_seen_ms,
                    ips_json = excluded.ips_json,
                    macs_json = excluded.macs_json,
                    hostnames_json = excluded.hostnames_json,
                    tls_certificates_json = excluded.tls_certificates_json,
                    inferences_json = excluded.inferences_json",
                params![
                    scan.session_id.to_string(),
                    device.id.to_string(),
                    device.first_seen_ms,
                    device.last_seen_ms,
                    json_string(&ips),
                    json_string(&macs),
                    json_string(&hostnames),
                    json_string(&tls_certificates),
                    json_string(&inferences),
                ],
            )?;
        }
        Ok(())
    }

    pub fn list_devices(&self, session: Option<Uuid>) -> Result<Vec<DeviceSummary>, StorageError> {
        self.list_devices_at(session, now_ms())
    }

    pub fn list_devices_at(
        &self,
        session: Option<Uuid>,
        now_ms: i64,
    ) -> Result<Vec<DeviceSummary>, StorageError> {
        let session_devices: Option<HashSet<String>> = match session {
            Some(session_id) => {
                let mut statement = self.connection.prepare(
                    "SELECT DISTINCT subject_id FROM observations
                     WHERE session_id = ?1 AND subject_type = 'device'",
                )?;
                let rows = statement.query_map(params![session_id.to_string()], |row| {
                    row.get::<_, String>(0)
                })?;
                let mut set = HashSet::new();
                for row in rows {
                    set.insert(row?);
                }
                Some(set)
            }
            None => None,
        };

        let mut statement = self.connection.prepare(
            "SELECT id FROM devices WHERE merged_into IS NULL ORDER BY last_seen_ms DESC",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut summaries = Vec::new();
        for row in rows {
            let id = row?;
            if let Some(filter) = &session_devices
                && !filter.contains(&id)
            {
                continue;
            }
            if let Some(summary) = self.load_summary(&id, now_ms)? {
                summaries.push(summary);
            }
        }

        summaries.sort_by(|left, right| {
            let left_ip = left
                .ips
                .first()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
            let right_ip = right
                .ips
                .first()
                .and_then(|ip| ip.parse::<std::net::IpAddr>().ok());
            left_ip
                .cmp(&right_ip)
                .then_with(|| right.last_seen_ms.cmp(&left.last_seen_ms))
        });
        Ok(summaries)
    }

    fn load_summary(
        &self,
        device_id: &str,
        now_ms: i64,
    ) -> Result<Option<DeviceSummary>, StorageError> {
        let device = self
            .connection
            .query_row(
                "SELECT id, label, first_seen_ms, last_seen_ms FROM devices WHERE id = ?1",
                params![device_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, label, first_seen_ms, last_seen_ms)) = device else {
            return Ok(None);
        };

        let mut identifiers = self.load_identifiers(device_id)?;
        identifiers.sort_by_key(|left| std::cmp::Reverse(left.last_seen_ms));

        let ips = identifiers
            .iter()
            .filter(|identifier| identifier.kind == IdentifierKind::Ip)
            .map(|identifier| identifier.value.clone())
            .collect();
        let macs = identifiers
            .iter()
            .filter(|identifier| identifier.kind == IdentifierKind::Mac)
            .map(|identifier| identifier.value.clone())
            .collect();
        let hostnames = identifiers
            .iter()
            .filter(|identifier| {
                matches!(
                    identifier.kind,
                    IdentifierKind::Hostname | IdentifierKind::DnsName
                )
            })
            .map(|identifier| identifier.value.clone())
            .collect();

        let mut manufacturer = default_inference_view("manufacturer");
        let mut category = default_inference_view("category");
        let mut os = default_inference_view("os");
        let mut model = default_inference_view("model");

        let mut statement = self.connection.prepare(
            "SELECT property, value_json, confidence, status, unknown_reason, rationale
             FROM inferences WHERE device_id = ?1 ORDER BY computed_at_ms DESC",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut seen = HashSet::new();
        for row in rows {
            let (property, value_json, confidence, status, unknown_reason, rationale) = row?;
            if !seen.insert(property.clone()) {
                continue;
            }
            let view = InferenceView {
                value: value_json
                    .as_deref()
                    .and_then(|value| serde_json::from_str::<Value>(value).ok()),
                confidence: confidence
                    .parse()
                    .map_err(|error: crate::domain::DomainError| {
                        StorageError::InvalidValue(error.to_string())
                    })?,
                status: status
                    .parse()
                    .map_err(|error: crate::domain::DomainError| {
                        StorageError::InvalidValue(error.to_string())
                    })?,
                unknown_reason: match unknown_reason {
                    Some(value) => {
                        Some(value.parse().map_err(|error: crate::domain::DomainError| {
                            StorageError::InvalidValue(error.to_string())
                        })?)
                    }
                    None => None,
                },
                rationale,
            };
            match property.as_str() {
                "manufacturer" => manufacturer = view,
                "category" => category = view,
                "os" => os = view,
                "model" => model = view,
                _ => {}
            }
        }

        let last_session_id: Option<String> = self
            .connection
            .query_row(
                "SELECT session_id FROM observations
                 WHERE subject_type = 'device' AND subject_id = ?1
                 ORDER BY observed_at_ms DESC LIMIT 1",
                params![device_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();

        Ok(Some(DeviceSummary {
            id: Uuid::parse_str(&id).unwrap_or_default(),
            label,
            ips,
            macs,
            hostnames,
            manufacturer,
            category,
            os,
            model,
            first_seen_ms,
            last_seen_ms,
            last_session_id: last_session_id.and_then(|value| Uuid::parse_str(&value).ok()),
            freshness: Freshness::new(last_seen_ms, now_ms, DEFAULT_STALE_AFTER_MS),
        }))
    }

    fn load_identifiers(&self, device_id: &str) -> Result<Vec<IdentifierRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT id, device_id, kind, value, normalized, source,
                    first_seen_ms, last_seen_ms, confidence, details_json
             FROM device_identifiers WHERE device_id = ?1 ORDER BY last_seen_ms DESC",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok(IdentifierRecord {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                device_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                kind: row.get::<_, String>(2)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                value: row.get(3)?,
                normalized: row.get(4)?,
                source: row.get::<_, String>(5)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                first_seen_ms: row.get(6)?,
                last_seen_ms: row.get(7)?,
                confidence: row.get::<_, String>(8)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                details: serde_json::from_str(&row.get::<_, String>(9)?).unwrap_or(Value::Null),
            })
        })?;
        let mut identifiers = Vec::new();
        for row in rows {
            identifiers.push(row?);
        }
        Ok(identifiers)
    }

    pub fn get_device(&self, id: Uuid) -> Result<Option<DeviceDetail>, StorageError> {
        let device_id = id.to_string();
        let Some(summary) = self.load_summary(&device_id, now_ms())? else {
            return Ok(None);
        };

        let identifiers = self.load_identifiers(&device_id)?;
        let evidence = self.load_evidence(&device_id)?;
        let observations = self.load_observations(&device_id)?;
        let inferences = self.load_inferences(&device_id)?;
        let links = self.load_links(&device_id)?;
        let services = self.load_services(&device_id)?;

        Ok(Some(DeviceDetail {
            summary,
            identifiers,
            evidence,
            observations,
            inferences,
            links,
            services,
        }))
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT s.id, s.scope_json, s.methods_json, s.started_at_ms, s.finished_at_ms,
                    s.status, s.errors_json,
                    (SELECT COUNT(*) FROM device_sessions ds WHERE ds.session_id = s.id)
             FROM scan_sessions s
             ORDER BY s.started_at_ms DESC, s.id DESC",
        )?;
        let mut rows = statement.query([])?;
        let mut sessions = Vec::new();
        while let Some(row) = rows.next()? {
            sessions.push(session_from_row(row, 0)?);
        }
        Ok(sessions)
    }

    pub fn latest_session(&self) -> Result<Option<SessionRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT s.id, s.scope_json, s.methods_json, s.started_at_ms, s.finished_at_ms,
                    s.status, s.errors_json,
                    (SELECT COUNT(*) FROM device_sessions ds WHERE ds.session_id = s.id)
             FROM scan_sessions s
             ORDER BY s.started_at_ms DESC, s.id DESC
             LIMIT 1",
        )?;
        let mut rows = statement.query([])?;
        match rows.next()? {
            Some(row) => Ok(Some(session_from_row(row, 0)?)),
            None => Ok(None),
        }
    }

    pub fn get_session(&self, id: Uuid) -> Result<Option<SessionRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT s.id, s.scope_json, s.methods_json, s.started_at_ms, s.finished_at_ms,
                    s.status, s.errors_json,
                    (SELECT COUNT(*) FROM device_sessions ds WHERE ds.session_id = s.id)
             FROM scan_sessions s
             WHERE s.id = ?1",
        )?;
        let mut rows = statement.query(params![id.to_string()])?;
        match rows.next()? {
            Some(row) => Ok(Some(session_from_row(row, 0)?)),
            None => Ok(None),
        }
    }

    pub fn load_session_snapshots(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<DeviceSessionSnapshot>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT session_id, device_id, first_seen_ms, last_seen_ms,
                    ips_json, macs_json, hostnames_json, tls_certificates_json,
                    inferences_json
             FROM device_sessions
             WHERE session_id = ?1
             ORDER BY device_id",
        )?;
        let mut rows = statement.query(params![session_id.to_string()])?;
        let mut snapshots = Vec::new();
        while let Some(row) = rows.next()? {
            snapshots.push(snapshot_from_row(row, 0)?);
        }
        Ok(snapshots)
    }

    pub fn load_device_history(
        &self,
        device_id: Uuid,
    ) -> Result<Vec<DeviceHistoryEntry>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT ds.session_id, ds.device_id, ds.first_seen_ms, ds.last_seen_ms,
                    ds.ips_json, ds.macs_json, ds.hostnames_json, ds.tls_certificates_json,
                    ds.inferences_json,
                    s.id, s.scope_json, s.methods_json, s.started_at_ms, s.finished_at_ms,
                    s.status, s.errors_json,
                    (SELECT COUNT(*) FROM device_sessions x WHERE x.session_id = s.id)
             FROM device_sessions ds
             JOIN scan_sessions s ON s.id = ds.session_id
             WHERE ds.device_id = ?1
             ORDER BY s.started_at_ms ASC, s.id ASC",
        )?;
        let mut rows = statement.query(params![device_id.to_string()])?;
        let mut history = Vec::new();
        while let Some(row) = rows.next()? {
            history.push(DeviceHistoryEntry {
                snapshot: snapshot_from_row(row, 0)?,
                session: session_from_row(row, 9)?,
            });
        }
        Ok(history)
    }

    pub fn list_segments(&self) -> Result<Vec<SegmentRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT ns.id, i.name, ns.prefix, ns.gateway, ns.first_seen_ms, ns.last_seen_ms
             FROM network_segments ns
             JOIN interfaces i ON i.id = ns.interface_id
             ORDER BY i.name, ns.prefix",
        )?;
        let mut rows = statement.query([])?;
        let mut segments = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let interface: String = row.get(1)?;
            let prefix: String = row.get(2)?;
            let gateway: Option<String> = row.get(3)?;
            segments.push(SegmentRecord {
                id: Uuid::parse_str(&id).unwrap_or_default(),
                interface,
                prefix: prefix
                    .parse::<ipnet::IpNet>()
                    .map(|prefix| prefix.trunc())
                    .map_err(|error| {
                        StorageError::InvalidValue(format!(
                            "invalid stored segment prefix {prefix:?}: {error}"
                        ))
                    })?,
                gateway: gateway
                    .map(|value| {
                        value.parse().map_err(|error| {
                            StorageError::InvalidValue(format!(
                                "invalid stored segment gateway {value:?}: {error}"
                            ))
                        })
                    })
                    .transpose()?,
                first_seen_ms: row.get(4)?,
                last_seen_ms: row.get(5)?,
            });
        }
        Ok(segments)
    }

    pub fn save_dns_measurements(
        &mut self,
        measurements: &[DnsMeasurement],
    ) -> Result<(), StorageError> {
        let transaction = self.connection.transaction()?;
        {
            let mut statement = transaction.prepare(
                "INSERT OR REPLACE INTO dns_measurements
                 (id, queried_at_ms, resolver_label, resolver_address, query_name, record_type,
                  transport, outcome, rcode, elapsed_ms, attempts, response_json, dnssec_json, error)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for measurement in measurements {
                statement.execute(params![
                    measurement.id.to_string(),
                    measurement.queried_at_ms,
                    measurement.resolver.label,
                    measurement.resolver.address.to_string(),
                    measurement.query.name,
                    measurement.query.record_type.as_str(),
                    measurement.transport.as_str(),
                    measurement.outcome.as_str(),
                    measurement.rcode().map(|code| i64::from(code.code())),
                    i64::try_from(measurement.elapsed_ms).unwrap_or(i64::MAX),
                    i64::from(measurement.attempts),
                    measurement.response.as_ref().map(json_string),
                    json_string(&measurement.dnssec),
                    measurement.error,
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn get_dns_measurement(&self, id: Uuid) -> Result<Option<DnsMeasurement>, StorageError> {
        self.connection
            .query_row(
                "SELECT id, queried_at_ms, resolver_label, resolver_address, query_name, record_type,
                        transport, outcome, rcode, elapsed_ms, attempts, response_json, dnssec_json, error
                 FROM dns_measurements WHERE id = ?1",
                params![id.to_string()],
                dns_measurement_from_row,
            )
            .optional()
            .map_err(StorageError::from)
    }

    pub fn list_dns_measurements(
        &self,
        name: Option<&str>,
        record_type: Option<DnsRecordType>,
        resolver: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DnsMeasurement>, StorageError> {
        let limit = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(1_000);
        let record_type = record_type.map(|value| value.as_str());
        let mut statement = self.connection.prepare(
            "SELECT id, queried_at_ms, resolver_label, resolver_address, query_name, record_type,
                    transport, outcome, rcode, elapsed_ms, attempts, response_json, dnssec_json, error
             FROM dns_measurements
             WHERE (?1 IS NULL OR query_name = ?1)
               AND (?2 IS NULL OR record_type = ?2)
               AND (?3 IS NULL OR resolver_label = ?3 OR resolver_address = ?3)
             ORDER BY queried_at_ms DESC, id DESC
             LIMIT ?4",
        )?;
        let rows = statement.query_map(params![name, record_type, resolver, limit], |row| {
            dns_measurement_from_row(row)
        })?;
        let mut measurements = Vec::new();
        for row in rows {
            measurements.push(row?);
        }
        Ok(measurements)
    }

    pub fn save_route_run(&mut self, run: &RouteRun) -> Result<(), StorageError> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT OR REPLACE INTO route_runs
             (id, target, target_ip, method, port, started_at_ms, finished_at_ms, max_hops,
              probes_per_hop, status, target_reached, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                run.id.to_string(),
                run.target,
                run.target_ip.to_string(),
                run.method.as_str(),
                run.port.map(i64::from),
                run.started_at_ms,
                run.finished_at_ms,
                i64::from(run.max_hops),
                i64::from(run.probes_per_hop),
                run.status.as_str(),
                if run.target_reached { 1_i64 } else { 0_i64 },
                run.error,
            ],
        )?;
        transaction.execute(
            "DELETE FROM route_hops WHERE run_id = ?1",
            params![run.id.to_string()],
        )?;
        {
            let mut statement = transaction.prepare(
                "INSERT INTO route_hops
                 (run_id, ttl, responder, hostname, samples_json, reply_count, timeout_count,
                  error_count, best_rtt_ms, avg_rtt_ms, loss_ratio)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for hop in &run.hops {
                statement.execute(params![
                    run.id.to_string(),
                    i64::from(hop.ttl),
                    hop.responder.map(|value| value.to_string()),
                    hop.hostname,
                    json_string(&hop.samples),
                    i64::try_from(hop.reply_count).unwrap_or(i64::MAX),
                    i64::try_from(hop.timeout_count).unwrap_or(i64::MAX),
                    i64::try_from(hop.error_count).unwrap_or(i64::MAX),
                    hop.best_rtt_ms,
                    hop.avg_rtt_ms,
                    hop.loss_ratio,
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn list_route_runs(
        &self,
        target_ip: Option<std::net::IpAddr>,
        method: Option<RouteProbeMethod>,
        limit: usize,
    ) -> Result<Vec<RouteRun>, StorageError> {
        let limit = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(1_000);
        let target_ip = target_ip.map(|value| value.to_string());
        let method = method.map(|value| value.as_str());
        let mut statement = self.connection.prepare(
            "SELECT id, target, target_ip, method, port, started_at_ms, finished_at_ms, max_hops,
                    probes_per_hop, status, target_reached, error
             FROM route_runs
             WHERE (?1 IS NULL OR target_ip = ?1)
               AND (?2 IS NULL OR method = ?2)
             ORDER BY started_at_ms DESC, id DESC
             LIMIT ?3",
        )?;
        let rows = statement.query_map(params![target_ip, method, limit], route_run_from_row)?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(self.load_route_hops(row?)?);
        }
        Ok(runs)
    }

    pub fn list_route_runs_for_compare(
        &self,
        target_ip: std::net::IpAddr,
        method: RouteProbeMethod,
        port: Option<u16>,
        limit: usize,
    ) -> Result<Vec<RouteRun>, StorageError> {
        let limit = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(1_000);
        let mut statement = self.connection.prepare(
            "SELECT id, target, target_ip, method, port, started_at_ms, finished_at_ms, max_hops,
                    probes_per_hop, status, target_reached, error
             FROM route_runs
             WHERE target_ip = ?1 AND method = ?2 AND ((?3 IS NULL AND port IS NULL) OR port = ?3)
             ORDER BY started_at_ms DESC, id DESC
             LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                target_ip.to_string(),
                method.as_str(),
                port.map(i64::from),
                limit
            ],
            route_run_from_row,
        )?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(self.load_route_hops(row?)?);
        }
        Ok(runs)
    }

    pub fn get_route_run(&self, id: uuid::Uuid) -> Result<Option<RouteRun>, StorageError> {
        let run = self
            .connection
            .query_row(
                "SELECT id, target, target_ip, method, port, started_at_ms, finished_at_ms, max_hops,
                        probes_per_hop, status, target_reached, error
                 FROM route_runs WHERE id = ?1",
                params![id.to_string()],
                route_run_from_row,
            )
            .optional()?;
        run.map(|run| self.load_route_hops(run)).transpose()
    }

    #[allow(clippy::too_many_arguments)] // Mirrors monitor_runs schema columns for a single INSERT.
    pub fn insert_monitor_run(
        &mut self,
        id: &str,
        kind: &str,
        status: &str,
        started_at_ms: i64,
        finished_at_ms: Option<i64>,
        target: Option<&str>,
        config_json: &str,
        summary_json: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT INTO monitor_runs
             (id, kind, status, started_at_ms, finished_at_ms, target, config_json, summary_json, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id, kind, status, started_at_ms, finished_at_ms, target, config_json, summary_json, error
            ],
        )?;
        Ok(())
    }

    pub fn update_monitor_run(
        &mut self,
        id: &str,
        status: &str,
        finished_at_ms: Option<i64>,
        summary_json: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "UPDATE monitor_runs
             SET status = ?2, finished_at_ms = ?3, summary_json = COALESCE(?4, summary_json), error = ?5
             WHERE id = ?1",
            params![id, status, finished_at_ms, summary_json, error],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)] // Mirrors network_events schema columns for a single INSERT.
    pub fn insert_network_event(
        &mut self,
        id: &str,
        run_id: Option<&str>,
        kind: &str,
        severity: &str,
        subject_type: Option<&str>,
        subject_id: Option<&str>,
        message: &str,
        details_json: &str,
        observed_at_ms: i64,
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT INTO network_events
             (id, run_id, kind, severity, subject_type, subject_id, message, details_json, observed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id, run_id, kind, severity, subject_type, subject_id, message, details_json, observed_at_ms
            ],
        )?;
        Ok(())
    }

    pub fn list_monitor_runs(
        &self,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MonitorRunRow>, StorageError> {
        let limit = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(1_000);
        let mut statement = self.connection.prepare(
            "SELECT id, kind, status, started_at_ms, finished_at_ms, target, config_json, summary_json, error
             FROM monitor_runs
             WHERE (?1 IS NULL OR kind = ?1)
             ORDER BY started_at_ms DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = statement.query_map(params![kind, limit], |row| {
            Ok(MonitorRunRow {
                id: row.get(0)?,
                kind: row.get(1)?,
                status: row.get(2)?,
                started_at_ms: row.get(3)?,
                finished_at_ms: row.get(4)?,
                target: row.get(5)?,
                config_json: row.get(6)?,
                summary_json: row.get(7)?,
                error: row.get(8)?,
            })
        })?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(row?);
        }
        Ok(runs)
    }

    pub fn list_network_events(
        &self,
        run_id: Option<&str>,
        severity: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NetworkEventRow>, StorageError> {
        let limit = i64::try_from(limit.clamp(1, 10_000)).unwrap_or(1_000);
        let mut statement = self.connection.prepare(
            "SELECT id, run_id, kind, severity, subject_type, subject_id, message, details_json, observed_at_ms
             FROM network_events
             WHERE (?1 IS NULL OR run_id = ?1)
               AND (?2 IS NULL OR severity = ?2)
             ORDER BY observed_at_ms DESC, id DESC
             LIMIT ?3",
        )?;
        let rows = statement.query_map(params![run_id, severity, limit], |row| {
            Ok(NetworkEventRow {
                id: row.get(0)?,
                run_id: row.get(1)?,
                kind: row.get(2)?,
                severity: row.get(3)?,
                subject_type: row.get(4)?,
                subject_id: row.get(5)?,
                message: row.get(6)?,
                details_json: row.get(7)?,
                observed_at_ms: row.get(8)?,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    fn load_route_hops(&self, mut run: RouteRun) -> Result<RouteRun, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT ttl, responder, hostname, samples_json, reply_count, timeout_count, error_count,
                    best_rtt_ms, avg_rtt_ms, loss_ratio
             FROM route_hops WHERE run_id = ?1 ORDER BY ttl ASC",
        )?;
        let rows = statement.query_map(params![run.id.to_string()], route_hop_from_row)?;
        let mut hops = Vec::new();
        for row in rows {
            hops.push(row?);
        }
        run.hops = hops;
        Ok(run)
    }

    fn load_evidence(&self, device_id: &str) -> Result<Vec<EvidenceRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT id, observation_id, device_id, property, candidate_json, source,
                    source_unit, confidence, rationale, observed_at_ms, expires_at_ms
             FROM evidence WHERE device_id = ?1 ORDER BY observed_at_ms DESC",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok(EvidenceRecord {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                observation_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                device_id: Uuid::parse_str(&row.get::<_, String>(2)?).unwrap_or_default(),
                property: row.get::<_, String>(3)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                candidate: serde_json::from_str(&row.get::<_, String>(4)?).unwrap_or(Value::Null),
                source: row.get::<_, String>(5)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                source_unit: row.get(6)?,
                confidence: row.get::<_, String>(7)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                rationale: row.get(8)?,
                observed_at_ms: row.get(9)?,
                expires_at_ms: row.get(10)?,
            })
        })?;
        let mut evidence = Vec::new();
        for row in rows {
            evidence.push(row?);
        }
        Ok(evidence)
    }

    fn load_observations(&self, device_id: &str) -> Result<Vec<ObservationRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT id, session_id, subject_type, subject_id, kind, property,
                    value_json, source, method, observed_at_ms, expires_at_ms, details_json
             FROM observations
             WHERE subject_type = 'device' AND subject_id = ?1
             ORDER BY observed_at_ms DESC LIMIT 500",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok(ObservationRecord {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                session_id: row
                    .get::<_, Option<String>>(1)?
                    .and_then(|value| Uuid::parse_str(&value).ok()),
                subject_type: row.get::<_, String>(2)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                subject_id: row.get(3)?,
                kind: row.get::<_, String>(4)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                property: row.get(5)?,
                value: serde_json::from_str(&row.get::<_, String>(6)?).unwrap_or(Value::Null),
                source: row.get::<_, String>(7)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                method: row.get(8)?,
                observed_at_ms: row.get(9)?,
                expires_at_ms: row.get(10)?,
                details: serde_json::from_str(&row.get::<_, String>(11)?).unwrap_or(Value::Null),
            })
        })?;
        let mut observations = Vec::new();
        for row in rows {
            observations.push(row?);
        }
        Ok(observations)
    }

    fn load_inferences(&self, device_id: &str) -> Result<Vec<InferenceRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT id, device_id, property, value_json, confidence, status,
                    rationale, evidence_ids_json, unknown_reason, computed_at_ms
             FROM inferences WHERE device_id = ?1 ORDER BY computed_at_ms DESC",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok(InferenceRecord {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                device_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                property: row.get::<_, String>(2)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                value: row
                    .get::<_, Option<String>>(3)?
                    .and_then(|value| serde_json::from_str::<Value>(&value).ok()),
                confidence: row.get::<_, String>(4)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                status: row.get::<_, String>(5)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                rationale: row.get(6)?,
                evidence_ids: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or_default(),
                unknown_reason: match row.get::<_, Option<String>>(8)? {
                    Some(value) => {
                        Some(value.parse().map_err(|error: crate::domain::DomainError| {
                            rusqlite::Error::InvalidParameterName(error.to_string())
                        })?)
                    }
                    None => None,
                },
                computed_at_ms: row.get(9)?,
            })
        })?;
        let mut inferences = Vec::new();
        for row in rows {
            inferences.push(row?);
        }
        Ok(inferences)
    }

    fn load_services(&self, device_id: &str) -> Result<Vec<ServiceRecord>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT id, device_id, ip, port, transport, protocol, product, version,
                    banner, tls_json, source, observed_at_ms, details_json
             FROM services WHERE device_id = ?1
             ORDER BY observed_at_ms DESC, port ASC",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok(ServiceRecord {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                device_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                ip: row.get::<_, String>(2)?.parse().map_err(
                    |error: std::net::AddrParseError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                port: row.get::<_, i64>(3)? as u16,
                transport: row.get::<_, String>(4)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                protocol: row.get(5)?,
                product: row.get(6)?,
                version: row.get(7)?,
                banner: row.get(8)?,
                tls: row
                    .get::<_, Option<String>>(9)?
                    .and_then(|value| serde_json::from_str(&value).ok()),
                source: row.get::<_, String>(10)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                observed_at_ms: row.get(11)?,
                details: serde_json::from_str(&row.get::<_, String>(12)?).unwrap_or(Value::Null),
            })
        })?;
        let mut services = Vec::new();
        for row in rows {
            services.push(row?);
        }
        Ok(services)
    }

    fn load_links(&self, device_id: &str) -> Result<Vec<IdentityLink>, StorageError> {
        let mut statement = self.connection.prepare(
            "SELECT id, from_device_id, to_device_id, basis, confidence, status,
                    rationale, created_at_ms
             FROM identity_links
             WHERE from_device_id = ?1 OR to_device_id = ?1
             ORDER BY created_at_ms DESC",
        )?;
        let rows = statement.query_map(params![device_id], |row| {
            Ok(IdentityLink {
                id: Uuid::parse_str(&row.get::<_, String>(0)?).unwrap_or_default(),
                from_device_id: Uuid::parse_str(&row.get::<_, String>(1)?).unwrap_or_default(),
                to_device_id: Uuid::parse_str(&row.get::<_, String>(2)?).unwrap_or_default(),
                basis: row.get(3)?,
                confidence: row.get::<_, String>(4)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                status: row.get::<_, String>(5)?.parse().map_err(
                    |error: crate::domain::DomainError| {
                        rusqlite::Error::InvalidParameterName(error.to_string())
                    },
                )?,
                rationale: row.get(6)?,
                created_at_ms: row.get(7)?,
            })
        })?;
        let mut links = Vec::new();
        for row in rows {
            links.push(row?);
        }
        Ok(links)
    }

    /// Merge an exported session and its device snapshots into storage.
    ///
    /// The session is matched by stable ID. An existing session with the same
    /// scope and discovery methods has missing snapshots merged in; differing
    /// content is reported as a conflict and never overwritten. With
    /// `dry_run`, the transaction is rolled back and nothing is written.
    pub fn import_session_bundle(
        &mut self,
        session: &SessionRecord,
        snapshots: &[DeviceSessionSnapshot],
        dry_run: bool,
    ) -> Result<MergeOutcome, StorageError> {
        let transaction = self.connection.transaction()?;
        let mut outcome = MergeOutcome::default();
        let session_id = session.id.to_string();
        let mut mergeable = true;

        let existing: Option<(String, String, i64)> = transaction
            .query_row(
                "SELECT scope_json, methods_json, started_at_ms
                 FROM scan_sessions WHERE id = ?1",
                params![session_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        match existing {
            None => {
                transaction.execute(
                    "INSERT INTO scan_sessions
                     (id, scope_json, methods_json, config_json, started_at_ms,
                      finished_at_ms, status, errors_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        session_id,
                        json_string(&session.scope),
                        json_string(&session.methods),
                        "{}",
                        session.started_at_ms,
                        session.finished_at_ms,
                        session.status.as_str(),
                        json_string(&session.errors)
                    ],
                )?;
                outcome.inserted = true;
            }
            Some((scope_json, methods_json, started_at_ms)) => {
                let existing_scope: Option<ScanScope> = serde_json::from_str(&scope_json).ok();
                let existing_methods: Vec<DiscoveryMethod> =
                    serde_json::from_str(&methods_json).unwrap_or_default();
                let same_scope = existing_scope.is_some_and(|scope| {
                    scope.interface == session.scope.interface
                        && scope.target == session.scope.target
                });
                if same_scope
                    && existing_methods == session.methods
                    && started_at_ms == session.started_at_ms
                {
                    outcome.skipped_existing += 1;
                } else {
                    mergeable = false;
                    outcome.conflicts.push(MergeConflict {
                        kind: "session",
                        id: session_id.clone(),
                        message: "session ID exists with different scope, methods, or start time"
                            .to_string(),
                    });
                }
            }
        }

        if mergeable {
            for snapshot in snapshots {
                let device_id = snapshot.device_id.to_string();
                transaction.execute(
                    "INSERT INTO devices (id, label, first_seen_ms, last_seen_ms, merged_into)
                     VALUES (?1, NULL, ?2, ?3, NULL)
                     ON CONFLICT(id) DO UPDATE SET
                        first_seen_ms = MIN(devices.first_seen_ms, excluded.first_seen_ms),
                        last_seen_ms = MAX(devices.last_seen_ms, excluded.last_seen_ms)",
                    params![device_id, snapshot.first_seen_ms, snapshot.last_seen_ms],
                )?;

                let ips_json = json_string(&snapshot.ips);
                let macs_json = json_string(&snapshot.macs);
                let hostnames_json = json_string(&snapshot.hostnames);
                let tls_certificates_json = json_string(&snapshot.tls_certificates);
                let inferences_json = json_string(&snapshot.inferences);

                let existing_snapshot: Option<(i64, i64, String, String, String, String, String)> =
                    transaction
                        .query_row(
                            "SELECT first_seen_ms, last_seen_ms, ips_json, macs_json,
                                    hostnames_json, tls_certificates_json, inferences_json
                             FROM device_sessions WHERE session_id = ?1 AND device_id = ?2",
                            params![session_id, device_id],
                            |row| {
                                Ok((
                                    row.get(0)?,
                                    row.get(1)?,
                                    row.get(2)?,
                                    row.get(3)?,
                                    row.get(4)?,
                                    row.get(5)?,
                                    row.get(6)?,
                                ))
                            },
                        )
                        .optional()?;

                match existing_snapshot {
                    None => {
                        transaction.execute(
                            "INSERT INTO device_sessions
                             (session_id, device_id, first_seen_ms, last_seen_ms,
                              ips_json, macs_json, hostnames_json, tls_certificates_json,
                              inferences_json)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            params![
                                session_id,
                                device_id,
                                snapshot.first_seen_ms,
                                snapshot.last_seen_ms,
                                ips_json,
                                macs_json,
                                hostnames_json,
                                tls_certificates_json,
                                inferences_json
                            ],
                        )?;
                        outcome.merged += 1;
                    }
                    Some((first, last, ips, macs, hostnames, tls_certificates, inferences)) => {
                        let equivalent = first == snapshot.first_seen_ms
                            && last == snapshot.last_seen_ms
                            && ips == ips_json
                            && macs == macs_json
                            && hostnames == hostnames_json
                            && tls_certificates == tls_certificates_json
                            && inferences == inferences_json;
                        if equivalent {
                            outcome.skipped_existing += 1;
                        } else {
                            outcome.conflicts.push(MergeConflict {
                                kind: "device_snapshot",
                                id: format!("{session_id}/{device_id}"),
                                message: "snapshot exists with different content".to_string(),
                            });
                        }
                    }
                }

                transaction.execute(
                    "INSERT OR IGNORE INTO device_provenance (device_id, source, recorded_at_ms)
                     VALUES (?1, ?2, ?3)",
                    params![device_id, "import", now_ms()],
                )?;
            }

            transaction.execute(
                "INSERT OR IGNORE INTO session_provenance (session_id, source, recorded_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![session_id, "import", now_ms()],
            )?;
        }

        if dry_run {
            transaction.rollback()?;
        } else {
            transaction.commit()?;
        }
        Ok(outcome)
    }

    /// Merge an exported device (summary + identity graph) into storage.
    ///
    /// Records keep their stable IDs. Identifiers are matched by
    /// `(device_id, kind, normalized)`; a differing value is reported as a
    /// conflict instead of being overwritten. With `dry_run`, the transaction
    /// is rolled back and nothing is written.
    pub fn import_device_bundle(
        &mut self,
        detail: &DeviceDetail,
        dry_run: bool,
    ) -> Result<MergeOutcome, StorageError> {
        let transaction = self.connection.transaction()?;
        let mut outcome = MergeOutcome::default();
        let summary = &detail.summary;
        let device_id = summary.id.to_string();

        let existing: Option<Option<String>> = transaction
            .query_row(
                "SELECT label FROM devices WHERE id = ?1",
                params![device_id],
                |row| row.get(0),
            )
            .optional()?;

        match existing {
            None => {
                transaction.execute(
                    "INSERT INTO devices (id, label, first_seen_ms, last_seen_ms, merged_into)
                     VALUES (?1, ?2, ?3, ?4, NULL)",
                    params![
                        device_id,
                        summary.label,
                        summary.first_seen_ms,
                        summary.last_seen_ms
                    ],
                )?;
                outcome.inserted = true;
            }
            Some(label) => {
                if label.is_some() && summary.label.is_some() && label != summary.label {
                    outcome.conflicts.push(MergeConflict {
                        kind: "device",
                        id: device_id.clone(),
                        message: format!(
                            "device label differs: stored {label:?}, imported {:?}",
                            summary.label
                        ),
                    });
                }
                transaction.execute(
                    "UPDATE devices SET
                        label = COALESCE(label, ?1),
                        first_seen_ms = MIN(first_seen_ms, ?2),
                        last_seen_ms = MAX(last_seen_ms, ?3)
                     WHERE id = ?4",
                    params![
                        summary.label,
                        summary.first_seen_ms,
                        summary.last_seen_ms,
                        device_id
                    ],
                )?;
            }
        }

        for identifier in &detail.identifiers {
            let existing_value: Option<String> = transaction
                .query_row(
                    "SELECT value FROM device_identifiers
                     WHERE device_id = ?1 AND kind = ?2 AND normalized = ?3
                     ORDER BY last_seen_ms DESC LIMIT 1",
                    params![device_id, identifier.kind.as_str(), identifier.normalized],
                    |row| row.get(0),
                )
                .optional()?;
            match existing_value {
                None => {
                    Self::upsert_identifier(&transaction, identifier)?;
                    outcome.merged += 1;
                }
                Some(value) if value == identifier.value => outcome.skipped_existing += 1,
                Some(value) => outcome.conflicts.push(MergeConflict {
                    kind: "identifier",
                    id: format!("{}:{}", identifier.kind.as_str(), identifier.normalized),
                    message: format!(
                        "identifier differs: stored {value:?}, imported {:?}",
                        identifier.value
                    ),
                }),
            }
        }

        // Order matters: evidence references observations.
        for observation in &detail.observations {
            let mut observation = observation.clone();
            if let Some(session_id) = observation.session_id {
                let session_exists: bool = transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM scan_sessions WHERE id = ?1)",
                    params![session_id.to_string()],
                    |row| row.get(0),
                )?;
                if !session_exists {
                    // Never fabricate a session row: keep the observation but drop
                    // the dangling link, and report it.
                    observation.session_id = None;
                    outcome.conflicts.push(MergeConflict {
                        kind: "observation",
                        id: observation.id.to_string(),
                        message: format!(
                            "referenced session {session_id} is not present; imported without session link"
                        ),
                    });
                }
            }
            Self::insert_observation(&transaction, &observation)?;
        }
        for service in &detail.services {
            Self::insert_service(&transaction, service)?;
        }
        for evidence in &detail.evidence {
            Self::insert_evidence(&transaction, evidence)?;
        }
        for inference in &detail.inferences {
            Self::insert_inference(&transaction, inference)?;
        }
        for link in &detail.links {
            transaction.execute(
                "INSERT OR IGNORE INTO identity_links
                 (id, from_device_id, to_device_id, basis, confidence, status, rationale, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    link.id.to_string(),
                    link.from_device_id.to_string(),
                    link.to_device_id.to_string(),
                    link.basis,
                    link.confidence.as_str(),
                    link.status.as_str(),
                    link.rationale,
                    link.created_at_ms
                ],
            )?;
        }

        transaction.execute(
            "INSERT OR IGNORE INTO device_provenance (device_id, source, recorded_at_ms)
             VALUES (?1, ?2, ?3)",
            params![device_id, "import", now_ms()],
        )?;

        if dry_run {
            transaction.rollback()?;
        } else {
            transaction.commit()?;
        }
        Ok(outcome)
    }

    /// Persist the outcome of an import run for later inspection.
    #[allow(clippy::too_many_arguments)]
    pub fn record_import_report(
        &mut self,
        id: Uuid,
        dry_run: bool,
        schema_version: u32,
        total_records: usize,
        imported_count: usize,
        conflict_count: usize,
        notes: &[String],
    ) -> Result<(), StorageError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO import_reports
             (id, ran_at_ms, dry_run, schema_version, total_records,
              imported_count, conflict_count, notes_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id.to_string(),
                now_ms(),
                i64::from(dry_run),
                schema_version,
                total_records as i64,
                imported_count as i64,
                conflict_count as i64,
                json_string(&notes)
            ],
        )?;
        Ok(())
    }
}

fn route_run_from_row(row: &rusqlite::Row<'_>) -> Result<RouteRun, rusqlite::Error> {
    let id: String = row.get(0)?;
    let target_ip: String = row.get(2)?;
    let method: String = row.get(3)?;
    let status: String = row.get(9)?;
    Ok(RouteRun {
        id: Uuid::parse_str(&id).unwrap_or_default(),
        target: row.get(1)?,
        target_ip: target_ip
            .parse()
            .map_err(|error: std::net::AddrParseError| {
                rusqlite::Error::InvalidParameterName(error.to_string())
            })?,
        method: method
            .parse()
            .map_err(|error: crate::domain::DomainError| {
                rusqlite::Error::InvalidParameterName(error.to_string())
            })?,
        port: row.get::<_, Option<i64>>(4)?.map(|value| value as u16),
        started_at_ms: row.get(5)?,
        finished_at_ms: row.get(6)?,
        max_hops: row.get::<_, i64>(7)? as u8,
        probes_per_hop: row.get::<_, i64>(8)? as u32,
        status: status
            .parse()
            .map_err(|error: crate::domain::DomainError| {
                rusqlite::Error::InvalidParameterName(error.to_string())
            })?,
        target_reached: row.get::<_, i64>(10)? != 0,
        hops: Vec::new(),
        error: row.get(11)?,
    })
}

fn route_hop_from_row(row: &rusqlite::Row<'_>) -> Result<RouteHop, rusqlite::Error> {
    let responder: Option<String> = row.get(1)?;
    let samples_json: String = row.get(3)?;
    let samples: Vec<RouteSample> = serde_json::from_str(&samples_json)
        .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
    Ok(RouteHop {
        ttl: row.get::<_, i64>(0)? as u8,
        responder: responder
            .map(|value| {
                value.parse().map_err(|error: std::net::AddrParseError| {
                    rusqlite::Error::InvalidParameterName(error.to_string())
                })
            })
            .transpose()?,
        hostname: row.get(2)?,
        samples,
        reply_count: row.get::<_, i64>(4)? as usize,
        timeout_count: row.get::<_, i64>(5)? as usize,
        error_count: row.get::<_, i64>(6)? as usize,
        best_rtt_ms: row.get(7)?,
        avg_rtt_ms: row.get(8)?,
        loss_ratio: row.get(9)?,
    })
}

fn session_from_row(row: &rusqlite::Row<'_>, offset: usize) -> Result<SessionRecord, StorageError> {
    let id: String = row.get(offset)?;
    let scope_json: String = row.get(offset + 1)?;
    let methods_json: String = row.get(offset + 2)?;
    let status_value: String = row.get(offset + 5)?;
    let errors_json: String = row.get(offset + 6)?;
    let device_count: i64 = row.get(offset + 7)?;

    Ok(SessionRecord {
        id: Uuid::parse_str(&id).unwrap_or_default(),
        scope: parse_json(&scope_json, "scan scope")?,
        methods: parse_json(&methods_json, "scan methods")?,
        started_at_ms: row.get(offset + 3)?,
        finished_at_ms: row.get(offset + 4)?,
        status: SessionStatus::from_db(&status_value).ok_or_else(|| {
            StorageError::InvalidValue(format!("invalid stored session status {status_value:?}"))
        })?,
        errors: parse_json(&errors_json, "scan errors")?,
        device_count: device_count.max(0) as usize,
    })
}

fn snapshot_from_row(
    row: &rusqlite::Row<'_>,
    offset: usize,
) -> Result<DeviceSessionSnapshot, StorageError> {
    let session_id: String = row.get(offset)?;
    let device_id: String = row.get(offset + 1)?;
    let ips_json: String = row.get(offset + 4)?;
    let macs_json: String = row.get(offset + 5)?;
    let hostnames_json: String = row.get(offset + 6)?;
    let tls_certificates_json: String = row.get(offset + 7)?;
    let inferences_json: String = row.get(offset + 8)?;

    Ok(DeviceSessionSnapshot {
        session_id: Uuid::parse_str(&session_id).unwrap_or_default(),
        device_id: Uuid::parse_str(&device_id).unwrap_or_default(),
        first_seen_ms: row.get(offset + 2)?,
        last_seen_ms: row.get(offset + 3)?,
        ips: parse_json(&ips_json, "snapshot addresses")?,
        macs: parse_json(&macs_json, "snapshot MAC addresses")?,
        hostnames: parse_json(&hostnames_json, "snapshot hostnames")?,
        tls_certificates: parse_json(&tls_certificates_json, "snapshot TLS certificates")?,
        inferences: parse_json(&inferences_json, "snapshot inferences")?,
    })
}

fn dns_measurement_from_row(row: &rusqlite::Row<'_>) -> Result<DnsMeasurement, rusqlite::Error> {
    let id: String = row.get(0)?;
    let resolver_address: String = row.get(3)?;
    let record_type: String = row.get(5)?;
    let transport: String = row.get(6)?;
    let outcome: String = row.get(7)?;
    let stored_rcode: Option<i64> = row.get(8)?;
    let response_json: Option<String> = row.get(11)?;
    let dnssec_json: String = row.get(12)?;

    let response = response_json
        .map(|value| {
            serde_json::from_str::<DnsResponse>(&value)
                .map_err(|error| invalid_parameter(error.to_string()))
        })
        .transpose()?;
    match (&response, stored_rcode) {
        (Some(response), Some(stored)) if i64::from(response.rcode.code()) != stored => {
            return Err(invalid_parameter(format!(
                "stored DNS rcode {stored} does not match the response JSON"
            )));
        }
        (None, Some(_)) => {
            return Err(invalid_parameter(
                "stored DNS rcode exists without a response JSON".to_string(),
            ));
        }
        (Some(_), None) => {
            return Err(invalid_parameter(
                "stored DNS response exists without an rcode".to_string(),
            ));
        }
        _ => {}
    }

    Ok(DnsMeasurement {
        id: Uuid::parse_str(&id).unwrap_or_default(),
        queried_at_ms: row.get(1)?,
        resolver: ResolverEndpoint {
            label: row.get(2)?,
            address: resolver_address.parse().map_err(invalid_parameter)?,
        },
        query: DnsQuery {
            name: row.get(4)?,
            record_type: record_type.parse().map_err(invalid_parameter)?,
        },
        transport: transport.parse().map_err(invalid_parameter)?,
        outcome: outcome.parse().map_err(invalid_parameter)?,
        elapsed_ms: u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
        attempts: u32::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
        response,
        dnssec: serde_json::from_str::<DnssecInfo>(&dnssec_json)
            .map_err(|error| invalid_parameter(error.to_string()))?,
        error: row.get(13)?,
    })
}

fn invalid_parameter(error: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(error.to_string())
}

fn parse_json<T: serde::de::DeserializeOwned>(value: &str, label: &str) -> Result<T, StorageError> {
    serde_json::from_str(value)
        .map_err(|error| StorageError::InvalidValue(format!("invalid stored {label}: {error}")))
}

fn default_inference_view(property: &str) -> InferenceView {
    InferenceView {
        value: None,
        confidence: Confidence::Unknown,
        status: InferenceStatus::Unknown,
        unknown_reason: Some(UnknownReason::NoEvidence),
        rationale: format!("No inference recorded for {property}."),
    }
}

fn json_string<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::Store;
    use crate::application::identify;
    use crate::application::identity;
    use crate::application::model::{
        DiscoveryMethod, ScanConfig, ScanResult, ScanScope, SessionStatus,
    };
    use crate::domain::{
        Confidence, DnsFlags, DnsMeasurement, DnsOutcome, DnsQuery, DnsRecord, DnsRecordType,
        DnsRecordValue, DnsResponse, DnsResponseCode, DnssecInfo, HostObservation, HostProbe,
        IdentifierKind, IdentifierRecord, InferenceStatus, NetworkContext, ResolverEndpoint,
        ServiceRecord, Source, TlsObservation, Transport, ids::new_id,
    };

    fn sample_scan() -> ScanResult {
        let now = 1_000_000_i64;
        let session_id = new_id();
        let ip: IpAddr = "192.168.1.10".parse().unwrap();
        let mac = "00:11:22:33:44:55".parse().unwrap();
        let probe = HostProbe::neighbor(ip, Some(mac), Some("reachable".into()), Some("eth0"), now);
        let host = HostObservation {
            ip,
            interface: Some("eth0".into()),
            segment: None,
            mac: Some(mac),
            neighbor_state: Some("reachable".into()),
            icmp_rtt_ms: None,
            tcp: Vec::new(),
            hostname: None,
            first_seen_ms: now,
            last_seen_ms: now,
            sources: vec![Source::NeighborTable],
            probes: vec![probe],
        };
        let resolved = identity::resolve(
            std::slice::from_ref(&host),
            &[],
            now,
            identity::DEFAULT_MAC_WINDOW_MS,
        );
        let identification = identify::identify(
            session_id,
            &resolved.devices,
            &[],
            "test",
            &identify::ProviderAvailability::default(),
            now,
        );
        ScanResult {
            session_id,
            started_at_ms: now,
            finished_at_ms: now,
            status: SessionStatus::Completed,
            scope: ScanScope {
                interface: Some("eth0".into()),
                target: Some("192.168.1.0/24".into()),
                candidate_count: 254,
                discovered_count: 1,
            },
            config: ScanConfig {
                timeout_ms: 1_000,
                dns_timeout_ms: 1_500,
                mdns_window_ms: 3_000,
                concurrency: 4,
                max_hosts: 1_024,
                service_ports: vec![22, 80],
                http_tls_ports: vec![80, 443],
                methods: vec![DiscoveryMethod::Neighbor],
            },
            context: NetworkContext {
                interfaces: Vec::new(),
                routes: Vec::new(),
                neighbors: Vec::new(),
                default_interface: None,
                default_gateway: None,
                warnings: Vec::new(),
                captured_at_ms: now,
            },
            hosts: vec![host],
            devices: resolved.devices,
            services: Vec::new(),
            observations: identification.observations,
            evidence: identification.evidence,
            inferences: identification.inferences,
            identity_links: resolved.links,
            provider_reports: Vec::new(),
        }
    }

    #[test]
    fn saves_and_loads_a_scan_round_trip() {
        let mut store = Store::open_in_memory().unwrap();
        let scan = sample_scan();
        let device_id = scan.devices[0].id;
        store.save_scan(&scan).unwrap();

        assert_eq!(store.schema_version().unwrap(), 7);

        let devices = store.list_devices(None).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, device_id);
        assert!(devices[0].ips.contains(&"192.168.1.10".to_string()));
        assert!(devices[0].macs.contains(&"00:11:22:33:44:55".to_string()));
        assert_eq!(devices[0].manufacturer.status, InferenceStatus::Unknown);

        let detail = store.get_device(device_id).unwrap().unwrap();
        assert_eq!(detail.identifiers.len(), 2);
        assert!(
            detail
                .identifiers
                .iter()
                .any(|identifier| identifier.kind == IdentifierKind::Ip)
        );
        assert!(
            detail
                .identifiers
                .iter()
                .any(|identifier| identifier.kind == IdentifierKind::Mac)
        );
        assert_eq!(detail.inferences.len(), 4);
        assert!(!detail.observations.is_empty());
        assert_eq!(detail.summary.last_session_id, Some(scan.session_id));
    }

    #[test]
    fn inventory_snapshots_round_trip() {
        let mut store = Store::open_in_memory().unwrap();
        let mut scan = sample_scan();
        let device_id = scan.devices[0].id;
        let certificate = "cd".repeat(32);
        scan.devices[0].identifiers.push(IdentifierRecord {
            id: new_id(),
            device_id,
            kind: IdentifierKind::TlsCertificate,
            value: certificate.clone(),
            normalized: certificate.clone(),
            source: Source::Tls,
            first_seen_ms: 1_000,
            last_seen_ms: 1_000,
            confidence: Confidence::Low,
            details: serde_json::json!({}),
        });
        store.save_scan(&scan).unwrap();

        let snapshots = store.load_session_snapshots(scan.session_id).unwrap();
        assert_eq!(snapshots.len(), 1);
        let snapshot = &snapshots[0];
        assert_eq!(snapshot.device_id, device_id);
        assert!(snapshot.ips.contains(&"192.168.1.10".to_string()));
        assert!(snapshot.macs.contains(&"00:11:22:33:44:55".to_string()));
        assert!(snapshot.tls_certificates.contains(&certificate));
        assert_eq!(snapshot.inferences.len(), 4);

        let sessions = store.list_sessions().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, scan.session_id);
        assert_eq!(sessions[0].device_count, 1);
        assert_eq!(store.latest_session().unwrap().unwrap().id, scan.session_id);

        let history = store.load_device_history(device_id).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].session.id, scan.session_id);
        assert!(history[0].snapshot.tls_certificates.contains(&certificate));
    }

    #[test]
    fn services_round_trip() {
        let mut store = Store::open_in_memory().unwrap();
        let mut scan = sample_scan();
        let device_id = scan.devices[0].id;
        scan.services.push(ServiceRecord {
            id: new_id(),
            device_id,
            ip: "192.168.1.10".parse().unwrap(),
            port: 22,
            transport: Transport::Tcp,
            protocol: Some("ssh".to_string()),
            product: Some("OpenSSH".to_string()),
            version: Some("9.6".to_string()),
            banner: Some("SSH-2.0-OpenSSH_9.6".to_string()),
            tls: None,
            source: Source::ServiceBanner,
            observed_at_ms: 1_000,
            details: serde_json::json!({ "os_hint": "Ubuntu" }),
        });
        let sha256 = "ab".repeat(32);
        scan.services.push(ServiceRecord {
            id: new_id(),
            device_id,
            ip: "192.168.1.10".parse().unwrap(),
            port: 443,
            transport: Transport::Tcp,
            protocol: Some("tls".to_string()),
            product: Some("Example Devices".to_string()),
            version: None,
            banner: Some("CN=device.example, O=Example Devices".to_string()),
            tls: Some(TlsObservation {
                port: 443,
                version: Some("TLSv1.3".to_string()),
                alpn: Some("http/1.1".to_string()),
                subject: Some("CN=device.example, O=Example Devices".to_string()),
                issuer: Some("CN=device.example".to_string()),
                subject_organization: Some("Example Devices".to_string()),
                dns_names: vec!["device.example".to_string()],
                not_before_ms: Some(1_000),
                not_after_ms: Some(2_000),
                sha256_fingerprint: Some(sha256.clone()),
                self_signed: Some(true),
                source_unit: "tls:192.168.1.10:443".to_string(),
            }),
            source: Source::Tls,
            observed_at_ms: 1_000,
            details: serde_json::json!({ "self_signed": true }),
        });
        store.save_scan(&scan).unwrap();

        let detail = store.get_device(device_id).unwrap().unwrap();
        assert_eq!(detail.services.len(), 2);
        let service = detail
            .services
            .iter()
            .find(|service| service.port == 22)
            .unwrap();
        assert_eq!(service.transport, Transport::Tcp);
        assert_eq!(service.protocol.as_deref(), Some("ssh"));
        assert_eq!(service.product.as_deref(), Some("OpenSSH"));
        assert_eq!(service.source, Source::ServiceBanner);
        assert_eq!(service.details["os_hint"], "Ubuntu");
        assert!(service.tls.is_none());

        let tls_service = detail
            .services
            .iter()
            .find(|service| service.port == 443)
            .unwrap();
        let tls = tls_service.tls.as_ref().unwrap();
        assert_eq!(tls.sha256_fingerprint.as_deref(), Some(sha256.as_str()));
        assert_eq!(tls.subject_organization.as_deref(), Some("Example Devices"));
        assert_eq!(tls.self_signed, Some(true));
    }

    #[test]
    fn strong_identifiers_are_loaded_for_linking() {
        let mut store = Store::open_in_memory().unwrap();
        let mut scan = sample_scan();
        let device = &mut scan.devices[0];
        let device_id = device.id;
        device.identifiers.push(IdentifierRecord {
            id: new_id(),
            device_id,
            kind: IdentifierKind::UpnpUdn,
            value: "uuid:1234".to_string(),
            normalized: "1234".to_string(),
            source: Source::Ssdp,
            first_seen_ms: 1_000,
            last_seen_ms: 1_000,
            confidence: Confidence::High,
            details: serde_json::json!({}),
        });
        device.identifiers.push(IdentifierRecord {
            id: new_id(),
            device_id,
            kind: IdentifierKind::MdnsInstance,
            value: "Living Room._airplay._tcp.local.".to_string(),
            normalized: "living room._airplay._tcp.local.".to_string(),
            source: Source::Mdns,
            first_seen_ms: 1_000,
            last_seen_ms: 1_000,
            confidence: Confidence::Medium,
            details: serde_json::json!({}),
        });
        let certificate = "ab".repeat(32);
        device.identifiers.push(IdentifierRecord {
            id: new_id(),
            device_id,
            kind: IdentifierKind::TlsCertificate,
            value: certificate.clone(),
            normalized: certificate.clone(),
            source: Source::Tls,
            first_seen_ms: 1_000,
            last_seen_ms: 1_000,
            confidence: Confidence::Medium,
            details: serde_json::json!({ "merge_eligible": true }),
        });
        store.save_scan(&scan).unwrap();

        let existing = store
            .load_existing_devices(1_000, identity::DEFAULT_MAC_WINDOW_MS)
            .unwrap();
        let loaded = existing
            .iter()
            .find(|device| device.id == device_id)
            .unwrap();
        assert!(loaded.upnp_udns.iter().any(|(value, _)| value == "1234"));
        assert!(
            loaded
                .mdns_instances
                .iter()
                .any(|(value, _)| value == "living room._airplay._tcp.local.")
        );
        assert!(
            loaded
                .tls_certificates
                .iter()
                .any(|(value, _)| value == &certificate)
        );
    }

    #[test]
    fn imports_oui_csv_and_uses_longest_prefix() {
        let mut store = Store::open_in_memory().unwrap();
        let fixture = "Registry,Assignment,Organization Name\nMA-L,001122,Example Networks\nMA-S,001122334,Example Sensors\n";
        let report = store.import_oui_csv(fixture, Some("fixture-1")).unwrap();
        assert_eq!(report.record_count, 2);

        let source = store.oui_source().unwrap().unwrap();
        assert_eq!(source.version.as_deref(), Some("fixture-1"));
        assert_eq!(source.record_count, 2);

        let mac: crate::domain::MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let found = store.lookup_oui(mac).unwrap().unwrap();
        assert_eq!(found.organization, "Example Sensors");
        assert_eq!(found.prefix_bits, 36);

        let entries = store.oui_entries().unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn locally_administered_mac_is_never_attributed() {
        let mut store = Store::open_in_memory().unwrap();
        store
            .import_oui_csv(
                "Registry,Assignment,Organization Name\nMA-L,001122,Example Networks\n",
                Some("fixture-1"),
            )
            .unwrap();
        let mac: crate::domain::MacAddress = "02:11:22:33:44:55".parse().unwrap();
        assert!(store.lookup_oui(mac).unwrap().is_none());
    }

    #[test]
    fn dns_measurements_round_trip_and_filter() {
        let mut store = Store::open_in_memory().unwrap();
        let query = DnsQuery {
            name: "example.com.".to_string(),
            record_type: DnsRecordType::A,
        };
        let resolver = ResolverEndpoint {
            label: "system".to_string(),
            address: "192.0.2.53:53".parse().unwrap(),
        };
        let success = DnsMeasurement {
            id: new_id(),
            queried_at_ms: 5_000,
            resolver: resolver.clone(),
            query: query.clone(),
            transport: Transport::Udp,
            outcome: DnsOutcome::Response,
            elapsed_ms: 12,
            attempts: 1,
            response: Some(DnsResponse {
                rcode: DnsResponseCode::NoError,
                flags: DnsFlags {
                    recursion_available: true,
                    ..DnsFlags::default()
                },
                answers: vec![DnsRecord {
                    name: "example.com.".to_string(),
                    record_type: DnsRecordType::A,
                    ttl: 300,
                    value: DnsRecordValue::Address {
                        address: "192.0.2.1".parse().unwrap(),
                    },
                }],
                authority: Vec::new(),
                answer_count: 1,
                authority_count: 0,
                additional_count: 1,
            }),
            dnssec: DnssecInfo::not_performed(true, false, false, true),
            error: None,
        };
        let timeout = DnsMeasurement {
            id: new_id(),
            queried_at_ms: 5_100,
            resolver: ResolverEndpoint {
                label: "backup".to_string(),
                address: "192.0.2.53:53".parse().unwrap(),
            },
            query,
            transport: Transport::Udp,
            outcome: DnsOutcome::Timeout,
            elapsed_ms: 1_500,
            attempts: 1,
            response: None,
            dnssec: DnssecInfo::no_response(true),
            error: Some("no DNS response within 1500 ms".to_string()),
        };

        store
            .save_dns_measurements(&[success.clone(), timeout.clone()])
            .unwrap();

        let all = store.list_dns_measurements(None, None, None, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], timeout);
        assert_eq!(all[1], success);

        let filtered = store
            .list_dns_measurements(
                Some("example.com."),
                Some(DnsRecordType::A),
                Some("system"),
                10,
            )
            .unwrap();
        assert_eq!(filtered, vec![success.clone()]);

        let by_address = store
            .list_dns_measurements(None, None, Some("192.0.2.53:53"), 10)
            .unwrap();
        assert_eq!(by_address.len(), 2);

        assert!(
            store
                .list_dns_measurements(Some("missing.example."), None, None, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn route_runs_round_trip_and_filter() {
        use crate::domain::route::{
            RouteProbeMethod, RouteProbeOutcome, RouteRun, RouteRunStatus, RouteSample,
        };
        let mut store = Store::open_in_memory().unwrap();
        let sample = RouteSample {
            probe_index: 0,
            sent_at_ms: 1_000,
            outcome: RouteProbeOutcome::IcmpError,
            responder: Some("192.0.2.254".parse().unwrap()),
            rtt_ms: Some(2.5),
            icmp_type: Some(11),
            icmp_code: Some(0),
            error: None,
        };
        let hop = crate::domain::route::aggregate_hop(1, vec![sample.clone()]);
        let mut run = RouteRun {
            id: new_id(),
            target: "example.com".to_string(),
            target_ip: "192.0.2.1".parse().unwrap(),
            method: RouteProbeMethod::Udp,
            port: Some(33434),
            started_at_ms: 1_000,
            finished_at_ms: 1_500,
            max_hops: 30,
            probes_per_hop: 1,
            status: RouteRunStatus::Partial,
            target_reached: false,
            hops: vec![hop],
            error: None,
        };
        run.hops[0].hostname = Some("gateway.local".to_string());

        store.save_route_run(&run).unwrap();
        assert_eq!(store.schema_version().unwrap(), 7);

        let listed = store.list_route_runs(None, None, 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, run.id);
        assert_eq!(listed[0].hops.len(), 1);
        assert_eq!(listed[0].hops[0].hostname.as_deref(), Some("gateway.local"));
        assert_eq!(listed[0].hops[0].samples, vec![sample]);

        let by_target = store
            .list_route_runs(
                Some("192.0.2.1".parse().unwrap()),
                Some(RouteProbeMethod::Udp),
                10,
            )
            .unwrap();
        assert_eq!(by_target.len(), 1);

        let compare = store
            .list_route_runs_for_compare(
                "192.0.2.1".parse().unwrap(),
                RouteProbeMethod::Udp,
                Some(33434),
                10,
            )
            .unwrap();
        assert_eq!(compare.len(), 1);

        let fetched = store.get_route_run(run.id).unwrap().unwrap();
        assert_eq!(fetched.target_ip, run.target_ip);
        assert_eq!(
            fetched.hops[0].responder,
            Some("192.0.2.254".parse().unwrap())
        );
        assert!(store.get_route_run(new_id()).unwrap().is_none());
    }

    #[test]
    fn imports_session_bundle_and_reports_conflicts() {
        let mut source = Store::open_in_memory().unwrap();
        let scan = sample_scan();
        source.save_scan(&scan).unwrap();
        let session = source.get_session(scan.session_id).unwrap().unwrap();
        let snapshots = source.load_session_snapshots(scan.session_id).unwrap();
        assert!(!snapshots.is_empty());

        let mut target = Store::open_in_memory().unwrap();
        let outcome = target
            .import_session_bundle(&session, &snapshots, false)
            .unwrap();
        assert!(outcome.inserted);
        assert!(outcome.conflicts.is_empty());
        assert_eq!(target.list_sessions().unwrap().len(), 1);
        assert_eq!(
            target
                .load_session_snapshots(scan.session_id)
                .unwrap()
                .len(),
            snapshots.len()
        );

        // Re-importing the identical bundle adds nothing.
        let outcome = target
            .import_session_bundle(&session, &snapshots, false)
            .unwrap();
        assert!(!outcome.inserted);
        assert!(outcome.conflicts.is_empty());
        assert_eq!(
            target
                .load_session_snapshots(scan.session_id)
                .unwrap()
                .len(),
            snapshots.len()
        );

        // Same ID with different content is a conflict, never an overwrite.
        let mut conflicting = session.clone();
        conflicting.started_at_ms += 1;
        let outcome = target
            .import_session_bundle(&conflicting, &[], false)
            .unwrap();
        assert_eq!(outcome.conflicts.len(), 1);
        assert_eq!(
            target
                .get_session(scan.session_id)
                .unwrap()
                .unwrap()
                .started_at_ms,
            session.started_at_ms
        );

        // Dry run reports but writes nothing.
        let mut other = Store::open_in_memory().unwrap();
        let outcome = other
            .import_session_bundle(&session, &snapshots, true)
            .unwrap();
        assert!(outcome.inserted);
        assert!(other.list_sessions().unwrap().is_empty());
        assert!(other.list_devices(None).unwrap().is_empty());
    }

    #[test]
    fn imports_device_bundle_and_reports_identifier_conflicts() {
        let mut source = Store::open_in_memory().unwrap();
        let scan = sample_scan();
        source.save_scan(&scan).unwrap();
        let detail = source.get_device(scan.devices[0].id).unwrap().unwrap();
        assert!(!detail.identifiers.is_empty());
        let session = source.get_session(scan.session_id).unwrap().unwrap();
        let snapshots = source.load_session_snapshots(scan.session_id).unwrap();

        let mut target = Store::open_in_memory().unwrap();
        // Full imports merge sessions before devices, so references resolve.
        target
            .import_session_bundle(&session, &snapshots, false)
            .unwrap();
        let outcome = target.import_device_bundle(&detail, false).unwrap();
        assert!(!outcome.inserted); // device row already came from the session bundle
        assert_eq!(outcome.merged, detail.identifiers.len());
        assert!(outcome.conflicts.is_empty());
        let loaded = target.get_device(detail.summary.id).unwrap().unwrap();
        assert_eq!(loaded.identifiers.len(), detail.identifiers.len());

        // Identical re-import is skipped, not duplicated.
        let outcome = target.import_device_bundle(&detail, false).unwrap();
        assert!(!outcome.inserted);
        assert!(outcome.conflicts.is_empty());
        let loaded = target.get_device(detail.summary.id).unwrap().unwrap();
        assert_eq!(loaded.identifiers.len(), detail.identifiers.len());

        // A differing identifier value is reported, not overwritten.
        let original = detail.identifiers[0].clone();
        let mut altered = detail.clone();
        altered.identifiers[0].value.push_str("-different");
        let outcome = target.import_device_bundle(&altered, false).unwrap();
        assert_eq!(outcome.conflicts.len(), 1);
        let still = target.get_device(detail.summary.id).unwrap().unwrap();
        let stored = still
            .identifiers
            .iter()
            .find(|identifier| {
                identifier.kind == original.kind && identifier.normalized == original.normalized
            })
            .expect("original identifier still stored");
        assert_eq!(stored.value, original.value);

        // Dry run writes nothing for an unknown device.
        let mut other = Store::open_in_memory().unwrap();
        let outcome = other.import_device_bundle(&detail, true).unwrap();
        assert!(outcome.inserted);
        assert!(other.get_device(detail.summary.id).unwrap().is_none());
    }
}
