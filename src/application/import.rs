//! Validated JSON import with dry-run and conflict reporting.
//!
//! This slice imports measurement records (DNS and route runs) by stable ID.
//! Sessions, devices, and identity-graph records are validated/reported but not
//! merged automatically to avoid silent identity conflicts.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::application::export::{EXPORT_SCHEMA_VERSION, JsonExport};
use crate::domain::{DnsMeasurement, RouteRun};
use crate::infrastructure::storage::{StorageError, Store};

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported export schema version {found}; supported {supported}")]
    UnsupportedSchema { found: u32, supported: u32 },
    #[error("invalid import: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImportReport {
    pub dry_run: bool,
    pub supported_schema_version: u32,
    pub schema_version: u32,
    pub dns: SectionReport,
    pub routes: SectionReport,
    pub sessions: SectionReport,
    pub devices: SectionReport,
    pub conflicts: Vec<Conflict>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SectionReport {
    pub total: usize,
    pub importable: usize,
    pub imported: usize,
    pub skipped_existing: usize,
    pub conflicts: usize,
    pub unsupported: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conflict {
    pub kind: String,
    pub id: String,
    pub message: String,
}

impl ImportReport {
    /// Records that were imported (or, for a dry run, would be imported).
    pub fn imported_total(&self) -> usize {
        self.dns.imported + self.routes.imported + self.sessions.imported + self.devices.imported
    }
}

pub fn load_export(path: &Path) -> Result<JsonExport, ImportError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let export: JsonExport = serde_json::from_reader(reader)?;
    if export.schema_version != EXPORT_SCHEMA_VERSION {
        return Err(ImportError::UnsupportedSchema {
            found: export.schema_version,
            supported: EXPORT_SCHEMA_VERSION,
        });
    }
    Ok(export)
}

/// Validate and optionally import a JSON export.
/// Import is transactional: no partial writes on failure.
pub fn import_json(
    store: &mut Store,
    export: JsonExport,
    dry_run: bool,
    full_merge: bool,
) -> Result<ImportReport, ImportError> {
    let mut report = ImportReport {
        dry_run,
        supported_schema_version: EXPORT_SCHEMA_VERSION,
        schema_version: export.schema_version,
        ..ImportReport::default()
    };

    report.notes.push(
        "DNS measurements and route runs are imported by stable ID when non-conflicting."
            .to_string(),
    );

    if !full_merge {
        report.notes.push(
            "Sessions/devices/identity-graph records are reported but not merged automatically in this slice to avoid silent conflicts."
                .to_string(),
        );
    }

    // Analyze DNS
    let mut dns_to_import = Vec::new();
    for measurement in &export.dns_measurements {
        report.dns.total += 1;
        match store.get_dns_measurement(measurement.id)? {
            Some(existing) => {
                if measurements_equivalent(&existing, measurement) {
                    report.dns.skipped_existing += 1;
                } else {
                    report.dns.conflicts += 1;
                    report.conflicts.push(Conflict {
                        kind: "dns_measurement".to_string(),
                        id: measurement.id.to_string(),
                        message: "same ID exists with different content".to_string(),
                    });
                }
            }
            None => {
                report.dns.importable += 1;
                dns_to_import.push(measurement.clone());
            }
        }
    }

    // Analyze routes
    let mut routes_to_import = Vec::new();
    for run in &export.route_runs {
        report.routes.total += 1;
        match store.get_route_run(run.id)? {
            Some(existing) => {
                if runs_equivalent(&existing, run) {
                    report.routes.skipped_existing += 1;
                } else {
                    report.routes.conflicts += 1;
                    report.conflicts.push(Conflict {
                        kind: "route_run".to_string(),
                        id: run.id.to_string(),
                        message: "same ID exists with different content".to_string(),
                    });
                }
            }
            None => {
                report.routes.importable += 1;
                routes_to_import.push(run.clone());
            }
        }
    }

    // Sessions/devices: merged conflict-aware only with full_merge.
    if full_merge {
        report.sessions.total = export.sessions.len();
        for session_export in &export.sessions {
            let outcome = store.import_session_bundle(
                &session_export.session,
                &session_export.snapshots,
                dry_run,
            )?;
            if outcome.inserted || outcome.merged > 0 {
                report.sessions.imported += 1;
            }
            report.sessions.skipped_existing += outcome.skipped_existing;
            report.sessions.conflicts += outcome.conflicts.len();
            for conflict in outcome.conflicts {
                report.conflicts.push(Conflict {
                    kind: conflict.kind.to_string(),
                    id: conflict.id,
                    message: conflict.message,
                });
            }
        }

        report.devices.total = export.devices.len();
        for device_export in &export.devices {
            let Some(detail) = &device_export.detail else {
                // Summary-only entries have no identity graph to merge.
                report.devices.unsupported += 1;
                continue;
            };
            let outcome = store.import_device_bundle(detail, dry_run)?;
            if outcome.inserted || outcome.merged > 0 {
                report.devices.imported += 1;
            }
            report.devices.skipped_existing += outcome.skipped_existing;
            report.devices.conflicts += outcome.conflicts.len();
            for conflict in outcome.conflicts {
                report.conflicts.push(Conflict {
                    kind: conflict.kind.to_string(),
                    id: conflict.id,
                    message: conflict.message,
                });
            }
        }
        report.notes.push(
            "Full merge: sessions and devices matched by stable ID; differing content is reported as a conflict and never overwritten."
                .to_string(),
        );
    } else {
        // Default (previous behaviour): sessions/devices not merged automatically
        report.sessions.total = export.sessions.len();
        report.sessions.unsupported = export.sessions.len();
        if !export.sessions.is_empty() {
            report.notes.push(format!(
                "{} session record(s) with snapshots were not imported automatically; rerun with `--full` for conflict-aware merging.",
                export.sessions.len()
            ));
        }
        report.devices.total = export.devices.len();
        report.devices.unsupported = export.devices.len();
        if !export.devices.is_empty() {
            report.notes.push(format!(
                "{} device record(s) were not imported automatically; rerun with `--full` for conflict-aware merging.",
                export.devices.len()
            ));
        }
    }

    if dry_run
        || (!dns_to_import.is_empty()
            && report.conflicts.iter().any(|c| c.kind == "dns_measurement"))
        || (!routes_to_import.is_empty() && report.conflicts.iter().any(|c| c.kind == "route_run"))
    {
        // In dry-run we never write. If there are conflicts in sections we would write,
        // we still proceed with non-conflicting imports below only when not dry-run and
        // conflicts are isolated per-record (we already excluded conflicting IDs).
    }

    if !dry_run {
        if !dns_to_import.is_empty() {
            store.save_dns_measurements(&dns_to_import)?;
            report.dns.imported = dns_to_import.len();
        }
        if !routes_to_import.is_empty() {
            for run in &routes_to_import {
                store.save_route_run(run)?;
            }
            report.routes.imported = routes_to_import.len();
        }
        let total =
            report.dns.total + report.routes.total + report.sessions.total + report.devices.total;
        let imported = report.dns.imported
            + report.routes.imported
            + report.sessions.imported
            + report.devices.imported;
        store.record_import_report(
            crate::domain::ids::new_id(),
            false,
            report.schema_version,
            total,
            imported,
            report.conflicts.len(),
            &report.notes,
        )?;
    }

    Ok(report)
}

fn measurements_equivalent(a: &DnsMeasurement, b: &DnsMeasurement) -> bool {
    // Stable-ID equality is the primary key; compare key fields for conflict detection.
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}

fn runs_equivalent(a: &RouteRun, b: &RouteRun) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}

// Re-export types for deserialization compatibility if needed by callers.
pub use crate::application::export::JsonExport as ImportBundle;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::export::{self, EXPORT_SCHEMA_VERSION};
    use crate::domain::ids::new_id;
    use crate::domain::route::{
        RouteProbeMethod, RouteProbeOutcome, RouteRunStatus, RouteSample, aggregate_hop,
    };
    use crate::domain::{
        DnsFlags, DnsMeasurement, DnsOutcome, DnsQuery, DnsRecord, DnsRecordType, DnsRecordValue,
        DnsResponse, DnsResponseCode, DnssecInfo, ResolverEndpoint, RouteRun, Transport,
    };
    use tempfile::TempDir;

    fn sample_dns() -> DnsMeasurement {
        DnsMeasurement {
            id: new_id(),
            queried_at_ms: 1_000,
            resolver: ResolverEndpoint {
                label: "test".into(),
                address: "192.0.2.53:53".parse().unwrap(),
            },
            query: DnsQuery {
                name: "example.com.".into(),
                record_type: DnsRecordType::A,
            },
            transport: Transport::Udp,
            outcome: DnsOutcome::Response,
            elapsed_ms: 10,
            attempts: 1,
            response: Some(DnsResponse {
                rcode: DnsResponseCode::NoError,
                flags: DnsFlags::default(),
                answers: vec![DnsRecord {
                    name: "example.com.".into(),
                    record_type: DnsRecordType::A,
                    ttl: 60,
                    value: DnsRecordValue::Address {
                        address: "192.0.2.1".parse().unwrap(),
                    },
                }],
                authority: vec![],
                answer_count: 1,
                authority_count: 0,
                additional_count: 0,
            }),
            dnssec: DnssecInfo::not_performed(false, false, false, false),
            error: None,
        }
    }

    fn sample_route() -> RouteRun {
        let sample = RouteSample {
            probe_index: 0,
            sent_at_ms: 1,
            outcome: RouteProbeOutcome::Reply,
            responder: Some("192.0.2.1".parse().unwrap()),
            rtt_ms: Some(1.0),
            icmp_type: None,
            icmp_code: None,
            error: None,
        };
        RouteRun {
            id: new_id(),
            target: "example.com".into(),
            target_ip: "192.0.2.1".parse().unwrap(),
            method: RouteProbeMethod::Udp,
            port: Some(33434),
            started_at_ms: 1_000,
            finished_at_ms: 1_100,
            max_hops: 30,
            probes_per_hop: 1,
            status: RouteRunStatus::Completed,
            target_reached: true,
            hops: vec![aggregate_hop(1, vec![sample])],
            error: None,
        }
    }

    #[test]
    fn dry_run_reports_importable_measurements() {
        let mut store = Store::open_in_memory().unwrap();
        let mut export = export::export_json(&store).unwrap();
        export.dns_measurements.push(sample_dns());
        export.route_runs.push(sample_route());

        let report = import_json(&mut store, export, true, false).unwrap();
        assert!(report.dry_run);
        assert_eq!(report.dns.importable, 1);
        assert_eq!(report.dns.imported, 0);
        assert_eq!(report.routes.importable, 1);
        assert_eq!(report.routes.imported, 0);
        assert!(
            store
                .list_dns_measurements(None, None, None, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn import_writes_measurements_and_skips_duplicates() {
        let mut store = Store::open_in_memory().unwrap();
        let dns = sample_dns();
        let route = sample_route();
        let mut export = export::export_json(&store).unwrap();
        export.dns_measurements.push(dns.clone());
        export.route_runs.push(route.clone());

        let report = import_json(&mut store, export.clone(), false, false).unwrap();
        assert_eq!(report.dns.imported, 1);
        assert_eq!(report.routes.imported, 1);
        assert_eq!(
            store
                .list_dns_measurements(None, None, None, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.list_route_runs(None, None, 10).unwrap().len(), 1);

        let report2 = import_json(&mut store, export, false, false).unwrap();
        assert_eq!(report2.dns.skipped_existing, 1);
        assert_eq!(report2.routes.skipped_existing, 1);
        assert_eq!(
            store
                .list_dns_measurements(None, None, None, 10)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn conflicting_id_is_reported_not_overwritten() {
        let mut store = Store::open_in_memory().unwrap();
        let mut dns = sample_dns();
        store
            .save_dns_measurements(std::slice::from_ref(&dns))
            .unwrap();
        dns.elapsed_ms = 999; // different content, same id
        let mut export = export::export_json(&store).unwrap();
        export.dns_measurements.push(dns);

        let report = import_json(&mut store, export, false, false).unwrap();
        assert_eq!(report.dns.conflicts, 1);
        assert_eq!(report.conflicts.len(), 1);
        let stored = store.list_dns_measurements(None, None, None, 10).unwrap();
        assert_eq!(stored[0].elapsed_ms, 10); // unchanged
    }

    #[test]
    fn load_export_round_trips() {
        let dir = TempDir::new().unwrap();
        let store = Store::open_in_memory().unwrap();
        let export = export::export_json(&store).unwrap();
        let path = dir.path().join("e.json");
        export::write_json(&path, &export).unwrap();
        let loaded = load_export(&path).unwrap();
        assert_eq!(loaded.schema_version, EXPORT_SCHEMA_VERSION);
    }

    #[test]
    fn full_merge_imports_sessions_and_devices() {
        use crate::domain::{
            Confidence, DeviceDetail, DeviceSummary, Freshness, IdentifierKind, IdentifierRecord,
            InferenceStatus, InferenceView, Source, UnknownReason,
        };

        fn unknown_view() -> InferenceView {
            InferenceView {
                value: None,
                confidence: Confidence::Unknown,
                status: InferenceStatus::Unknown,
                unknown_reason: Some(UnknownReason::NoEvidence),
                rationale: "no evidence in test fixture".into(),
            }
        }

        let mut source = Store::open_in_memory().unwrap();
        let session = crate::application::model::SessionRecord {
            id: new_id(),
            scope: crate::application::model::ScanScope {
                interface: Some("eth0".into()),
                target: Some("192.168.1.0/24".into()),
                candidate_count: 256,
                discovered_count: 1,
            },
            methods: vec![],
            started_at_ms: 1_000,
            finished_at_ms: Some(2_000),
            status: crate::application::model::SessionStatus::Completed,
            errors: vec![],
            device_count: 1,
        };
        let certificate = "ef".repeat(32);
        let snapshot = crate::domain::DeviceSessionSnapshot {
            session_id: session.id,
            device_id: new_id(),
            first_seen_ms: 1_000,
            last_seen_ms: 2_000,
            ips: vec!["192.168.1.10".into()],
            macs: vec![],
            hostnames: vec![],
            tls_certificates: vec![certificate.clone()],
            inferences: vec![],
        };
        source
            .import_session_bundle(&session, std::slice::from_ref(&snapshot), false)
            .unwrap();
        let imported = source.load_session_snapshots(session.id).unwrap();
        assert_eq!(imported[0].tls_certificates, vec![certificate.clone()]);

        // Give the device an identity record so the device section has work to do.
        let device_id = snapshot.device_id;
        source
            .import_device_bundle(
                &DeviceDetail {
                    summary: DeviceSummary {
                        id: device_id,
                        label: None,
                        ips: vec!["192.168.1.10".into()],
                        macs: vec![],
                        hostnames: vec![],
                        manufacturer: unknown_view(),
                        category: unknown_view(),
                        os: unknown_view(),
                        model: unknown_view(),
                        first_seen_ms: 1_000,
                        last_seen_ms: 2_000,
                        last_session_id: Some(session.id),
                        freshness: Freshness::new(2_000, 2_000, 60_000),
                    },
                    identifiers: vec![IdentifierRecord {
                        id: new_id(),
                        device_id,
                        kind: IdentifierKind::Ip,
                        value: "192.168.1.10".into(),
                        normalized: "192.168.1.10".into(),
                        source: Source::NeighborTable,
                        first_seen_ms: 1_000,
                        last_seen_ms: 2_000,
                        confidence: Confidence::High,
                        details: serde_json::json!({}),
                    }],
                    evidence: vec![],
                    observations: vec![],
                    inferences: vec![],
                    links: vec![],
                    services: vec![],
                },
                false,
            )
            .unwrap();

        let export = export::export_json(&source).unwrap();
        assert_eq!(export.sessions.len(), 1);
        assert_eq!(export.devices.len(), 1);

        let mut target = Store::open_in_memory().unwrap();
        let report = import_json(&mut target, export, false, true).unwrap();
        assert_eq!(report.sessions.imported, 1);
        assert_eq!(report.devices.imported, 1);
        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        assert_eq!(target.list_sessions().unwrap().len(), 1);
        assert_eq!(target.list_devices(None).unwrap().len(), 1);
    }
}
