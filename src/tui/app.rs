//! TUI application state and actions.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::application::discovery::{self, ScanOptions};
use crate::application::dns;
use crate::application::export;
use crate::application::import;
use crate::application::inventory::{self, ChangeReport, DeviceFilter, SegmentMap};
use crate::application::monitor;
use crate::application::route::{self, RouteOptions};
use crate::config::Config;
use crate::domain::time::now_ms;
use crate::domain::{
    DeviceDetail, DeviceSummary, DnsMeasurement, DnsQuery, DnsRecordType, RouteProbeMethod,
    RouteRun, Transport,
};
use crate::infrastructure::dns as dns_io;
use crate::infrastructure::storage::{MonitorRunRow, NetworkEventRow};
use crate::infrastructure::{netlink, storage::Store};

use super::event::AppEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Dashboard,
    Devices,
    DeviceDetail,
    Map,
    Dns,
    Routes,
    Monitoring,
    History,
    Transfer,
    Settings,
}

impl View {
    pub fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Devices => "Devices",
            Self::DeviceDetail => "Device Detail",
            Self::Map => "Map",
            Self::Dns => "DNS",
            Self::Routes => "Routes",
            Self::Monitoring => "Monitoring",
            Self::History => "History/Changes",
            Self::Transfer => "Transfer",
            Self::Settings => "Settings",
        }
    }

    pub fn all() -> [View; 10] {
        [
            Self::Dashboard,
            Self::Devices,
            Self::DeviceDetail,
            Self::Map,
            Self::Dns,
            Self::Routes,
            Self::Monitoring,
            Self::History,
            Self::Transfer,
            Self::Settings,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Filter,
    Prompt(PromptPurpose),
}

/// What a prompt's text will be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptPurpose {
    DnsQuery,
    RouteTarget,
    ExportPath,
    ImportPath,
}

/// A dry-run import waiting for the user to apply it.
pub struct ImportPreview {
    pub path: std::path::PathBuf,
    pub report: crate::application::import::ImportReport,
    pub full: bool,
}

/// A long-running background action started from the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Scan,
    MonitorScan,
    DnsQuery,
    RouteTrace,
    Export,
    ImportApply,
}

pub struct RunningAction {
    pub label: String,
    pub started_ms: i64,
    pub cancel: CancellationToken,
}

/// Order applied to list views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    /// Most recent first (per view's timestamp).
    #[default]
    Newest,
    /// Alphabetical by the view's primary name.
    Name,
}

impl SortOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Newest => "newest",
            Self::Name => "name",
        }
    }

    fn toggled(self) -> Self {
        match self {
            Self::Newest => Self::Name,
            Self::Name => Self::Newest,
        }
    }
}

pub struct App {
    pub config: Config,
    pub tx: mpsc::UnboundedSender<AppEvent>,
    pub should_quit: bool,
    pub view: View,
    pub input_mode: InputMode,
    pub status: String,
    pub loading: bool,

    pub devices_all: Vec<DeviceSummary>,
    pub devices: Vec<DeviceSummary>,
    pub selected_device: usize,
    pub device_detail: Option<DeviceDetail>,
    pub device_details_cache: HashMap<Uuid, DeviceDetail>,
    pub filter: String,
    pub sort_order: SortOrder,
    pub stale_only: bool,

    pub dns_all: Vec<DnsMeasurement>,
    pub dns_measurements: Vec<DnsMeasurement>,
    pub routes_all: Vec<RouteRun>,
    pub route_runs: Vec<RouteRun>,
    pub sessions_count: usize,
    pub interface_count: usize,
    pub default_gateway: Option<String>,

    pub monitor_runs_all: Vec<MonitorRunRow>,
    pub monitor_runs: Vec<MonitorRunRow>,
    pub network_events_all: Vec<NetworkEventRow>,
    pub network_events: Vec<NetworkEventRow>,
    pub selected_event: usize,
    pub segment_map: Option<SegmentMap>,
    pub change_report: Option<ChangeReport>,

    pub running_action: Option<RunningAction>,
    pub prompt_buffer: String,
    pub ticks: u64,

    pub transfer_message: String,
    pub import_full: bool,
    pub import_preview: Option<ImportPreview>,

    pub scroll: u16,
}

impl App {
    pub fn new(config: Config, tx: mpsc::UnboundedSender<AppEvent>) -> anyhow::Result<Self> {
        Ok(Self {
            config,
            tx,
            should_quit: false,
            view: View::Dashboard,
            input_mode: InputMode::Normal,
            status: "Loading…".to_string(),
            loading: false,
            devices_all: Vec::new(),
            devices: Vec::new(),
            selected_device: 0,
            device_detail: None,
            device_details_cache: HashMap::new(),
            filter: String::new(),
            sort_order: SortOrder::default(),
            stale_only: false,
            dns_all: Vec::new(),
            dns_measurements: Vec::new(),
            routes_all: Vec::new(),
            route_runs: Vec::new(),
            sessions_count: 0,
            interface_count: 0,
            default_gateway: None,
            monitor_runs_all: Vec::new(),
            monitor_runs: Vec::new(),
            network_events_all: Vec::new(),
            network_events: Vec::new(),
            selected_event: 0,
            segment_map: None,
            change_report: None,
            running_action: None,
            prompt_buffer: String::new(),
            ticks: 0,
            transfer_message: "e export | i import preview | f full-merge toggle | a apply preview"
                .to_string(),
            import_full: false,
            import_preview: None,
            scroll: 0,
        })
    }

    pub fn start_initial_load(&mut self) {
        self.refresh_all();
    }

    pub fn refresh_all(&mut self) {
        self.loading = true;
        self.status = "Refreshing…".to_string();
        self.load_devices();
        self.load_network_context();
        self.load_dns();
        self.load_routes();
        self.load_sessions_count();
        self.load_monitoring();
        self.load_map();
        self.load_changes();
    }

    fn spawn<F>(&self, f: F)
    where
        F: FnOnce(mpsc::UnboundedSender<AppEvent>, Config) + Send + 'static,
    {
        let tx = self.tx.clone();
        let config = self.config.clone();
        std::thread::spawn(move || f(tx, config));
    }

    /// Run an async application service on a dedicated thread with its own runtime.
    fn spawn_async<F, Fut>(&self, f: F)
    where
        F: FnOnce(mpsc::UnboundedSender<AppEvent>, Config) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + 'static,
    {
        let tx = self.tx.clone();
        let config = self.config.clone();
        std::thread::spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(f(tx, config)),
                Err(error) => {
                    let _ = tx.send(AppEvent::Notice(format!(
                        "Failed to start background runtime: {error}"
                    )));
                }
            }
        });
    }

    fn begin_action(&mut self, label: String) -> Option<CancellationToken> {
        if let Some(running) = &self.running_action {
            self.status = format!("{} is still running (x to cancel)", running.label);
            return None;
        }
        let cancel = CancellationToken::new();
        self.status = format!("{label}… (x to cancel)");
        self.running_action = Some(RunningAction {
            label,
            started_ms: now_ms(),
            cancel: cancel.clone(),
        });
        Some(cancel)
    }

    fn finish_action(&mut self, kind: ActionKind, result: Result<String, String>) {
        self.running_action = None;
        match result {
            Ok(message) => {
                self.status = message;
                match kind {
                    ActionKind::Scan | ActionKind::MonitorScan => {
                        self.load_devices();
                        self.load_sessions_count();
                        self.load_map();
                        self.load_changes();
                        if kind == ActionKind::MonitorScan {
                            self.load_monitoring();
                        }
                    }
                    ActionKind::DnsQuery => self.load_dns(),
                    ActionKind::RouteTrace => self.load_routes(),
                    ActionKind::Export => self.transfer_message = self.status.clone(),
                    ActionKind::ImportApply => {
                        self.transfer_message = self.status.clone();
                        self.import_preview = None;
                        self.refresh_all();
                    }
                }
            }
            Err(error) => {
                self.status = format!("Action failed: {error}");
                if matches!(kind, ActionKind::Export | ActionKind::ImportApply) {
                    self.transfer_message = self.status.clone();
                }
            }
        }
    }

    fn cancel_action(&mut self) {
        if let Some(running) = &self.running_action {
            running.cancel.cancel();
            self.status = format!("Cancelling {}…", running.label);
        } else {
            self.status = "Nothing to cancel".to_string();
        }
    }

    fn start_scan(&mut self) {
        let Some(cancel) = self.begin_action("Discovering network".to_string()) else {
            return;
        };
        self.spawn_async(move |tx, config| async move {
            let result = async {
                let mut store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                let options = ScanOptions::from_config(&config);
                let scan = discovery::run_scan(&mut store, options, cancel)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "Scan complete: {} host(s), {} device(s)",
                    scan.hosts.len(),
                    scan.devices.len()
                ))
            }
            .await;
            let _ = tx.send(AppEvent::ActionFinished {
                kind: ActionKind::Scan,
                result,
            });
        });
    }

    fn start_monitor_scan(&mut self) {
        let Some(cancel) = self.begin_action("Monitoring scan".to_string()) else {
            return;
        };
        self.spawn_async(move |tx, config| async move {
            let result = async {
                let mut store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                let options = ScanOptions::from_config(&config);
                let outcome = monitor::run_scan_once(&mut store, options, cancel)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "Monitor run recorded: {} change event(s)",
                    outcome.events.len()
                ))
            }
            .await;
            let _ = tx.send(AppEvent::ActionFinished {
                kind: ActionKind::MonitorScan,
                result,
            });
        });
    }

    fn start_dns_query(&mut self, name: &str) {
        let normalized = match dns_io::normalize_name(name) {
            Ok(name) => name,
            Err(error) => {
                self.status = format!("Invalid DNS name: {error}");
                return;
            }
        };
        let Some(cancel) = self.begin_action(format!("Resolving {normalized}")) else {
            return;
        };
        self.spawn_async(move |tx, config| async move {
            let result = async {
                let resolvers = dns_io::system_resolvers().map_err(|e| e.to_string())?;
                let options = dns::QueryOptions {
                    queries: vec![DnsQuery {
                        name: normalized.clone(),
                        record_type: DnsRecordType::A,
                    }],
                    resolvers,
                    transport: Transport::Udp,
                    timeout: Duration::from_millis(config.dns_timeout_ms),
                    attempts: 1,
                    concurrency: config.concurrency,
                    dnssec_ok: true,
                };
                let measurements = dns::execute(&options, &cancel).await;
                let mut store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                dns::persist(&mut store, &measurements).map_err(|e| e.to_string())?;
                Ok(format!(
                    "DNS: {} measurement(s) for {normalized}",
                    measurements.len()
                ))
            }
            .await;
            let _ = tx.send(AppEvent::ActionFinished {
                kind: ActionKind::DnsQuery,
                result,
            });
        });
    }

    fn start_route_trace(&mut self, target: &str) {
        let target = target.trim().to_string();
        if target.is_empty() {
            self.status = "Route target is empty".to_string();
            return;
        }
        let Some(cancel) = self.begin_action(format!("Tracing route to {target}")) else {
            return;
        };
        self.spawn_async(move |tx, config| async move {
            let result = async {
                let mut store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                let options = RouteOptions {
                    target: target.clone(),
                    method: RouteProbeMethod::Udp,
                    port: 33434,
                    max_hops: 30,
                    probes_per_hop: 3,
                    timeout: Duration::from_millis(config.timeout_ms),
                    concurrency: 1,
                };
                let run = route::trace(&options, &cancel)
                    .await
                    .map_err(|e| e.to_string())?;
                route::persist(&mut store, &run).map_err(|e| e.to_string())?;
                Ok(format!(
                    "Route to {}: {} hop(s), target reached: {}",
                    run.target,
                    run.hops.len(),
                    run.target_reached
                ))
            }
            .await;
            let _ = tx.send(AppEvent::ActionFinished {
                kind: ActionKind::RouteTrace,
                result,
            });
        });
    }

    fn start_export(&mut self, path_text: &str) {
        let path = PathBuf::from(path_text.trim());
        if path.as_os_str().is_empty() {
            self.transfer_message = "Export path is empty".to_string();
            return;
        }
        let Some(_cancel) = self.begin_action(format!("Exporting to {}", path.display())) else {
            return;
        };
        self.spawn(move |tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                let export = export::export_json(&store).map_err(|e| e.to_string())?;
                export::write_json(&path, &export).map_err(|e| e.to_string())?;
                Ok(format!("Exported to {}", path.display()))
            })();
            let _ = tx.send(AppEvent::ActionFinished {
                kind: ActionKind::Export,
                result,
            });
        });
    }

    fn start_import_preview(&mut self, path_text: &str) {
        let path = PathBuf::from(path_text.trim());
        if path.as_os_str().is_empty() {
            self.transfer_message = "Import path is empty".to_string();
            return;
        }
        let full = self.import_full;
        let Some(_cancel) = self.begin_action(format!("Previewing import {}", path.display()))
        else {
            return;
        };
        self.import_preview = None;
        self.spawn(move |tx, config| {
            let result = (|| {
                let export = import::load_export(&path).map_err(|e| e.to_string())?;
                let mut store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                let report = import::import_json(&mut store, export, true, full)
                    .map_err(|e| e.to_string())?;
                Ok((path.clone(), report, full))
            })();
            let _ = tx.send(AppEvent::ImportPreviewLoaded(Box::new(result)));
        });
    }

    fn start_import_apply(&mut self) {
        let Some((path, full)) = self
            .import_preview
            .as_ref()
            .map(|preview| (preview.path.clone(), preview.full))
        else {
            self.transfer_message = "No preview to apply (press i first)".to_string();
            return;
        };
        let Some(_cancel) = self.begin_action(format!("Applying import {}", path.display())) else {
            return;
        };
        self.spawn(move |tx, config| {
            let result = (|| {
                let export = import::load_export(&path).map_err(|e| e.to_string())?;
                let mut store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                let report = import::import_json(&mut store, export, false, full)
                    .map_err(|e| e.to_string())?;
                Ok(format!(
                    "Import applied from {}: {} record(s), {} conflict(s)",
                    path.display(),
                    report.imported_total(),
                    report.conflicts.len()
                ))
            })();
            let _ = tx.send(AppEvent::ActionFinished {
                kind: ActionKind::ImportApply,
                result,
            });
        });
    }

    fn load_devices(&self) {
        self.spawn(|tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                inventory::list_devices(&store, &DeviceFilter::default(), now_ms())
                    .map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::DevicesLoaded(result));
        });
    }

    fn load_sessions_count(&self) {
        self.spawn(|tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                store.list_sessions().map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::SessionsLoaded(result));
        });
    }

    fn load_network_context(&self) {
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let result = match rt {
                Ok(rt) => rt
                    .block_on(async { netlink::snapshot().await })
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(AppEvent::NetworkContextLoaded(result));
        });
    }

    fn load_dns(&self) {
        self.spawn(|tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                dns::history(
                    &store,
                    &dns::DnsHistoryFilter {
                        limit: 50,
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::DnsHistoryLoaded(result));
        });
    }

    fn load_routes(&self) {
        self.spawn(|tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                route::history(
                    &store,
                    &route::RouteHistoryFilter {
                        limit: 50,
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::RouteHistoryLoaded(result));
        });
    }

    fn load_monitoring(&self) {
        self.spawn(|tx, config| {
            let runs = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                store.list_monitor_runs(None, 50).map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::MonitorRunsLoaded(runs));
        });
        self.spawn(|tx, config| {
            let events = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                store
                    .list_network_events(None, None, 100)
                    .map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::NetworkEventsLoaded(events));
        });
    }

    fn load_map(&self) {
        self.spawn(|tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                inventory::build_map(&store, None, now_ms()).map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::MapLoaded(Box::new(result)));
        });
    }

    fn load_changes(&self) {
        self.spawn(|tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                inventory::changes_for_session(&store, None).map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::ChangesLoaded(Box::new(result)));
        });
    }

    pub fn load_selected_device_detail(&mut self) {
        let Some(device) = self.devices.get(self.selected_device) else {
            return;
        };
        let id = device.id;
        if let Some(detail) = self.device_details_cache.get(&id) {
            self.device_detail = Some(detail.clone());
            return;
        }
        self.status = format!("Loading device {id}…");
        self.spawn(move |tx, config| {
            let result = (|| {
                let store = Store::open(&config.db_path).map_err(|e| e.to_string())?;
                store.get_device(id).map_err(|e| e.to_string())
            })();
            let _ = tx.send(AppEvent::DeviceDetailLoaded(Box::new(result)));
        });
    }

    fn apply_filter(&mut self) {
        let needle = self.filter.trim().to_lowercase();
        let matches =
            |haystack: String| needle.is_empty() || haystack.to_lowercase().contains(&needle);

        // Devices: richest haystack, plus the stale-only toggle.
        self.devices = self
            .devices_all
            .iter()
            .filter(|d| {
                if self.stale_only && !d.freshness.is_stale() {
                    return false;
                }
                let mut hay = String::new();
                if let Some(l) = &d.label {
                    hay.push_str(l);
                    hay.push(' ');
                }
                for v in &d.ips {
                    hay.push_str(v);
                    hay.push(' ');
                }
                for v in &d.macs {
                    hay.push_str(v);
                    hay.push(' ');
                }
                for v in &d.hostnames {
                    hay.push_str(v);
                    hay.push(' ');
                }
                hay.push_str(&d.manufacturer.display_value());
                hay.push(' ');
                hay.push_str(&d.os.display_value());
                matches(hay)
            })
            .cloned()
            .collect();
        match self.sort_order {
            SortOrder::Newest => self
                .devices
                .sort_by_key(|d| std::cmp::Reverse(d.last_seen_ms)),
            SortOrder::Name => self.devices.sort_by_key(|d| {
                d.label
                    .clone()
                    .or_else(|| d.hostnames.first().cloned())
                    .or_else(|| d.ips.first().cloned())
                    .unwrap_or_default()
                    .to_lowercase()
            }),
        }
        if self.selected_device >= self.devices.len() {
            self.selected_device = self.devices.len().saturating_sub(1);
        }

        // DNS measurements.
        self.dns_measurements = self
            .dns_all
            .iter()
            .filter(|m| {
                matches(format!(
                    "{} {} {} {} {} {}",
                    m.query.name,
                    m.query.record_type.as_str(),
                    m.resolver.label,
                    m.resolver.address,
                    m.outcome.as_str(),
                    m.error.as_deref().unwrap_or("")
                ))
            })
            .cloned()
            .collect();
        match self.sort_order {
            SortOrder::Newest => self
                .dns_measurements
                .sort_by_key(|m| std::cmp::Reverse(m.queried_at_ms)),
            SortOrder::Name => self.dns_measurements.sort_by(|a, b| {
                a.query
                    .name
                    .cmp(&b.query.name)
                    .then(b.queried_at_ms.cmp(&a.queried_at_ms))
            }),
        }

        // Route runs.
        self.route_runs = self
            .routes_all
            .iter()
            .filter(|r| {
                matches(format!(
                    "{} {} {} {}",
                    r.target,
                    r.target_ip,
                    r.method.as_str(),
                    r.status.as_str()
                ))
            })
            .cloned()
            .collect();
        match self.sort_order {
            SortOrder::Newest => self
                .route_runs
                .sort_by_key(|r| std::cmp::Reverse(r.started_at_ms)),
            SortOrder::Name => self.route_runs.sort_by(|a, b| {
                a.target
                    .cmp(&b.target)
                    .then(b.started_at_ms.cmp(&a.started_at_ms))
            }),
        }

        // Monitor runs.
        self.monitor_runs = self
            .monitor_runs_all
            .iter()
            .filter(|r| {
                matches(format!(
                    "{} {} {} {}",
                    r.kind,
                    r.status,
                    r.target.as_deref().unwrap_or(""),
                    r.error.as_deref().unwrap_or("")
                ))
            })
            .cloned()
            .collect();
        match self.sort_order {
            SortOrder::Newest => self
                .monitor_runs
                .sort_by_key(|r| std::cmp::Reverse(r.started_at_ms)),
            SortOrder::Name => self.monitor_runs.sort_by(|a, b| {
                a.kind
                    .cmp(&b.kind)
                    .then(b.started_at_ms.cmp(&a.started_at_ms))
            }),
        }

        // Network events.
        self.network_events = self
            .network_events_all
            .iter()
            .filter(|e| {
                matches(format!(
                    "{} {} {} {} {}",
                    e.severity,
                    e.kind,
                    e.subject_type.as_deref().unwrap_or(""),
                    e.subject_id.as_deref().unwrap_or(""),
                    e.message
                ))
            })
            .cloned()
            .collect();
        match self.sort_order {
            SortOrder::Newest => self
                .network_events
                .sort_by_key(|e| std::cmp::Reverse(e.observed_at_ms)),
            SortOrder::Name => self
                .network_events
                .sort_by(|a, b| a.message.cmp(&b.message)),
        }
        if self.network_events.is_empty() {
            self.selected_event = 0;
        } else if self.selected_event >= self.network_events.len() {
            self.selected_event = self.network_events.len() - 1;
        }
    }

    /// Short hint for list titles: active filter and sort order.
    pub fn list_hint(&self) -> String {
        let mut parts = vec![format!("sort: {}", self.sort_order.as_str())];
        if !self.filter.trim().is_empty() {
            parts.push(format!("filter: '{}'", self.filter.trim()));
        }
        if self.stale_only {
            parts.push("stale only".to_string());
        }
        format!(" [{}]", parts.join(" | "))
    }

    pub fn handle_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::Input(key) => self.handle_key(key),
            AppEvent::Tick => self.on_tick(),
            AppEvent::ActionFinished { kind, result } => self.finish_action(kind, result),
            AppEvent::Notice(message) => self.status = message,
            AppEvent::DevicesLoaded(result) => match result {
                Ok(devices) => {
                    self.devices_all = devices;
                    self.apply_filter();
                    self.loading = false;
                    self.status = format!("{} device(s)", self.devices.len());
                    if self.view == View::DeviceDetail {
                        self.load_selected_device_detail();
                    }
                }
                Err(error) => {
                    self.loading = false;
                    self.status = format!("Failed to load devices: {error}");
                }
            },
            AppEvent::DeviceDetailLoaded(result) => match *result {
                Ok(Some(detail)) => {
                    self.device_details_cache
                        .insert(detail.summary.id, detail.clone());
                    self.device_detail = Some(detail);
                    self.status = "Device detail loaded".to_string();
                }
                Ok(None) => {
                    self.device_detail = None;
                    self.status = "Device not found".to_string();
                }
                Err(error) => {
                    self.status = format!("Failed to load device detail: {error}");
                }
            },
            AppEvent::SessionsLoaded(result) => {
                if let Ok(sessions) = result {
                    self.sessions_count = sessions.len();
                }
            }
            AppEvent::NetworkContextLoaded(result) => {
                if let Ok(ctx) = result {
                    self.interface_count = ctx.interfaces.len();
                    self.default_gateway = ctx.default_gateway.map(|ip| ip.to_string());
                }
            }
            AppEvent::DnsHistoryLoaded(result) => {
                if let Ok(items) = result {
                    self.dns_all = items;
                    self.apply_filter();
                }
            }
            AppEvent::RouteHistoryLoaded(result) => {
                if let Ok(items) = result {
                    self.routes_all = items;
                    self.apply_filter();
                }
            }
            AppEvent::MonitorRunsLoaded(result) => {
                if let Ok(items) = result {
                    self.monitor_runs_all = items;
                    self.apply_filter();
                }
            }
            AppEvent::NetworkEventsLoaded(result) => {
                if let Ok(items) = result {
                    self.network_events_all = items;
                    self.apply_filter();
                }
            }
            AppEvent::MapLoaded(result) => {
                if let Ok(map) = *result {
                    self.segment_map = Some(map);
                }
            }
            AppEvent::ChangesLoaded(result) => {
                if let Ok(report) = *result {
                    self.change_report = report;
                }
            }
            AppEvent::ImportPreviewLoaded(result) => match *result {
                Ok((path, report, full)) => {
                    self.running_action = None;
                    self.transfer_message = format!(
                        "Preview of {}: {} record(s) would be imported, {} conflict(s) — press a to apply",
                        path.display(),
                        report.imported_total(),
                        report.conflicts.len()
                    );
                    self.status = self.transfer_message.clone();
                    self.import_preview = Some(ImportPreview { path, report, full });
                }
                Err(error) => {
                    self.running_action = None;
                    self.transfer_message = format!("Preview failed: {error}");
                    self.status = self.transfer_message.clone();
                }
            },
        }
    }

    fn on_tick(&mut self) {
        self.ticks = self.ticks.wrapping_add(1);
        if let Some(running) = &self.running_action {
            const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
            let spinner = SPINNER[(self.ticks as usize / 2) % SPINNER.len()];
            let elapsed_s = ((now_ms() - running.started_ms).max(0) / 1000) as u64;
            self.status = format!("{spinner} {}… {}s (x to cancel)", running.label, elapsed_s);
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        match self.input_mode {
            InputMode::Filter => {
                self.handle_filter_key(key);
                return;
            }
            InputMode::Prompt(purpose) => {
                self.handle_prompt_key(key, purpose);
                return;
            }
            InputMode::Normal => {}
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('r') => self.refresh_all(),
            KeyCode::Char('d') => self.start_scan(),
            KeyCode::Char('m') => self.start_monitor_scan(),
            KeyCode::Char('n') => self.begin_prompt(PromptPurpose::DnsQuery),
            KeyCode::Char('t') => self.begin_prompt(PromptPurpose::RouteTarget),
            KeyCode::Char('e') => self.begin_prompt(PromptPurpose::ExportPath),
            KeyCode::Char('i') => self.begin_prompt(PromptPurpose::ImportPath),
            KeyCode::Char('f') if self.view == View::Transfer => {
                self.import_full = !self.import_full;
                self.import_preview = None;
                self.transfer_message = format!(
                    "Full merge: {} (preview cleared)",
                    if self.import_full { "on" } else { "off" }
                );
                self.status = self.transfer_message.clone();
            }
            KeyCode::Char('a') if self.view == View::Transfer => self.start_import_apply(),
            KeyCode::Char('x') => self.cancel_action(),
            KeyCode::Tab => self.next_view(),
            KeyCode::BackTab => self.prev_view(),
            KeyCode::Char('1') => self.set_view(View::Dashboard),
            KeyCode::Char('2') => self.set_view(View::Devices),
            KeyCode::Char('3') => self.set_view(View::DeviceDetail),
            KeyCode::Char('4') => self.set_view(View::Map),
            KeyCode::Char('5') => self.set_view(View::Dns),
            KeyCode::Char('6') => self.set_view(View::Routes),
            KeyCode::Char('7') => self.set_view(View::Monitoring),
            KeyCode::Char('8') => self.set_view(View::History),
            KeyCode::Char('9') => self.set_view(View::Transfer),
            KeyCode::Char('0') => self.set_view(View::Settings),
            KeyCode::Char('/') => {
                self.input_mode = InputMode::Filter;
                self.status =
                    "Filter mode: type to search the lists, Enter/Esc to exit, Backspace to delete"
                        .to_string();
            }
            KeyCode::Char('s') => {
                self.stale_only = !self.stale_only;
                self.apply_filter();
                self.status = if self.stale_only {
                    "Showing stale devices only".to_string()
                } else {
                    "Showing all devices".to_string()
                };
            }
            KeyCode::Char('o') => {
                self.sort_order = self.sort_order.toggled();
                self.apply_filter();
                self.status = format!("Sort order: {}", self.sort_order.as_str());
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Home => {
                self.selected_device = 0;
                self.scroll = 0;
            }
            KeyCode::End => {
                if !self.devices.is_empty() {
                    self.selected_device = self.devices.len() - 1;
                }
            }
            KeyCode::Enter => {
                if self.view == View::Devices {
                    self.set_view(View::DeviceDetail);
                }
            }
            KeyCode::Esc if self.view == View::DeviceDetail => {
                self.set_view(View::Devices);
            }
            _ => {}
        }
    }

    fn begin_prompt(&mut self, purpose: PromptPurpose) {
        if self.running_action.is_some() {
            self.status = "Wait for the running action (x to cancel)".to_string();
            return;
        }
        self.prompt_buffer.clear();
        self.input_mode = InputMode::Prompt(purpose);
        self.status = match purpose {
            PromptPurpose::DnsQuery => {
                "DNS query: type a name, Enter to run, Esc to cancel".to_string()
            }
            PromptPurpose::RouteTarget => {
                "Route trace: type a target, Enter to run, Esc to cancel".to_string()
            }
            PromptPurpose::ExportPath => {
                self.prompt_buffer = default_export_path(&self.config);
                "Export to path: Enter writes, Esc cancels".to_string()
            }
            PromptPurpose::ImportPath => {
                "Import preview: type a JSON export path, Enter to preview, Esc cancels".to_string()
            }
        };
    }

    fn handle_prompt_key(&mut self, key: KeyEvent, purpose: PromptPurpose) {
        match key.code {
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
                self.status = "Cancelled".to_string();
            }
            KeyCode::Enter => {
                let value = self.prompt_buffer.trim().to_string();
                self.input_mode = InputMode::Normal;
                if value.is_empty() {
                    self.status = "Nothing entered".to_string();
                    return;
                }
                match purpose {
                    PromptPurpose::DnsQuery => self.start_dns_query(&value),
                    PromptPurpose::RouteTarget => self.start_route_trace(&value),
                    PromptPurpose::ExportPath => self.start_export(&value),
                    PromptPurpose::ImportPath => self.start_import_preview(&value),
                }
            }
            KeyCode::Backspace => {
                self.prompt_buffer.pop();
            }
            KeyCode::Char(c) => self.prompt_buffer.push(c),
            _ => {}
        }
    }

    fn handle_filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                self.input_mode = InputMode::Normal;
                self.status = format!(
                    "Filter: '{}'{} ({} device(s), {} DNS, {} route(s), {} event(s))",
                    self.filter,
                    if self.stale_only { " [stale]" } else { "" },
                    self.devices.len(),
                    self.dns_measurements.len(),
                    self.route_runs.len(),
                    self.network_events.len()
                );
            }
            KeyCode::Backspace => {
                self.filter.pop();
                self.apply_filter();
            }
            KeyCode::Char(c) => {
                self.filter.push(c);
                self.apply_filter();
            }
            _ => {}
        }
    }

    fn set_view(&mut self, view: View) {
        self.view = view;
        self.scroll = 0;
        if view == View::DeviceDetail {
            self.load_selected_device_detail();
        }
    }

    fn next_view(&mut self) {
        let views = View::all();
        let idx = views.iter().position(|v| *v == self.view).unwrap_or(0);
        self.set_view(views[(idx + 1) % views.len()]);
    }

    fn prev_view(&mut self) {
        let views = View::all();
        let idx = views.iter().position(|v| *v == self.view).unwrap_or(0);
        self.set_view(views[(idx + views.len() - 1) % views.len()]);
    }

    fn move_selection(&mut self, delta: i32) {
        if matches!(self.view, View::Devices | View::DeviceDetail) && !self.devices.is_empty() {
            let len = self.devices.len() as i32;
            let current = self.selected_device as i32;
            let next = (current + delta).clamp(0, len - 1) as usize;
            self.selected_device = next;
            if self.view == View::DeviceDetail {
                self.load_selected_device_detail();
            }
        } else if self.view == View::Monitoring && !self.network_events.is_empty() {
            let len = self.network_events.len() as i32;
            let next = (self.selected_event as i32 + delta).clamp(0, len - 1) as usize;
            self.selected_event = next;
        } else {
            // Scroll for text-heavy views
            let next = (self.scroll as i32 + delta).max(0) as u16;
            self.scroll = next;
        }
    }

    pub fn selected_device_summary(&self) -> Option<&DeviceSummary> {
        self.devices.get(self.selected_device)
    }
}

/// Default export destination: a timestamped file in the current directory.
fn default_export_path(config: &Config) -> String {
    let dir = std::env::current_dir().unwrap_or_else(|_| config.paths.data_dir.clone());
    dir.join(format!("netatlas-export-{}.json", now_ms()))
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Paths;
    use std::path::PathBuf;

    fn test_config() -> Config {
        Config {
            paths: Paths {
                config_dir: PathBuf::new(),
                data_dir: PathBuf::new(),
            },
            db_path: PathBuf::from(":memory:"),
            max_hosts: 1_024,
            concurrency: 8,
            timeout_ms: 1_000,
            dns_timeout_ms: 1_500,
        }
    }

    fn app() -> App {
        let (tx, _rx) = mpsc::unbounded_channel();
        App::new(test_config(), tx).unwrap()
    }

    fn key(code: KeyCode) -> AppEvent {
        AppEvent::Input(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn prompt_opens_types_and_cancels() {
        let mut app = app();
        app.handle_event(key(KeyCode::Char('n')));
        assert_eq!(app.input_mode, InputMode::Prompt(PromptPurpose::DnsQuery));

        for c in ['e', 'x', 'a', 'm', 'p', 'l', 'e'] {
            app.handle_event(key(KeyCode::Char(c)));
        }
        assert_eq!(app.prompt_buffer, "example");

        app.handle_event(key(KeyCode::Backspace));
        assert_eq!(app.prompt_buffer, "exampl");

        app.handle_event(key(KeyCode::Esc));
        assert_eq!(app.input_mode, InputMode::Normal);
    }

    #[test]
    fn route_prompt_uses_route_purpose() {
        let mut app = app();
        app.handle_event(key(KeyCode::Char('t')));
        assert_eq!(
            app.input_mode,
            InputMode::Prompt(PromptPurpose::RouteTarget)
        );
        app.handle_event(key(KeyCode::Esc));
    }

    #[test]
    fn only_one_action_runs_at_a_time_and_can_be_cancelled() {
        let mut app = app();
        assert!(app.begin_action("first".into()).is_some());
        assert!(app.begin_action("second".into()).is_none());
        assert!(app.status.contains("still running"));

        let cancel = app.running_action.as_ref().unwrap().cancel.clone();
        app.cancel_action();
        assert!(cancel.is_cancelled());
        assert!(app.status.contains("Cancelling"));
    }

    #[test]
    fn cancel_without_action_is_harmless() {
        let mut app = app();
        app.handle_event(key(KeyCode::Char('x')));
        assert!(app.running_action.is_none());
        assert_eq!(app.status, "Nothing to cancel");
    }

    #[test]
    fn tick_keeps_status_when_idle() {
        let mut app = app();
        app.status = "idle".to_string();
        app.handle_event(AppEvent::Tick);
        assert_eq!(app.status, "idle");
        assert_eq!(app.ticks, 1);
    }

    fn event_row(message: &str, observed_at_ms: i64) -> NetworkEventRow {
        NetworkEventRow {
            id: message.to_string(),
            run_id: None,
            kind: "change".to_string(),
            severity: "info".to_string(),
            subject_type: None,
            subject_id: None,
            message: message.to_string(),
            details_json: "{}".to_string(),
            observed_at_ms,
        }
    }

    #[test]
    fn filter_and_sort_apply_to_events() {
        let mut app = app();
        app.network_events_all = vec![
            event_row("beta event", 2_000),
            event_row("alpha event", 1_000),
        ];

        app.apply_filter();
        assert_eq!(app.network_events[0].message, "beta event"); // newest first

        app.sort_order = SortOrder::Name;
        app.apply_filter();
        assert_eq!(app.network_events[0].message, "alpha event");

        app.filter = "BETA".to_string(); // case-insensitive
        app.apply_filter();
        assert_eq!(app.network_events.len(), 1);
        assert_eq!(app.network_events[0].message, "beta event");
    }

    #[test]
    fn monitoring_selection_moves_and_clamps() {
        let mut app = app();
        app.view = View::Monitoring;
        app.network_events_all = vec![
            event_row("beta event", 2_000),
            event_row("alpha event", 1_000),
        ];
        app.apply_filter();
        assert_eq!(app.selected_event, 0);

        app.handle_event(key(KeyCode::Down));
        assert_eq!(app.selected_event, 1);
        app.handle_event(key(KeyCode::Down));
        assert_eq!(app.selected_event, 1); // clamped at the last event
        app.handle_event(key(KeyCode::Up));
        assert_eq!(app.selected_event, 0);

        // Filtering out the selected row clamps the selection.
        app.selected_event = 1;
        app.filter = "beta".to_string();
        app.apply_filter();
        assert_eq!(app.network_events.len(), 1);
        assert_eq!(app.selected_event, 0);
    }

    #[test]
    fn list_hint_reports_sort_and_filter() {
        let mut app = app();
        assert_eq!(app.list_hint(), " [sort: newest]");
        app.filter = "foo".to_string();
        app.sort_order = SortOrder::Name;
        assert_eq!(app.list_hint(), " [sort: name | filter: 'foo']");
    }

    #[test]
    fn export_prompt_prefills_a_path() {
        let mut app = app();
        app.handle_event(key(KeyCode::Char('e')));
        assert_eq!(app.input_mode, InputMode::Prompt(PromptPurpose::ExportPath));
        assert!(app.prompt_buffer.contains("netatlas-export-"));
        app.handle_event(key(KeyCode::Esc));
        assert_eq!(app.input_mode, InputMode::Normal);
    }

    #[test]
    fn import_preview_and_full_toggle_flow() {
        let mut app = app();
        app.set_view(View::Transfer);
        app.handle_event(key(KeyCode::Char('f')));
        assert!(app.import_full);
        assert!(app.import_preview.is_none());

        app.handle_event(key(KeyCode::Char('a'))); // nothing to apply
        assert!(app.transfer_message.contains("No preview"));

        app.handle_event(key(KeyCode::Char('i')));
        assert_eq!(app.input_mode, InputMode::Prompt(PromptPurpose::ImportPath));
        app.handle_event(key(KeyCode::Esc));
    }
}
