//! TUI rendering.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, List, ListItem, Paragraph, Row, Table, Tabs, Wrap};

use crate::domain::{ChangeKind, InferenceStatus};
use crate::infrastructure::storage::NetworkEventRow;

use super::app::{App, InputMode, PromptPurpose, View};

pub fn draw(frame: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(frame.area());

    draw_tabs(frame, app, chunks[0]);
    match app.view {
        View::Dashboard => draw_dashboard(frame, app, chunks[1]),
        View::Devices => draw_devices(frame, app, chunks[1]),
        View::DeviceDetail => draw_device_detail(frame, app, chunks[1]),
        View::Map => draw_map(frame, app, chunks[1]),
        View::Dns => draw_dns(frame, app, chunks[1]),
        View::Routes => draw_routes(frame, app, chunks[1]),
        View::Monitoring => draw_monitoring(frame, app, chunks[1]),
        View::History => draw_history(frame, app, chunks[1]),
        View::Transfer => draw_transfer(frame, app, chunks[1]),
        View::Settings => draw_settings(frame, app, chunks[1]),
    }
    draw_status(frame, app, chunks[2]);
}

fn draw_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let titles: Vec<Line> = View::all().iter().map(|v| Line::from(v.title())).collect();
    let selected = View::all().iter().position(|v| *v == app.view).unwrap_or(0);
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title("NetAtlas"))
        .select(selected)
        .highlight_style(Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED));
    frame.render_widget(tabs, area);
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect) {
    let help = match app.input_mode {
        InputMode::Filter => {
            "Type to filter devices | Enter/Esc: apply & exit filter | Backspace: delete"
        }
        InputMode::Prompt(PromptPurpose::DnsQuery) => {
            "Type a DNS name | Enter: resolve | Esc: cancel"
        }
        InputMode::Prompt(PromptPurpose::RouteTarget) => {
            "Type an IP or hostname | Enter: trace route | Esc: cancel"
        }
        InputMode::Prompt(PromptPurpose::ExportPath) => {
            "Edit the export path | Enter: write JSON export | Esc: cancel"
        }
        InputMode::Prompt(PromptPurpose::ImportPath) => {
            "Edit the import path | Enter: dry-run preview | Esc: cancel"
        }
        InputMode::Normal => {
            "q quit | r refresh | Tab/1-9/0 views | / filter | o sort | s stale | d scan | m monitor | n dns | t route | x cancel | ↑↓/jk/Pg scroll | Enter detail | Esc back"
        }
    };
    let status_line = match app.input_mode {
        InputMode::Filter => format!("Filter: {}▌", app.filter),
        InputMode::Prompt(PromptPurpose::DnsQuery) => format!("DNS name: {}▌", app.prompt_buffer),
        InputMode::Prompt(PromptPurpose::RouteTarget) => {
            format!("Route target: {}▌", app.prompt_buffer)
        }
        InputMode::Prompt(PromptPurpose::ExportPath) => {
            format!("Export path: {}▌", app.prompt_buffer)
        }
        InputMode::Prompt(PromptPurpose::ImportPath) => {
            format!("Import path: {}▌", app.prompt_buffer)
        }
        InputMode::Normal => app.status.clone(),
    };
    let status_style = if app.running_action.is_some() {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    let text = vec![
        Line::from(Span::styled(status_line, status_style)),
        Line::from(Span::styled(
            help,
            Style::default().add_modifier(Modifier::DIM),
        )),
    ];
    let p = Paragraph::new(text)
        .block(Block::default().borders(Borders::ALL).title("Status"))
        .wrap(Wrap { trim: true });
    frame.render_widget(p, area);
}

fn draw_dashboard(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let stale = app
        .devices_all
        .iter()
        .filter(|d| d.freshness.is_stale())
        .count();
    let summary = vec![
        Line::from(format!("Devices (all): {}", app.devices_all.len())),
        Line::from(format!("Devices (shown): {}", app.devices.len())),
        Line::from(format!("Stale devices: {stale}")),
        Line::from(format!("Scan sessions: {}", app.sessions_count)),
        Line::from(format!("Interfaces: {}", app.interface_count)),
        Line::from(format!(
            "Default gateway: {}",
            app.default_gateway.as_deref().unwrap_or("unknown")
        )),
        Line::from(format!(
            "DNS measurements (recent): {}",
            app.dns_measurements.len()
        )),
        Line::from(format!("Route runs (recent): {}", app.route_runs.len())),
        Line::from(format!("Monitor runs (recent): {}", app.monitor_runs.len())),
        Line::from(format!(
            "Network events (recent): {}",
            app.network_events.len()
        )),
        Line::from(""),
        Line::from(format!(
            "List filter: '{}'{} | sort: {}",
            app.filter,
            if app.stale_only { " (stale only)" } else { "" },
            app.sort_order.as_str()
        )),
        Line::from(
            "Data is read from local DB/services. Stale is not 'offline'; unknown is valid.",
        ),
    ];
    let left = Paragraph::new(summary)
        .block(Block::default().borders(Borders::ALL).title("Overview"))
        .wrap(Wrap { trim: true });
    frame.render_widget(left, cols[0]);

    let recent: Vec<ListItem> =
        app.devices
            .iter()
            .take(20)
            .map(|d| {
                let ip = d.ips.first().cloned().unwrap_or_else(|| "-".to_string());
                let name =
                    d.hostnames.first().cloned().unwrap_or_else(|| {
                        d.label.clone().unwrap_or_else(|| "unnamed".to_string())
                    });
                ListItem::new(format!("{ip}  {name}  [{}]", freshness_label(d)))
            })
            .collect();
    let right = List::new(if recent.is_empty() {
        vec![ListItem::new(
            "No devices match current filter/data. Run `netatlas discover` or press r.",
        )]
    } else {
        recent
    })
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("Devices{}", app.list_hint())),
    );
    frame.render_widget(right, cols[1]);
}

fn draw_devices(frame: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(vec![
        "IP",
        "Hostname",
        "MAC",
        "Manufacturer",
        "OS",
        "Freshness",
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));

    let visible_height = area.height.saturating_sub(4) as usize; // borders+header
    let start = if app.devices.is_empty() {
        0
    } else {
        app.selected_device
            .saturating_sub(visible_height.saturating_sub(1))
            .min(app.devices.len().saturating_sub(1))
    };
    let end = (start + visible_height.max(1)).min(app.devices.len());

    let rows: Vec<Row> = app.devices[start..end]
        .iter()
        .enumerate()
        .map(|(offset, d)| {
            let i = start + offset;
            let mut row = Row::new(vec![
                Cell::from(d.ips.first().cloned().unwrap_or_else(|| "-".into())),
                Cell::from(
                    d.hostnames
                        .first()
                        .cloned()
                        .unwrap_or_else(|| d.label.clone().unwrap_or_else(|| "-".into())),
                ),
                Cell::from(d.macs.first().cloned().unwrap_or_else(|| "-".into())),
                Cell::from(inference_text(&d.manufacturer.value, d.manufacturer.status)),
                Cell::from(inference_text(&d.os.value, d.os.status)),
                Cell::from(freshness_label(d)),
            ]);
            if i == app.selected_device {
                row = row.style(Style::default().add_modifier(Modifier::REVERSED));
            }
            row
        })
        .collect();

    let title = format!(
        "Devices {}/{} (Enter detail, / filter, s stale-only)",
        if app.devices.is_empty() {
            0
        } else {
            app.selected_device + 1
        },
        app.devices.len()
    );
    let table = if rows.is_empty() {
        Table::new(
            vec![Row::new(vec![
                Cell::from("No devices. Run `netatlas discover` then press r."),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ])],
            [
                Constraint::Length(16),
                Constraint::Percentage(25),
                Constraint::Length(18),
                Constraint::Percentage(20),
                Constraint::Percentage(15),
                Constraint::Length(12),
            ],
        )
    } else {
        Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Percentage(25),
                Constraint::Length(18),
                Constraint::Percentage(20),
                Constraint::Percentage(15),
                Constraint::Length(12),
            ],
        )
    }
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(table, area);
}

fn draw_device_detail(frame: &mut Frame, app: &App, area: Rect) {
    let Some(summary) = app.selected_device_summary() else {
        let p = Paragraph::new("No device selected.").block(
            Block::default()
                .borders(Borders::ALL)
                .title("Device Detail"),
        );
        frame.render_widget(p, area);
        return;
    };

    let mut lines = Vec::new();
    lines.push(Line::from(format!("ID: {}", summary.id)));
    lines.push(Line::from(format!(
        "Label: {}",
        summary.label.as_deref().unwrap_or("-")
    )));
    lines.push(Line::from(format!(
        "IPs: {}",
        if summary.ips.is_empty() {
            "-".to_string()
        } else {
            summary.ips.join(", ")
        }
    )));
    lines.push(Line::from(format!(
        "MACs: {}",
        if summary.macs.is_empty() {
            "-".to_string()
        } else {
            summary.macs.join(", ")
        }
    )));
    lines.push(Line::from(format!(
        "Hostnames: {}",
        if summary.hostnames.is_empty() {
            "-".to_string()
        } else {
            summary.hostnames.join(", ")
        }
    )));
    lines.push(Line::from(format!(
        "Freshness: {} (not an offline determination)",
        freshness_label(summary)
    )));
    lines.push(Line::from(""));
    lines.push(Line::from("Inferences (evidence-based):"));
    push_inference(&mut lines, "Manufacturer", &summary.manufacturer);
    push_inference(&mut lines, "Category", &summary.category);
    push_inference(&mut lines, "OS", &summary.os);
    push_inference(&mut lines, "Model", &summary.model);

    if let Some(detail) = &app.device_detail {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "Identifiers: {}",
            detail.identifiers.len()
        )));
        for id in detail.identifiers.iter() {
            lines.push(Line::from(format!(
                "  - {} = {} ({}, {})",
                id.kind.as_str(),
                id.value,
                id.source.as_str(),
                id.confidence.as_str()
            )));
            if id.kind == crate::domain::IdentifierKind::TlsCertificate {
                lines.push(Line::from(format!(
                    "      port={} subject={} issuer={} self_signed={} merge_eligible={}",
                    json_detail(&id.details, "port"),
                    json_detail(&id.details, "subject"),
                    json_detail(&id.details, "issuer"),
                    json_detail(&id.details, "self_signed"),
                    json_detail(&id.details, "merge_eligible"),
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "Evidence: {}  Observations: {}  Services: {}",
            detail.evidence.len(),
            detail.observations.len(),
            detail.services.len()
        )));
        for ev in detail.evidence.iter() {
            lines.push(Line::from(format!(
                "  [evidence] {} = {} (source {}, conf {})",
                ev.property.as_str(),
                value_brief(&ev.candidate),
                ev.source.as_str(),
                ev.confidence.as_str()
            )));
        }
        if !detail.services.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from("Services:"));
            for svc in &detail.services {
                lines.push(Line::from(format!(
                    "  - {}/{} proto={} product={} version={}",
                    svc.port,
                    svc.transport.as_str(),
                    svc.protocol.as_deref().unwrap_or("-"),
                    svc.product.as_deref().unwrap_or("-"),
                    svc.version.as_deref().unwrap_or("-"),
                )));
                if let Some(tls) = &svc.tls {
                    lines.push(Line::from(format!(
                        "      tls {} alpn={} subject={} issuer={} self_signed={}",
                        tls.version.as_deref().unwrap_or("-"),
                        tls.alpn.as_deref().unwrap_or("-"),
                        tls.subject.as_deref().unwrap_or("-"),
                        tls.issuer.as_deref().unwrap_or("-"),
                        tls.self_signed
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                    )));
                }
            }
        }
    } else {
        lines.push(Line::from(""));
        lines.push(Line::from("Loading detail… (press r to refresh)"));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Device Detail (Esc back, ↑↓ scroll)"),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    frame.render_widget(p, area);
}

fn draw_map(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines = Vec::new();
    if let Some(map) = &app.segment_map {
        lines.push(Line::from(map.note.clone()));
        lines.push(Line::from(""));
        if map.segments.is_empty() {
            lines.push(Line::from("No known segments recorded yet."));
        }
        for seg in &map.segments {
            lines.push(Line::from(format!(
                "Segment: {} on {} (gateway: {}, devices: {}, freshness: {})",
                seg.prefix,
                seg.interface,
                seg.gateway
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "-".into()),
                seg.devices.len(),
                if seg.freshness.is_stale() {
                    "stale"
                } else {
                    "fresh"
                }
            )));
            for d in seg.devices.iter().take(50) {
                let ip = d.ips.first().cloned().unwrap_or_else(|| "-".into());
                let name = d
                    .hostnames
                    .first()
                    .cloned()
                    .unwrap_or_else(|| d.label.clone().unwrap_or_else(|| "unnamed".into()));
                lines.push(Line::from(format!(
                    "  - {ip}  {name}  [{}]",
                    freshness_label(d)
                )));
            }
            if seg.devices.len() > 50 {
                lines.push(Line::from(format!("  … {} more", seg.devices.len() - 50)));
            }
            lines.push(Line::from(""));
        }
        if !map.unassigned.is_empty() {
            lines.push(Line::from(format!(
                "Unassigned devices: {}",
                map.unassigned.len()
            )));
            for d in map.unassigned.iter().take(30) {
                let ip = d.ips.first().cloned().unwrap_or_else(|| "-".into());
                let name = d.label.clone().unwrap_or_else(|| "unnamed".into());
                lines.push(Line::from(format!("  - {ip}  {name}")));
            }
        }
    } else {
        lines.push(Line::from("Loading map… (press r to refresh)"));
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Map (logical segment view, ↑↓ scroll)"),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    frame.render_widget(p, area);
}

fn draw_dns(frame: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(vec!["Time", "Name", "Type", "Resolver", "Outcome", "ms"])
        .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .dns_measurements
        .iter()
        .take(200)
        .map(|m| {
            Row::new(vec![
                Cell::from(crate::domain::time::format_short(m.queried_at_ms)),
                Cell::from(m.query.name.clone()),
                Cell::from(m.query.record_type.as_str().to_string()),
                Cell::from(m.resolver.label.clone()),
                Cell::from(m.outcome.as_str().to_string()),
                Cell::from(m.elapsed_ms.to_string()),
            ])
        })
        .collect();
    let table = if rows.is_empty() {
        Table::new(
            vec![Row::new(vec![
                Cell::from("No DNS measurements yet. Use `netatlas dns query ...` then refresh."),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ])],
            [
                Constraint::Length(20),
                Constraint::Percentage(30),
                Constraint::Length(8),
                Constraint::Percentage(20),
                Constraint::Length(12),
                Constraint::Length(8),
            ],
        )
    } else {
        Table::new(
            rows,
            [
                Constraint::Length(20),
                Constraint::Percentage(30),
                Constraint::Length(8),
                Constraint::Percentage(20),
                Constraint::Length(12),
                Constraint::Length(8),
            ],
        )
    }
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("DNS History (recent){}", app.list_hint())),
    );
    frame.render_widget(table, area);
}

fn draw_routes(frame: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(vec![
        "Time", "Target", "Method", "Status", "Reached", "Hops", "Samples",
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = app
        .route_runs
        .iter()
        .take(200)
        .map(|r| {
            Row::new(vec![
                Cell::from(crate::domain::time::format_short(r.started_at_ms)),
                Cell::from(format!("{} ({})", r.target, r.target_ip)),
                Cell::from(r.method.as_str().to_string()),
                Cell::from(r.status.as_str().to_string()),
                Cell::from(if r.target_reached { "yes" } else { "no" }.to_string()),
                Cell::from(r.hops.len().to_string()),
                Cell::from(r.sample_count().to_string()),
            ])
        })
        .collect();
    let table = if rows.is_empty() {
        Table::new(
            vec![Row::new(vec![
                Cell::from("No route runs yet. Use `netatlas route trace ...` then refresh."),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ])],
            [
                Constraint::Length(20),
                Constraint::Percentage(35),
                Constraint::Length(8),
                Constraint::Length(12),
                Constraint::Length(8),
                Constraint::Length(6),
                Constraint::Length(8),
            ],
        )
    } else {
        Table::new(
            rows,
            [
                Constraint::Length(20),
                Constraint::Percentage(35),
                Constraint::Length(8),
                Constraint::Length(12),
                Constraint::Length(8),
                Constraint::Length(6),
                Constraint::Length(8),
            ],
        )
    }
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(format!(
        "Route History (recent){} — timeouts are measurements, not proof of broken route",
        app.list_hint()
    )));
    frame.render_widget(table, area);
}

fn draw_monitoring(frame: &mut Frame, app: &App, area: Rect) {
    let rows_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(40),
            Constraint::Percentage(35),
            Constraint::Percentage(25),
        ])
        .split(area);

    let run_rows: Vec<Row> = app
        .monitor_runs
        .iter()
        .take(100)
        .map(|r| {
            Row::new(vec![
                Cell::from(crate::domain::time::format_short(r.started_at_ms)),
                Cell::from(r.kind.clone()),
                Cell::from(r.status.clone()),
                Cell::from(r.target.clone().unwrap_or_else(|| "-".into())),
                Cell::from(r.error.clone().unwrap_or_else(|| "-".into())),
            ])
        })
        .collect();
    let runs_table = if run_rows.is_empty() {
        Table::new(
            vec![Row::new(vec![
                Cell::from("No monitor runs yet. Use `netatlas monitor scan ...` then refresh."),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ])],
            [
                Constraint::Length(20),
                Constraint::Length(10),
                Constraint::Length(12),
                Constraint::Percentage(30),
                Constraint::Percentage(40),
            ],
        )
    } else {
        Table::new(
            run_rows,
            [
                Constraint::Length(20),
                Constraint::Length(10),
                Constraint::Length(12),
                Constraint::Percentage(30),
                Constraint::Percentage(40),
            ],
        )
    }
    .header(
        Row::new(vec!["Started", "Kind", "Status", "Target", "Error"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("Monitor Runs (recent){}", app.list_hint())),
    );
    frame.render_widget(runs_table, rows_layout[0]);

    let ev_rows: Vec<Row> = app
        .network_events
        .iter()
        .take(200)
        .enumerate()
        .map(|(index, e)| {
            let mut message = e.message.clone();
            if e.kind == "certificate_changed"
                && let Ok(details) = serde_json::from_str::<serde_json::Value>(&e.details_json)
                && let Some(brief) = certificate_change_brief(&details)
            {
                message.push_str(&format!(" [{brief}]"));
            }
            let row = Row::new(vec![
                Cell::from(crate::domain::time::format_short(e.observed_at_ms)),
                Cell::from(e.severity.clone()),
                Cell::from(e.kind.clone()),
                Cell::from(e.subject_type.clone().unwrap_or_else(|| "-".into())),
                Cell::from(message),
            ]);
            if index == app.selected_event {
                row.style(Style::default().add_modifier(Modifier::REVERSED))
            } else {
                row
            }
        })
        .collect();
    let events_table = if ev_rows.is_empty() {
        Table::new(
            vec![Row::new(vec![
                Cell::from("No network events recorded."),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ])],
            [
                Constraint::Length(20),
                Constraint::Length(10),
                Constraint::Length(16),
                Constraint::Length(12),
                Constraint::Percentage(50),
            ],
        )
    } else {
        Table::new(
            ev_rows,
            [
                Constraint::Length(20),
                Constraint::Length(10),
                Constraint::Length(16),
                Constraint::Length(12),
                Constraint::Percentage(50),
            ],
        )
    }
    .header(
        Row::new(vec!["Observed", "Severity", "Kind", "Subject", "Message"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        "Network Events (recent){} — change/not-observed are evidence-based",
        app.list_hint()
    )));
    frame.render_widget(events_table, rows_layout[1]);

    let detail_lines = match app.network_events.get(app.selected_event) {
        Some(event) => event_detail_lines(event),
        None => vec![Line::from("No network events recorded.")],
    };
    let detail = Paragraph::new(detail_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Event Detail (↑↓ select)"),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, rows_layout[2]);
}

fn event_detail_lines(event: &NetworkEventRow) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(format!(
            "Kind: {}   Severity: {}",
            event.kind, event.severity
        )),
        Line::from(format!(
            "Subject: {} {}",
            event.subject_type.as_deref().unwrap_or("-"),
            event.subject_id.as_deref().unwrap_or("-")
        )),
        Line::from(format!(
            "Observed: {}",
            crate::domain::time::format_short(event.observed_at_ms)
        )),
        Line::from(format!("Message: {}", event.message)),
    ];
    if let Ok(details) = serde_json::from_str::<serde_json::Value>(&event.details_json)
        && !details.is_null()
    {
        lines.push(Line::from(""));
        lines.push(Line::from("Details:"));
        for line in serde_json::to_string_pretty(&details)
            .unwrap_or_default()
            .lines()
        {
            lines.push(Line::from(line.to_string()));
        }
    }
    lines
}

fn draw_history(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines = Vec::new();
    if let Some(report) = &app.change_report {
        lines.push(Line::from(format!(
            "Current session: {} ({})",
            report.current.id,
            report.current.status.as_str()
        )));
        if let Some(prev) = &report.previous {
            lines.push(Line::from(format!(
                "Previous session: {} ({})",
                prev.id,
                prev.status.as_str()
            )));
        } else {
            lines.push(Line::from("Previous session: none".to_string()));
        }
        lines.push(Line::from(format!("Comparable: {}", report.comparable)));
        if let Some(note) = &report.note {
            lines.push(Line::from(""));
            lines.push(Line::from(format!("Note: {note}")));
        }
        lines.push(Line::from(""));
        if report.events.is_empty() {
            lines.push(Line::from(
                "No change events derived (or comparison unavailable).",
            ));
        } else {
            lines.push(Line::from(format!("Events: {}", report.events.len())));
            for ev in &report.events {
                let mut line = format!(
                    "  - [{}] device {}: {}",
                    ev.kind.as_str(),
                    ev.device_id,
                    ev.summary
                );
                if ev.kind == ChangeKind::CertificateChanged
                    && let Some(brief) = certificate_change_brief(&ev.details)
                {
                    line.push_str(&format!(" [{brief}]"));
                }
                lines.push(Line::from(line));
            }
        }
    } else {
        lines.push(Line::from("Loading history/changes… (press r to refresh)"));
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("History / Changes (latest comparable sessions, ↑↓ scroll)"),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    frame.render_widget(p, area);
}

fn draw_transfer(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines = vec![
        Line::from(format!(
            "Full merge: {} (f toggles; changing it clears the preview)",
            if app.import_full { "on" } else { "off" }
        )),
        Line::from(format!("Status: {}", app.transfer_message)),
        Line::from(""),
        Line::from("Keys: e export to path | i import preview | f full-merge | a apply preview"),
        Line::from(""),
    ];

    if let Some(preview) = &app.import_preview {
        let report = &preview.report;
        lines.push(Line::from(format!(
            "Preview: {} (schema {}, dry-run: {})",
            preview.path.display(),
            report.schema_version,
            report.dry_run
        )));
        for (label, section) in [
            ("DNS", &report.dns),
            ("Routes", &report.routes),
            ("Sessions", &report.sessions),
            ("Devices", &report.devices),
        ] {
            lines.push(Line::from(format!(
                "  {label}: total {} | imported {} | skipped {} | conflicts {} | unsupported {}",
                section.total,
                section.imported,
                section.skipped_existing,
                section.conflicts,
                section.unsupported
            )));
        }
        if report.conflicts.is_empty() {
            lines.push(Line::from("  No conflicts."));
        } else {
            lines.push(Line::from(format!(
                "  Conflicts: {} (nothing conflicting is overwritten)",
                report.conflicts.len()
            )));
            for conflict in report.conflicts.iter().take(20) {
                lines.push(Line::from(format!(
                    "    - {} {}: {}",
                    conflict.kind, conflict.id, conflict.message
                )));
            }
            if report.conflicts.len() > 20 {
                lines.push(Line::from("    …"));
            }
        }
        for note in &report.notes {
            lines.push(Line::from(format!("  note: {note}")));
        }
    } else {
        lines.push(Line::from("No import preview yet."));
    }

    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Transfer (import/export, ↑↓ scroll)"),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    frame.render_widget(p, area);
}

fn draw_settings(frame: &mut Frame, app: &App, area: Rect) {
    let config = &app.config;
    let lines = vec![
        Line::from(Span::styled(
            "Configuration",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("Database:     {}", config.db_path.display())),
        Line::from(format!(
            "Config file:  {}",
            config.config_file_path().display()
        )),
        Line::from(format!(
            "Config dir:   {}",
            config.paths.config_dir.display()
        )),
        Line::from(format!("Data dir:     {}", config.paths.data_dir.display())),
        Line::from(format!(
            "Limits:       max_hosts={} concurrency={} timeout={}ms dns_timeout={}ms",
            config.max_hosts, config.concurrency, config.timeout_ms, config.dns_timeout_ms
        )),
        Line::from(""),
        Line::from(Span::styled(
            "Keybindings",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from("  q / Ctrl-C      quit"),
        Line::from("  Tab / 1-9 / 0   switch view"),
        Line::from("  r               refresh all data"),
        Line::from("  /               filter lists (Enter/Esc to apply)"),
        Line::from("  o               toggle sort (newest / name)"),
        Line::from("  s               stale devices only"),
        Line::from("  d               discovery scan"),
        Line::from("  m               monitored scan"),
        Line::from("  n               DNS query"),
        Line::from("  t               route trace"),
        Line::from("  x               cancel running action"),
        Line::from("  e               export JSON"),
        Line::from("  i               import preview"),
        Line::from("  f / a           toggle full merge / apply preview (Transfer)"),
        Line::from("  ↑↓/jk/Pg        select or scroll"),
        Line::from("  Enter / Esc     open detail / go back"),
        Line::from(""),
        Line::from(Span::styled(
            "Editing settings from the TUI is not implemented: edit the config file and restart.",
            Style::default().add_modifier(Modifier::DIM),
        )),
    ];
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Settings / About (read-only, ↑↓ scroll)"),
        )
        .wrap(Wrap { trim: false })
        .scroll((app.scroll, 0));
    frame.render_widget(p, area);
}

fn freshness_label(d: &crate::domain::DeviceSummary) -> &'static str {
    if d.freshness.is_stale() {
        "stale"
    } else {
        "fresh"
    }
}

fn inference_text(value: &Option<serde_json::Value>, status: InferenceStatus) -> String {
    match value {
        Some(v) => match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        },
        None => format!("Unknown ({})", status.as_str()),
    }
}

fn push_inference(lines: &mut Vec<Line<'_>>, label: &str, view: &crate::domain::InferenceView) {
    let val = inference_text(&view.value, view.status);
    lines.push(Line::from(format!(
        "  {label}: {val} [confidence: {}, status: {}]",
        view.confidence.as_str(),
        view.status.as_str()
    )));
    if let Some(reason) = view.unknown_reason {
        lines.push(Line::from(format!("    reason: {}", reason.as_str())));
    }
}

fn value_brief(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        other => {
            let s = other.to_string();
            if s.len() > 80 {
                format!("{}…", &s[..80])
            } else {
                s
            }
        }
    }
}

fn json_detail(details: &serde_json::Value, key: &str) -> String {
    match details.get(key) {
        Some(serde_json::Value::String(value)) => value.clone(),
        Some(serde_json::Value::Null) | None => "-".to_string(),
        Some(value) => value.to_string(),
    }
}

/// Short "previous -> current" summary for a `certificate_changed` event.
fn certificate_change_brief(details: &serde_json::Value) -> Option<String> {
    let previous = certificate_list(details.get("previous"));
    let current = certificate_list(details.get("current"));
    if previous.is_empty() && current.is_empty() {
        return None;
    }
    Some(format!(
        "{} -> {}",
        certificates_label(&previous),
        certificates_label(&current)
    ))
}

fn certificate_list(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|value| value.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str())
                .map(|value| value.chars().take(8).collect())
                .collect()
        })
        .unwrap_or_default()
}

fn certificates_label(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_string()
    } else {
        values.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use uuid::Uuid;

    use super::draw;
    use crate::application::inventory::ChangeReport;
    use crate::application::model::{ScanScope, SessionRecord, SessionStatus};
    use crate::config::{Config, Paths};
    use crate::domain::{
        ChangeKind, Confidence, DeviceChange, DeviceDetail, DeviceSummary, Freshness,
        IdentifierKind, IdentifierRecord, InferenceStatus, InferenceView, ServiceRecord, Source,
        TlsObservation, Transport, UnknownReason, ids::new_id,
    };
    use crate::infrastructure::storage::NetworkEventRow;
    use crate::tui::app::{App, View};

    fn app() -> App {
        let config = Config {
            paths: Paths {
                config_dir: std::path::PathBuf::from("/tmp/netatlas-config"),
                data_dir: std::path::PathBuf::from("/tmp/netatlas-data"),
            },
            db_path: std::path::PathBuf::from("/tmp/netatlas-data/netatlas.db"),
            max_hosts: 1_024,
            concurrency: 8,
            timeout_ms: 1_000,
            dns_timeout_ms: 1_500,
        };
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        App::new(config, tx).unwrap()
    }

    fn unknown_view() -> InferenceView {
        InferenceView {
            value: None,
            confidence: Confidence::Unknown,
            status: InferenceStatus::Unknown,
            unknown_reason: Some(UnknownReason::NoEvidence),
            rationale: "test fixture".to_string(),
        }
    }

    fn summary(id: Uuid) -> DeviceSummary {
        DeviceSummary {
            id,
            label: None,
            ips: vec!["192.168.1.10".to_string()],
            macs: Vec::new(),
            hostnames: Vec::new(),
            manufacturer: unknown_view(),
            category: unknown_view(),
            os: unknown_view(),
            model: unknown_view(),
            first_seen_ms: 1_000,
            last_seen_ms: 2_000,
            last_session_id: None,
            freshness: Freshness::new(2_000, 2_000, 60_000),
        }
    }

    fn tls_observation() -> TlsObservation {
        TlsObservation {
            port: 443,
            version: Some("TLSv1.3".to_string()),
            alpn: Some("http/1.1".to_string()),
            subject: Some("CN=device.example, O=Example Devices".to_string()),
            issuer: Some("CN=device.example".to_string()),
            subject_organization: Some("Example Devices".to_string()),
            dns_names: vec!["device.example".to_string()],
            not_before_ms: None,
            not_after_ms: None,
            sha256_fingerprint: Some("ab".repeat(32)),
            self_signed: Some(true),
            source_unit: "tls:192.168.1.10:443".to_string(),
        }
    }

    fn detail(id: Uuid) -> DeviceDetail {
        DeviceDetail {
            summary: summary(id),
            identifiers: vec![IdentifierRecord {
                id: new_id(),
                device_id: id,
                kind: IdentifierKind::TlsCertificate,
                value: "ab".repeat(32),
                normalized: "ab".repeat(32),
                source: Source::Tls,
                first_seen_ms: 1_000,
                last_seen_ms: 2_000,
                confidence: Confidence::Low,
                details: serde_json::json!({
                    "port": 443,
                    "subject": "CN=device.example, O=Example Devices",
                    "issuer": "CN=device.example",
                    "self_signed": true,
                    "merge_eligible": false,
                }),
            }],
            evidence: Vec::new(),
            observations: Vec::new(),
            inferences: Vec::new(),
            links: Vec::new(),
            services: vec![ServiceRecord {
                id: new_id(),
                device_id: id,
                ip: "192.168.1.10".parse().unwrap(),
                port: 443,
                transport: Transport::Tcp,
                protocol: Some("https".to_string()),
                product: Some("Example Devices".to_string()),
                version: None,
                banner: Some("nginx/1.24.0".to_string()),
                tls: Some(tls_observation()),
                source: Source::Http,
                observed_at_ms: 1_000,
                details: serde_json::json!({}),
            }],
        }
    }

    fn render(app: &App) -> String {
        let backend = TestBackend::new(260, 80);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let width = buffer.area.width as usize;
        buffer
            .content()
            .chunks(width)
            .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn detail_app() -> App {
        let id = new_id();
        let mut app = app();
        app.view = View::DeviceDetail;
        app.devices = vec![summary(id)];
        app.selected_device = 0;
        app.device_detail = Some(detail(id));
        app
    }

    #[test]
    fn device_detail_renders_certificate_identity_details() {
        let rendered = render(&detail_app());
        assert!(rendered.contains("tls_certificate"));
        assert!(rendered.contains("port=443"));
        assert!(rendered.contains("merge_eligible=false"));
        assert!(rendered.contains("self_signed=true"));
    }

    #[test]
    fn device_detail_renders_tls_service_metadata() {
        let rendered = render(&detail_app());
        assert!(rendered.contains("https"));
        assert!(rendered.contains("TLSv1.3"));
        assert!(rendered.contains("alpn=http/1.1"));
        assert!(rendered.contains("subject=CN=device.example, O=Example Devices"));
    }

    fn session(id: Uuid) -> SessionRecord {
        SessionRecord {
            id,
            scope: ScanScope {
                interface: Some("eth0".to_string()),
                target: Some("192.168.1.0/24".to_string()),
                candidate_count: 254,
                discovered_count: 1,
            },
            methods: Vec::new(),
            started_at_ms: 1_000,
            finished_at_ms: Some(2_000),
            status: SessionStatus::Completed,
            errors: Vec::new(),
            device_count: 1,
        }
    }

    #[test]
    fn history_renders_certificate_change_details() {
        let mut app = app();
        app.view = View::History;
        app.change_report = Some(ChangeReport {
            current: session(Uuid::from_u128(2)),
            previous: Some(session(Uuid::from_u128(1))),
            comparable: true,
            note: None,
            events: vec![DeviceChange {
                session_id: Uuid::from_u128(2),
                device_id: Uuid::from_u128(3),
                kind: ChangeKind::CertificateChanged,
                summary: "TLS certificates changed from none to bb".to_string(),
                details: serde_json::json!({
                    "previous": ["aa".repeat(32)],
                    "current": ["bb".repeat(32)],
                }),
                observed_at_ms: 3_000,
            }],
        });
        let rendered = render(&app);
        assert!(rendered.contains("certificate_changed"));
        assert!(rendered.contains("aaaaaaaa -> bbbbbbbb"));
    }

    #[test]
    fn monitoring_renders_certificate_change_details() {
        let mut app = app();
        app.view = View::Monitoring;
        app.network_events = vec![NetworkEventRow {
            id: "event-1".to_string(),
            run_id: None,
            kind: "certificate_changed".to_string(),
            severity: "change".to_string(),
            subject_type: Some("device".to_string()),
            subject_id: Some(Uuid::from_u128(3).to_string()),
            message: "Device TLS certificate changed".to_string(),
            details_json: serde_json::json!({
                "previous": ["cc".repeat(32)],
                "current": ["dd".repeat(32)],
            })
            .to_string(),
            observed_at_ms: 3_000,
        }];
        let rendered = render(&app);
        assert!(rendered.contains("Device TLS certificate changed"));
        assert!(rendered.contains("cccccccc -> dddddddd"));
        // The detail pane shows the full fingerprints, not just the brief.
        assert!(rendered.contains(&"cc".repeat(32)));
        assert!(rendered.contains(&"dd".repeat(32)));
    }

    #[test]
    fn settings_view_shows_config_and_keybindings() {
        let mut app = app();
        app.view = View::Settings;
        let rendered = render(&app);
        assert!(rendered.contains("Configuration"));
        assert!(rendered.contains("Database:"));
        assert!(rendered.contains("netatlas.db"));
        assert!(rendered.contains("Keybindings"));
        assert!(rendered.contains("discovery scan"));
        assert!(rendered.contains("not implemented"));
    }
}
