use std::io;
use std::time::{Duration, Instant};

use anyhow::Result;
use braid_daemon::ClusterStatusSnapshot;
use braid_proto::{HitlApprovalRecord, HitlDecision, PolitenessMode, TaskRecord};
use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};

pub async fn run_top_tui(api_base: &str) -> Result<()> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut status: Option<ClusterStatusSnapshot> = None;
    let mut tasks: Vec<TaskRecord> = Vec::new();
    let mut approvals: Vec<HitlApprovalRecord> = Vec::new();
    let mut last_err: Option<String> = None;
    let mut last_fetch = Instant::now() - Duration::from_secs(10);

    let res: Result<()> = loop {
        if last_fetch.elapsed() >= Duration::from_secs(1) {
            match fetch_snapshot(&http, api_base).await {
                Ok((st, tk, ap)) => {
                    status = Some(st);
                    tasks = tk;
                    approvals = ap;
                    last_err = None;
                }
                Err(e) => {
                    last_err = Some(format!("Cannot reach {api_base}: {e}"));
                }
            }
            last_fetch = Instant::now();
        }

        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(9),
                    Constraint::Length(10),
                ])
                .split(f.area());

            // Header bar
            let header_text = if let Some(st) = &status {
                format!(
                    " BRAID MESH | {} [{}] | {} nodes | Mode: {:?} | OpenAI: {}/v1 | [1]Auto [2]Harvest [3]DND [q]Quit",
                    st.display_name,
                    st.zone,
                    st.nodes.len(),
                    st.politeness_mode,
                    api_base
                )
            } else {
                format!(
                    " BRAID MESH | {} | [q]Quit",
                    last_err.as_deref().unwrap_or("Connecting...")
                )
            };
            let header = Paragraph::new(Line::from(Span::styled(
                header_text,
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            )))
            .block(Block::default().borders(Borders::ALL).title("Cluster Overview"));
            f.render_widget(header, chunks[0]);

            // Nodes table
            let rows: Vec<Row> = status
                .as_ref()
                .map(|st| {
                    st.nodes
                        .iter()
                        .map(|n| {
                            let t = &n.telemetry;
                            let link = format!("{:?} {}ms", n.link.path_type, n.link.rtt_ms);
                            let ram = format!(
                                "{:.1}/{:.0}G",
                                t.available_ram_mb as f64 / 1024.0,
                                t.total_ram_mb as f64 / 1024.0
                            );
                            let gpu = t
                                .gpus
                                .first()
                                .map(|g| format!("{} {:.0}G", g.backend, g.free_vram_mb as f64 / 1024.0))
                                .unwrap_or_else(|| "-".into());
                            let models = t
                                .warm_models
                                .iter()
                                .take(2)
                                .map(|m| m.name.as_str())
                                .collect::<Vec<_>>()
                                .join(",");
                            Row::new(vec![
                                Cell::from(if n.is_local {
                                    format!("* {}", t.display_name)
                                } else {
                                    t.display_name.clone()
                                }),
                                Cell::from(t.zone.clone()),
                                Cell::from(t.platform.as_str()),
                                Cell::from(link),
                                Cell::from(format!("{:.0}%", t.cpu_usage_pct)),
                                Cell::from(ram),
                                Cell::from(gpu),
                                Cell::from(format!("{}s", t.user_idle_secs)),
                                Cell::from(format!("{:?}", t.politeness_mode)),
                                Cell::from(format!("{}/{}", t.active_tasks, t.max_slots)),
                                Cell::from(if models.is_empty() { "-".into() } else { models }),
                            ])
                        })
                        .collect()
                })
                .unwrap_or_default();

            let table = Table::new(
                rows,
                [
                    Constraint::Length(16),
                    Constraint::Length(8),
                    Constraint::Length(8),
                    Constraint::Length(16),
                    Constraint::Length(6),
                    Constraint::Length(11),
                    Constraint::Length(11),
                    Constraint::Length(7),
                    Constraint::Length(8),
                    Constraint::Length(6),
                    Constraint::Min(14),
                ],
            )
            .header(
                Row::new(vec![
                    "NODE", "ZONE", "OS", "LINK", "CPU", "RAM FREE", "GPU", "IDLE", "MODE",
                    "SLOTS", "WARM MODELS",
                ])
                .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title("Mesh Nodes (LAN / WAN / Relay)"));
            f.render_widget(table, chunks[1]);

            // Bottom split: Recent Tasks & Pending HITL Approvals
            let bottom = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
                .split(chunks[2]);

            let task_lines: Vec<Line> = tasks
                .iter()
                .take(7)
                .map(|t| {
                    Line::from(format!(
                        "[{:?}] {} -> {}",
                        t.status,
                        t.spec.title,
                        t.assigned_node
                            .map(|n| n.short())
                            .unwrap_or_else(|| "pending".into())
                    ))
                })
                .collect();
            let tasks_box = Paragraph::new(task_lines)
                .block(Block::default().borders(Borders::ALL).title("Recent Tasks"));
            f.render_widget(tasks_box, bottom[0]);

            let pending_ap: Vec<Line> = approvals
                .iter()
                .filter(|a| a.decision == HitlDecision::Pending)
                .take(7)
                .map(|a| Line::from(format!("[{}] {}", a.risk_level, a.title)))
                .collect();
            let ap_box = Paragraph::new(if pending_ap.is_empty() {
                vec![Line::from("No pending HITL approvals.")]
            } else {
                pending_ap
            })
            .block(Block::default().borders(Borders::ALL).title("HITL Approvals"));
            f.render_widget(ap_box, bottom[1]);
        })?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
                    KeyCode::Char('1') => {
                        let _ = set_mode(&http, api_base, PolitenessMode::Auto).await;
                        last_fetch = Instant::now() - Duration::from_secs(10);
                    }
                    KeyCode::Char('2') => {
                        let _ = set_mode(&http, api_base, PolitenessMode::Harvest).await;
                        last_fetch = Instant::now() - Duration::from_secs(10);
                    }
                    KeyCode::Char('3') => {
                        let _ = set_mode(&http, api_base, PolitenessMode::Dnd).await;
                        last_fetch = Instant::now() - Duration::from_secs(10);
                    }
                    KeyCode::Char('r') => {
                        last_fetch = Instant::now() - Duration::from_secs(10);
                    }
                    _ => {}
                }
            }
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

async fn fetch_snapshot(
    http: &reqwest::Client,
    api_base: &str,
) -> Result<(ClusterStatusSnapshot, Vec<TaskRecord>, Vec<HitlApprovalRecord>)> {
    let st: ClusterStatusSnapshot = http
        .get(format!("{api_base}/api/v1/status"))
        .send()
        .await?
        .json()
        .await?;
    let tk_val: serde_json::Value = http
        .get(format!("{api_base}/api/v1/tasks"))
        .send()
        .await?
        .json()
        .await?;
    let tasks: Vec<TaskRecord> =
        serde_json::from_value(tk_val.get("tasks").cloned().unwrap_or_default())
            .unwrap_or_default();
    let ap_val: serde_json::Value = http
        .get(format!("{api_base}/api/v1/approvals"))
        .send()
        .await?
        .json()
        .await?;
    let approvals: Vec<HitlApprovalRecord> =
        serde_json::from_value(ap_val.get("approvals").cloned().unwrap_or_default())
            .unwrap_or_default();
    Ok((st, tasks, approvals))
}

async fn set_mode(http: &reqwest::Client, api_base: &str, mode: PolitenessMode) -> Result<()> {
    let _ = http
        .post(format!("{api_base}/api/v1/mode"))
        .json(&serde_json::json!({ "mode": mode }))
        .send()
        .await?;
    Ok(())
}
