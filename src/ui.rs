use crate::config::{AppConfig, JobCtx, JobFinished, LogEvent, LogKind, ToolStatus};
use crate::ghidra::{ghidra_decompile_one, m2c_decompile_one};
use crate::mods::{self, ModInfo};
use crate::pipeline::dispatch_step;
use crate::project::{
    find_decomp, func_index, import_rom, list_projects, load_job_history, read_func_asm,
    read_recomp_source, save_job_history, set_project_lang, FuncEntry, JobRecord, OutputLang,
    Project,
};
use eframe::egui::{self, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{SystemTime, UNIX_EPOCH};

// === Original N64 Recomp Studio Colour Palette (studio-theme-colour-v1.css) ===
const BG: Color32 = Color32::from_rgb(10, 9, 32);           // #0a0920
const HEADER_BG: Color32 = Color32::from_rgb(16, 15, 46);   // #100f2e
const PANEL: Color32 = Color32::from_rgb(21, 20, 54);       // #151436
const PANEL2: Color32 = Color32::from_rgb(28, 27, 71);      // #1c1b47
const CODE_BG: Color32 = Color32::from_rgb(7, 6, 23);       // #070617
const LINE: Color32 = Color32::from_rgb(43, 42, 94);        // #2b2a5e
const LINE2: Color32 = Color32::from_rgb(59, 58, 124);      // #3b3a7c
const TEXT: Color32 = Color32::from_rgb(241, 239, 255);     // #f1efff
const MUTED: Color32 = Color32::from_rgb(169, 166, 214);    // #a9a6d6
const DIM: Color32 = Color32::from_rgb(117, 114, 168);      // #7572a8

const ACCENT: Color32 = Color32::from_rgb(76, 201, 255);    // #4cc9ff
const ACCENT2: Color32 = Color32::from_rgb(177, 140, 255);  // #b18cff
const OK: Color32 = Color32::from_rgb(59, 227, 143);        // #3be38f
const WARN: Color32 = Color32::from_rgb(255, 201, 60);      // #ffc93c
const BAD: Color32 = Color32::from_rgb(255, 93, 115);       // #ff5d73

const N_RED: Color32 = Color32::from_rgb(255, 77, 94);      // #ff4d5e
const N_YELLOW: Color32 = Color32::from_rgb(255, 201, 60);  // #ffc93c
const N_GREEN: Color32 = Color32::from_rgb(47, 208, 122);   // #2fd07a
const N_BLUE: Color32 = Color32::from_rgb(75, 141, 255);    // #4b8dff
const N_PINK: Color32 = Color32::from_rgb(255, 106, 213);   // #ff6ad5

const HERO_BG: Color32 = Color32::from_rgb(54, 41, 138);    // #36298a
const PRIMARY_BTN: Color32 = Color32::from_rgb(124, 77, 255); // #7c4dff
const PLAY_BTN: Color32 = Color32::from_rgb(240, 102, 85);  // warm coral/orange

const RAINBOW: [Color32; 5] = [N_RED, N_YELLOW, N_GREEN, N_BLUE, N_PINK];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Pipeline,
    Decompiler,
    Mods,
    History,
    Settings,
}

pub struct N64StudioApp {
    cfg: AppConfig,
    tools: ToolStatus,
    projects: Vec<Project>,
    selected_id: Option<String>,
    project_filter: String,
    tab: Tab,

    // Decompiler 3-pane browser
    funcs: Vec<FuncEntry>,
    func_filter: String,
    selected_func: Option<usize>,
    asm_cache: String,
    recomp_cache: String,
    decomp_cache: String,

    // Console & job state
    logs: Vec<LogEvent>,
    log_filter: String,
    errors_only: bool,
    log_tx: Sender<LogEvent>,
    log_rx: Receiver<LogEvent>,
    done_tx: Sender<JobFinished>,
    done_rx: Receiver<JobFinished>,
    busy_step: Option<String>,
    last_job_ok: Option<bool>,
    active_ctx: Option<JobCtx>,
    history: Vec<JobRecord>,
    status_banner: String,

    // Mods tab
    mods: Vec<ModInfo>,
    mods_for: Option<PathBuf>,
    mods_dirty: bool,
    selected_mod: Option<String>,
    new_mod_name: String,
    new_mod_author: String,
    merge_with: Option<String>,
}

impl N64StudioApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_original_n64_theme(&cc.egui_ctx);
        let cfg = AppConfig::load();
        let _ = fs::create_dir_all(&cfg.projects_dir);
        let tools = ToolStatus::detect(&cfg);
        let projects = list_projects(&cfg);
        let selected_id = projects.first().map(|p| p.id.clone());
        let history = load_job_history(&cfg);
        let (log_tx, log_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();

        let mut app = Self {
            cfg,
            tools,
            projects,
            selected_id,
            project_filter: String::new(),
            tab: Tab::Pipeline,
            funcs: Vec::new(),
            func_filter: String::new(),
            selected_func: None,
            asm_cache: String::new(),
            recomp_cache: String::new(),
            decomp_cache: String::new(),
            logs: vec![LogEvent {
                kind: LogKind::Ui,
                text: "N64 Recomp Studio ready — pick a game on the left or import a ROM.".into(),
            }],
            log_filter: String::new(),
            errors_only: false,
            log_tx,
            log_rx,
            done_tx,
            done_rx,
            busy_step: None,
            last_job_ok: None,
            active_ctx: None,
            history,
            status_banner: String::new(),
            mods: Vec::new(),
            mods_for: None,
            mods_dirty: true,
            selected_mod: None,
            new_mod_name: String::new(),
            new_mod_author: String::new(),
            merge_with: None,
        };
        app.refresh_funcs();
        app
    }

    fn selected_project(&self) -> Option<&Project> {
        let id = self.selected_id.as_ref()?;
        self.projects.iter().find(|p| &p.id == id)
    }

    fn refresh_projects(&mut self) {
        self.projects = list_projects(&self.cfg);
        if self.selected_id.is_none() || self.selected_project().is_none() {
            self.selected_id = self.projects.first().map(|p| p.id.clone());
        }
        self.refresh_funcs();
    }

    fn refresh_funcs(&mut self) {
        self.funcs.clear();
        self.selected_func = None;
        self.asm_cache.clear();
        self.recomp_cache.clear();
        self.decomp_cache.clear();
        if let Some(proj) = self.selected_project() {
            self.funcs = func_index(&proj.dir);
        }
        // show the first function right away, so the code panes are not empty
        if !self.funcs.is_empty() {
            self.select_func(0);
        }
    }

    fn select_func(&mut self, idx: usize) {
        self.selected_func = Some(idx);
        let Some(proj_dir) = self.selected_project().map(|p| p.dir.clone()) else {
            return;
        };
        if let Some(entry) = self.funcs.get(idx) {
            self.asm_cache = read_func_asm(entry);
            self.recomp_cache = read_recomp_source(&proj_dir, &entry.name)
                .unwrap_or_else(|| "// Not recompiled yet — run Recompile first.".into());
            self.decomp_cache = find_decomp(&proj_dir, &entry.name)
                .and_then(|p| fs::read_to_string(p).ok())
                .ok_or(())
                .unwrap_or_else(|_| "// Not decompiled yet — click Decompile Selected or Decompile All.".into());
        }
    }

    fn spawn_step(&mut self, step: &str) {
        if self.busy_step.is_some() {
            return;
        }
        let step_s = step.to_string();
        let cfg = self.cfg.clone();
        let tools = self.tools.clone();
        let proj_dir = self.selected_project().map(|p| p.dir.clone());
        let proj_title = self
            .selected_project()
            .map(|p| p.title.clone())
            .unwrap_or_else(|| "(Global)".into());

        let ctx = JobCtx::new(self.log_tx.clone());
        self.active_ctx = Some(ctx.clone());
        self.busy_step = Some(step_s.clone());
        self.last_job_ok = None;
        let done_tx = self.done_tx.clone();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.history.push(JobRecord {
            id: format!("job_{}", now),
            kind: step_s.clone(),
            project: proj_title,
            status: "running".into(),
            started_at: now,
            finished_at: None,
            summary: String::new(),
        });

        self.logs.push(LogEvent {
            kind: LogKind::Ui,
            text: format!("▶ Running: {}", step_s),
        });

        std::thread::spawn(move || {
            let res = dispatch_step(&step_s, &ctx, &cfg, &tools, proj_dir.as_deref());
            let (ok, summary) = match res {
                Ok(m) => (true, m),
                Err(e) => {
                    ctx.log(LogKind::Error, format!("ERROR: {}", e));
                    (false, e)
                }
            };
            let _ = done_tx.send(JobFinished {
                step: step_s,
                ok,
                summary,
            });
        });
    }

    fn spawn_decompile_one(&mut self, entry: FuncEntry, use_ghidra: bool) {
        if self.busy_step.is_some() {
            return;
        }
        let Some(proj_dir) = self.selected_project().map(|p| p.dir.clone()) else {
            return;
        };
        let cfg = self.cfg.clone();
        let tools = self.tools.clone();
        let ctx = JobCtx::new(self.log_tx.clone());
        self.active_ctx = Some(ctx.clone());
        let label = if use_ghidra { "ghidra" } else { "m2c" };
        self.busy_step = Some(format!("{}:{}", label, entry.name));
        let done_tx = self.done_tx.clone();

        std::thread::spawn(move || {
            let res = if use_ghidra {
                ghidra_decompile_one(&ctx, &cfg, &tools, &proj_dir, &entry)
            } else {
                m2c_decompile_one(&ctx, &cfg, &tools, &proj_dir, &entry)
            };
            let (ok, summary) = match res {
                Ok(_) => (true, format!("Decompiled {} ({})", entry.name, label)),
                Err(e) => {
                    ctx.log(LogKind::Error, format!("ERROR: {}", e));
                    (false, e)
                }
            };
            let _ = done_tx.send(JobFinished {
                step: "decompile-one".into(),
                ok,
                summary,
            });
        });
    }

    fn import_rom_dialog(&mut self) {
        let picked = rfd::FileDialog::new()
            .add_filter("N64 ROM", &["z64", "n64", "v64", "Z64", "N64", "V64"])
            .pick_file();
        let Some(path) = picked else { return };
        match import_rom(&self.cfg, &path) {
            Ok(proj) => {
                self.status_banner = format!("Imported {}", proj.title);
                self.logs.push(LogEvent {
                    kind: LogKind::Ui,
                    text: format!("Imported ROM -> {}", proj.dir.display()),
                });
                self.selected_id = Some(proj.id.clone());
                self.refresh_projects();
            }
            Err(e) => {
                self.status_banner = format!("Import failed: {}", e);
                self.logs.push(LogEvent {
                    kind: LogKind::Error,
                    text: format!("Import failed: {}", e),
                });
            }
        }
    }

    fn poll_background(&mut self) {
        while let Ok(ev) = self.log_rx.try_recv() {
            self.logs.push(ev);
            if self.logs.len() > 5000 {
                self.logs.drain(0..1000);
            }
        }
        while let Ok(done) = self.done_rx.try_recv() {
            self.busy_step = None;
            self.last_job_ok = Some(done.ok);
            self.active_ctx = None;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if let Some(last) = self.history.last_mut() {
                if last.status == "running" {
                    last.status = if done.ok { "success".into() } else { "failed".into() };
                    last.finished_at = Some(now);
                    last.summary = done.summary.clone();
                }
            }
            save_job_history(&self.cfg, &self.history);
            self.status_banner = done.summary.clone();
            if done.step == "setup-tools" || done.step == "runtime-base" {
                self.tools = ToolStatus::detect(&self.cfg);
            }
            self.mods_dirty = true;
            self.refresh_projects();
            if let Some(idx) = self.selected_func {
                self.select_func(idx);
            }
        }
    }
}

impl eframe::App for N64StudioApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background();
        snap_tick(ctx, &mut self.tab);
        if ctx.cumulative_pass_nr() == 0 {
            if let Ok(want) = std::env::var("N64_SNAP_PROJECT") {
                if let Some(p) = self.projects.iter().find(|p| p.id.contains(&want)) {
                    self.selected_id = Some(p.id.clone());
                    self.refresh_funcs();
                }
            }
        }
        if self.busy_step.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        // === TOP HEADER BAR WITH RAINBOW UNDERLINE ===
        egui::TopBottomPanel::top("header")
            .exact_height(60.0)
            .frame(egui::Frame::NONE.fill(HEADER_BG).inner_margin(Margin::symmetric(16, 0)))
            .show(ctx, |ui| {
                let panel_rect = ui.max_rect();
                ui.horizontal_centered(|ui| {
                    // Multi-colour "64" logo mark
                    draw_n64_logo_mark(ui);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("N64 Recomp Studio")
                                .strong()
                                .size(16.5)
                                .color(TEXT),
                        );
                        ui.label(
                            RichText::new("ROM in -> decompiled C + native PC build out")
                                .size(11.0)
                                .color(MUTED),
                        );
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if styled_small_btn(ui, "Refresh", true).clicked() {
                            self.tools = ToolStatus::detect(&self.cfg);
                        }
                        tool_chip(ui, "Cargo", self.tools.cargo.is_some());
                        tool_chip(ui, "m2c", self.tools.m2c.is_some());
                        tool_chip(ui, "Ghidra", self.tools.ghidra.is_some());
                        tool_chip(ui, "CMake", self.tools.cmake.is_some());
                        tool_chip(ui, "Runtime", self.tools.runtime_ready);
                        tool_chip(ui, "N64Recomp", self.tools.n64recomp.is_some());
                        tool_chip(ui, "Splat", self.tools.splat_ok);
                    });
                });

                // 3px rainbow gradient bar along the bottom of header
                let bar = Rect::from_min_max(
                    Pos2::new(panel_rect.left(), panel_rect.bottom() - 3.0),
                    Pos2::new(panel_rect.right(), panel_rect.bottom()),
                );
                paint_rainbow_strip(ui.painter(), bar);
            });

        // === LEFT SIDEBAR (INDIGO + RAINBOW-CODED GAME CARDS) ===
        egui::SidePanel::left("sidebar")
            .default_width(290.0)
            .min_width(240.0)
            .max_width(380.0)
            .resizable(true)
            .frame(
                egui::Frame::NONE
                    .fill(HEADER_BG)
                    .stroke(Stroke::new(1.0_f32, LINE))
                    .inner_margin(Margin::symmetric(10, 12)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let import_btn = egui::Button::new(
                        RichText::new("+ Import ROM").strong().color(Color32::WHITE),
                    )
                    .fill(PRIMARY_BTN)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(Vec2::new(ui.available_width() - 34.0 - ui.spacing().item_spacing.x, 32.0));
                    if ui.add_enabled(self.busy_step.is_none(), import_btn).clicked() {
                        self.import_rom_dialog();
                    }
                    let ref_btn = egui::Button::new(RichText::new("R").strong().color(TEXT))
                        .fill(PANEL2)
                        .stroke(Stroke::new(1.0_f32, LINE2))
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(34.0, 32.0));
                    if ui.add(ref_btn).on_hover_text("Refresh projects").clicked() {
                        self.refresh_projects();
                    }
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let half = (ui.available_width() - ui.spacing().item_spacing.x) / 2.0;
                    if ui
                        .add_enabled(
                            self.busy_step.is_none(),
                            egui::Button::new(RichText::new("Setup Tools").size(12.0).color(TEXT))
                                .fill(PANEL2)
                                .stroke(Stroke::new(1.0_f32, LINE2))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(half, 26.0)),
                        )
                        .clicked()
                    {
                        self.spawn_step("setup-tools");
                    }
                    if ui
                        .add_enabled(
                            self.busy_step.is_none(),
                            egui::Button::new(RichText::new("Runtime Base").size(12.0).color(TEXT))
                                .fill(PANEL2)
                                .stroke(Stroke::new(1.0_f32, LINE2))
                                .corner_radius(CornerRadius::same(7))
                                .min_size(Vec2::new(half, 26.0)),
                        )
                        .clicked()
                    {
                        self.spawn_step("runtime-base");
                    }
                });

                ui.add_space(8.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.project_filter)
                        .hint_text("Filter games...")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(8.0);

                let filter = self.project_filter.to_lowercase();
                let mut clicked_id: Option<String> = None;

                egui::ScrollArea::vertical()
                    .id_salt("projects_scroll")
                    .max_height((ui.available_height() - 24.0).max(60.0))
                    .show(ui, |ui| {
                        for (idx, proj) in self.projects.iter().enumerate() {
                            if !filter.is_empty()
                                && !proj.title.to_lowercase().contains(&filter)
                                && !proj.id.to_lowercase().contains(&filter)
                            {
                                continue;
                            }
                            let selected = self.selected_id.as_deref() == Some(proj.id.as_str());
                            let stripe_col = RAINBOW[idx % RAINBOW.len()];
                            let fill = if selected {
                                Color32::from_rgb(44, 34, 102)
                            } else {
                                Color32::from_rgb(20, 19, 52)
                            };
                            let stroke = if selected {
                                Stroke::new(1.0_f32, ACCENT2)
                            } else {
                                Stroke::new(1.0_f32, Color32::from_rgb(30, 29, 68))
                            };

                            let frame_resp = egui::Frame::NONE
                                .fill(fill)
                                .stroke(stroke)
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(Margin {
                                    left: 16,
                                    right: 10,
                                    top: 8,
                                    bottom: 8,
                                })
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(RichText::new(&proj.title).strong().size(13.5).color(TEXT));
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  |  {}  |  {}/{}",
                                            proj.cart_id,
                                            proj.crc1,
                                            proj.status.done_steps,
                                            proj.status.total_steps
                                        ))
                                        .size(11.5)
                                        .color(MUTED),
                                    );
                                    ui.add_space(5.0);
                                    let frac = if proj.status.total_steps > 0 {
                                        proj.status.done_steps as f32 / proj.status.total_steps as f32
                                    } else {
                                        0.0
                                    };
                                    let (bar_rect, _) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), 5.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().rect_filled(
                                        bar_rect,
                                        CornerRadius::same(3),
                                        Color32::from_rgb(36, 35, 76),
                                    );
                                    if frac > 0.0 {
                                        let fill_rect = Rect::from_min_size(
                                            bar_rect.min,
                                            Vec2::new(bar_rect.width() * frac, bar_rect.height()),
                                        );
                                        ui.painter().rect_filled(
                                            fill_rect,
                                            CornerRadius::same(3),
                                            stripe_col,
                                        );
                                    }
                                });

                            // Glowing 4px left colour bar (just like .proj::before in CSS)
                            let card_rect = frame_resp.response.rect;
                            let bar = Rect::from_min_max(
                                Pos2::new(card_rect.left() + 5.0, card_rect.top() + 8.0),
                                Pos2::new(card_rect.left() + 9.0, card_rect.bottom() - 8.0),
                            );
                            ui.painter().rect_filled(bar, CornerRadius::same(2), stripe_col);

                            if frame_resp.response.interact(egui::Sense::click()).clicked() {
                                clicked_id = Some(proj.id.clone());
                            }
                            ui.add_space(6.0);
                        }
                    });

                if let Some(id) = clicked_id {
                    self.selected_id = Some(id);
                    self.refresh_funcs();
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(
                        RichText::new(format!("{} games in Projects/", self.projects.len()))
                            .size(11.5)
                            .color(DIM),
                    );
                });
            });

        // === MAIN AREA: TABS + ACTIVE VIEW ===
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG))
            .show(ctx, |ui| {
                // Tab bar
                egui::Frame::NONE
                    .fill(Color32::from_rgb(14, 13, 42))
                    .stroke(Stroke::new(1.0_f32, LINE))
                    .inner_margin(Margin {
                        left: 16,
                        right: 16,
                        top: 8,
                        bottom: 0,
                    })
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            tab_button(ui, &mut self.tab, Tab::Pipeline, "Pipeline", None);
                            let dec_n = if self.funcs.is_empty() {
                                None
                            } else {
                                Some(format!("{}", self.funcs.len()))
                            };
                            tab_button(ui, &mut self.tab, Tab::Decompiler, "Decompiler", dec_n.as_deref());
                            let hist_n = if self.history.is_empty() {
                                None
                            } else {
                                Some(format!("{}", self.history.len()))
                            };
                            let mods_n = (!self.mods.is_empty()).then(|| self.mods.len().to_string());
                            tab_button(ui, &mut self.tab, Tab::Mods, "Mods", mods_n.as_deref());
                            tab_button(ui, &mut self.tab, Tab::History, "Run history", hist_n.as_deref());
                            tab_button(ui, &mut self.tab, Tab::Settings, "Settings", None);

                            if !self.status_banner.is_empty() {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(RichText::new(&self.status_banner).size(12.0).color(ACCENT));
                                });
                            }
                        });
                    });

                match self.tab {
                    Tab::Pipeline => self.render_pipeline_tab(ui),
                    Tab::Decompiler => self.render_decompiler_tab(ui),
                    Tab::Mods => self.render_mods_tab(ui),
                    Tab::History => self.render_history_tab(ui),
                    Tab::Settings => self.render_settings_tab(ui),
                }
            });
    }
}

impl N64StudioApp {
    fn render_pipeline_tab(&mut self, ui: &mut egui::Ui) {
        let Some(proj) = self.selected_project().cloned() else {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("Welcome to N64 Recomp Studio").strong().size(22.0).color(ACCENT));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Import an N64 ROM (.z64, .v64, or .n64) from the sidebar to start.")
                            .size(14.0)
                            .color(MUTED),
                    );
                });
            });
            return;
        };

        let busy = self.busy_step.is_some();
        let avail_w = ui.available_width();
        // the steps column, leaving the console at least ~320 points
        let left_w = (avail_w - 350.0).clamp(280.0, 490.0);

        ui.horizontal_top(|ui| {
            // === LEFT COLUMN: GAME CARD + RUN ALL + STEPS + TROUBLESHOOTING ===
            egui::Frame::NONE
                .fill(BG)
                .stroke(Stroke::new(1.0_f32, LINE))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(left_w);
                    ui.set_max_width(left_w);
                    ui.set_height(ui.available_height());

                    // (a Frame keeps its parent's layout, here horizontal: lay the column out top to bottom)
                    ui.vertical(|ui| {
                        let mut sa = egui::ScrollArea::vertical().id_salt("pipe_steps").max_width(left_w).auto_shrink([false, false]);
                        if let Some(off) = std::env::var("N64_SNAP_SCROLL").ok().and_then(|v| v.parse::<f32>().ok()) {
                            sa = sa.vertical_scroll_offset(off);   // (N64_SNAP debug captures)
                        }
                        sa
                    }.show(ui, |ui| {
                        ui.set_max_width(left_w);
                        // Hero purple game card with rainbow top bar
                        let hero_resp = egui::Frame::NONE
                            .fill(HERO_BG)
                            .stroke(Stroke::new(1.0_f32, ACCENT2))
                            .corner_radius(CornerRadius::same(12))
                            .inner_margin(Margin {
                                left: 14,
                                right: 14,
                                top: 18,
                                bottom: 14,
                            })
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(RichText::new(&proj.title).strong().size(20.0).color(Color32::WHITE));
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({})  |  Entry {}  |  CRC {} / {}",
                                        proj.cart_id, proj.country, proj.entry_point, proj.crc1, proj.crc2
                                    ))
                                    .monospace()
                                    .size(11.5)
                                    .color(Color32::from_rgb(207, 202, 245)),
                                );
                                ui.add_space(10.0);
                                ui.horizontal_wrapped(|ui| {
                                    let play_label = if proj.status.has_exe {
                                        "▶ Play PC Build"
                                    } else {
                                        "▶ Play PC Build (not built)"
                                    };
                                    let play_btn = egui::Button::new(
                                        RichText::new(play_label).strong().size(13.0).color(Color32::WHITE),
                                    )
                                    .fill(if proj.status.has_exe { PLAY_BTN } else { Color32::from_rgb(120, 62, 72) })
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(136.0, 32.0));
                                    if ui
                                        .add_enabled(!busy && proj.status.has_exe, play_btn)
                                        .on_disabled_hover_text("Run 'Build PC executable' first to generate the PC binary")
                                        .clicked()
                                    {
                                        self.spawn_step("play");
                                    }

                                    let decomp_btn = egui::Button::new(
                                        RichText::new("Ghidra Decompile").strong().size(12.5).color(Color32::from_rgb(4, 36, 26)),
                                    )
                                    .fill(N_GREEN)
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(130.0, 32.0));
                                    if ui
                                        .add_enabled(!busy && self.tools.ghidra.is_some(), decomp_btn)
                                        .on_hover_text("Decompile all functions to readable C with Ghidra 12.2")
                                        .clicked()
                                    {
                                        self.spawn_step("ghidra-decompile");
                                    }

                                    let gh_gui_btn = egui::Button::new(
                                        RichText::new("Open Ghidra").strong().size(12.5).color(Color32::WHITE),
                                    )
                                    .fill(PRIMARY_BTN)
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(104.0, 32.0));
                                    if ui
                                        .add_enabled(!busy && self.tools.ghidra.is_some(), gh_gui_btn)
                                        .clicked()
                                    {
                                        self.spawn_step("ghidra-open");
                                    }

                                    let browse_dec_btn = egui::Button::new(
                                        RichText::new("Decompiler Tab").strong().size(12.5).color(Color32::WHITE),
                                    )
                                    .fill(N_BLUE)
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(116.0, 32.0));
                                    if ui.add(browse_dec_btn).clicked() {
                                        self.tab = Tab::Decompiler;
                                    }
                                });

                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    let folder_btn = egui::Button::new(
                                        RichText::new("Project folder").size(11.5).color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(76, 62, 165))
                                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(130, 118, 210)))
                                    .corner_radius(CornerRadius::same(7));
                                    if ui.add(folder_btn).clicked() {
                                        open_folder(&proj.dir);
                                    }

                                    if proj.status.has_recomp {
                                        let btn = egui::Button::new(RichText::new("Recompiled C").size(11.5).color(Color32::WHITE))
                                            .fill(Color32::from_rgb(76, 62, 165))
                                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(130, 118, 210)))
                                            .corner_radius(CornerRadius::same(7));
                                        if ui.add(btn).clicked() {
                                            open_folder(&proj.dir.join("generated"));
                                        }
                                    }

                                    if proj.status.has_decomp {
                                        let btn = egui::Button::new(
                                            RichText::new(format!("Decompiled C ({})", proj.status.decomp_count))
                                                .size(11.5)
                                                .color(Color32::WHITE),
                                        )
                                        .fill(Color32::from_rgb(76, 62, 165))
                                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(130, 118, 210)))
                                        .corner_radius(CornerRadius::same(7));
                                        if ui.add(btn).clicked() {
                                            open_folder(&proj.dir.join("decomp"));
                                        }
                                    }

                                    if let Some(ref exe) = proj.status.exe_path {
                                        let btn = egui::Button::new(RichText::new("PC build").size(11.5).color(Color32::WHITE))
                                            .fill(Color32::from_rgb(76, 62, 165))
                                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(130, 118, 210)))
                                            .corner_radius(CornerRadius::same(7));
                                        if ui.add(btn).clicked() {
                                            open_folder(exe.parent().unwrap_or(&proj.dir));
                                        }
                                    }

                                    let exp_btn = egui::Button::new(
                                        RichText::new("Export AppImage").size(11.5).color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(76, 62, 165))
                                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(130, 118, 210)))
                                    .corner_radius(CornerRadius::same(7));
                                    if ui.add_enabled(!busy && proj.status.has_exe, exp_btn).clicked() {
                                        self.spawn_step("appimage");
                                    }
                                });
                            });
                        // 4px rainbow bar across top of hero card
                        let hr = hero_resp.response.rect;
                        paint_rainbow_strip(
                            ui.painter(),
                            Rect::from_min_max(hr.min, Pos2::new(hr.right(), hr.top() + 4.0)),
                        );

                        ui.add_space(10.0);

                        // Output language & direct C / C++ / Rust output buttons (.langbar)
                        egui::Frame::NONE
                            .fill(PANEL)
                            .stroke(Stroke::new(1.0_f32, LINE2))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new("Output language:").strong().size(13.0).color(TEXT));
                                    ui.add_space(6.0);
                                    for (cand, active_col) in [
                                        (OutputLang::C, N_BLUE),
                                        (OutputLang::Cpp, PRIMARY_BTN),
                                        (OutputLang::Rust, PLAY_BTN),
                                    ] {
                                        let active = proj.status.lang == cand;
                                        let btn = egui::Button::new(
                                            RichText::new(format!("{} Out", cand.label()))
                                                .strong()
                                                .size(12.5)
                                                .color(if active { Color32::WHITE } else { MUTED }),
                                        )
                                        .fill(if active { active_col } else { PANEL2 })
                                        .stroke(Stroke::new(1.5_f32, if active { ACCENT } else { LINE2 }))
                                        .corner_radius(CornerRadius::same(8))
                                        .min_size(Vec2::new(78.0, 28.0));
                                        if ui.add_enabled(!busy, btn).clicked() {
                                            let _ = set_project_lang(&proj.dir, cand);
                                            self.status_banner = format!("Output language set to {}", cand.label());
                                            self.refresh_projects();
                                        }
                                    }
                                });

                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new("Generate now:").size(11.5).color(MUTED));
                                    let c_gen = egui::Button::new(RichText::new("Generate C").strong().size(11.5).color(Color32::WHITE))
                                        .fill(Color32::from_rgb(38, 72, 148))
                                        .stroke(Stroke::new(1.0_f32, N_BLUE))
                                        .corner_radius(CornerRadius::same(7));
                                    if ui.add_enabled(!busy, c_gen).clicked() {
                                        let _ = set_project_lang(&proj.dir, OutputLang::C);
                                        self.spawn_step("recomp");
                                    }

                                    let cpp_gen = egui::Button::new(RichText::new("Generate C++").strong().size(11.5).color(Color32::WHITE))
                                        .fill(Color32::from_rgb(78, 46, 152))
                                        .stroke(Stroke::new(1.0_f32, ACCENT2))
                                        .corner_radius(CornerRadius::same(7));
                                    if ui.add_enabled(!busy, cpp_gen).clicked() {
                                        let _ = set_project_lang(&proj.dir, OutputLang::Cpp);
                                        self.spawn_step("cpp");
                                    }

                                    let rs_gen = egui::Button::new(RichText::new("Generate Rust").strong().size(11.5).color(Color32::WHITE))
                                        .fill(Color32::from_rgb(148, 56, 48))
                                        .stroke(Stroke::new(1.0_f32, PLAY_BTN))
                                        .corner_radius(CornerRadius::same(7));
                                    if ui.add_enabled(!busy, rs_gen).clicked() {
                                        let _ = set_project_lang(&proj.dir, OutputLang::Rust);
                                        self.spawn_step("rust");
                                    }
                                });
                            });

                        ui.add_space(10.0);

                        // Full-width rainbow "Run everything" button (.runall)
                        let runall_lbl = format!(
                            "▶ Run everything (ROM -> PC build · {})",
                            proj.status.lang.label()
                        );
                        if rainbow_runall_button(ui, !busy, &runall_lbl).clicked() {
                            self.spawn_step("run-all");
                        }

                        ui.add_space(12.0);
                        section_header(ui, "PIPELINE STEPS");

                        let decomp_desc = if proj.status.decomp_count > 0 {
                            format!("Ghidra & m2c turn assembly into readable C ({} functions done)", proj.status.decomp_count)
                        } else {
                            "Ghidra (when on) and m2c turn assembly into human-readable C".into()
                        };

                        let steps: &[(&str, usize, &str, &str, bool, bool)] = &[
                            ("splat-config", 1, "Map the ROM", "Read the header and make a Splat disassembly map", proj.status.has_splat_config, false),
                            ("splat-split", 2, "Disassemble", "Split the ROM into MIPS assembly, data and assets", proj.status.has_splat_split, false),
                            ("find-overlays", 3, "Find overlays", "Locate code the game loads into RAM later", proj.status.has_overlays, true),
                            ("symbols", 4, "Find functions", "Build function table, match libultra.sig & Ghidra", proj.status.has_symbols, false),
                            ("recomp", 5, "Recompile to C", "N64Recomp turns every function into C, auto-repairing", proj.status.has_recomp, false),
                            ("rsp", 6, "Recompile sound microcode", "Turn the game's RSP audio program into C++", proj.status.has_rsp, true),
                            ("cpp", 7, "Rewrite in C++", "Translate recompiled C into C++17 (generated_cpp/)", proj.status.has_cpp, true),
                            ("rust", 8, "Rewrite in Rust", "Translate recompiled code into a Rust crate", proj.status.has_rust, true),
                            ("decompile", 9, "Decompile to readable C", &decomp_desc, proj.status.has_decomp, true),
                            ("build-exe", 10, "Build PC executable", "Compile recompiled code with RT64 into a native PC game", proj.status.has_exe, false),
                            ("play", 11, "▶ Play PC game", "Launch the compiled native PC build", proj.status.has_exe, false),
                        ];

                        for &(id, num, title, desc, done, optional) in steps {
                            let is_running = self.busy_step.as_deref() == Some(id);
                            let step_enabled = if id == "play" { !busy && proj.status.has_exe } else { !busy };
                            if original_step_card(ui, num, title, desc, done, is_running, optional, step_enabled) {
                                self.spawn_step(id);
                            }
                        }

                        ui.add_space(10.0);
                        section_header(ui, "PLAY IT LIKE AN APP & EXTRAS");
                        let extras: &[(&str, &str, &str)] = &[
                            ("appimage", "Export AppImage", "Bundle game, ROM & start screen into one standalone AppImage"),
                            ("texture-pack", "Texture pack", "Build an RT64 custom texture pack"),
                        ];
                        for (i, &(id, btn_lbl, desc)) in extras.iter().enumerate() {
                            if trouble_row(ui, btn_lbl, desc, RAINBOW[i % RAINBOW.len()], !busy) {
                                self.spawn_step(id);
                            }
                        }

                        ui.add_space(10.0);
                        section_header(ui, "TROUBLESHOOTING & DIAGNOSTICS");
                        let trace_lbl = if proj.status.trace_on { "Trace: ON" } else { "Trace: OFF" };
                        let ghidra_lbl = if proj.status.ghidra_on { "Ghidra: ON" } else { "Ghidra: OFF" };
                        let sound_lbl = format!("Sound: {}", proj.status.sound_mode);

                        let troubles = [
                            ("autofix", "Auto-Fix".to_string(), "Inspect last play log, refresh overlays & rebuild"),
                            ("analyze", "Compatibility".to_string(), "Scan ROM, RSP ucodes & decomp hint coverage"),
                            ("ghidra-crash", "Ghidra Crash".to_string(), "Decompile crash stack functions from last_play.log"),
                            ("ghidra-toggle", ghidra_lbl.to_string(), "Toggle Ghidra refinement & decompilation for this game"),
                            ("ghidra-open", "Open in Ghidra".to_string(), "Launch Ghidra GUI on this project's n64.gpr"),
                            ("trace", trace_lbl.to_string(), "Toggle diagnostic function call tracing in native build"),
                            ("sound", sound_lbl, "Cycle audio backend mode (auto / hle / lle / mute)"),
                            ("rebuild", "Rebuild from funcs".to_string(), "Re-run symbols, discovery, recomp & build"),
                            ("report", "Problem report".to_string(), "Generate reports/problem_report.txt"),
                            ("forget", "Forget learned".to_string(), "Clear cached runtime loads, overlays & play logs"),
                        ];
                        for (i, (id, btn_lbl, desc)) in troubles.into_iter().enumerate() {
                            let stripe = [N_YELLOW, N_PINK, ACCENT, N_GREEN][i % 4];
                            if trouble_row(ui, &btn_lbl, desc, stripe, !busy) {
                                self.spawn_step(id);
                            }
                        }
                    }));
                });

            // === RIGHT COLUMN: LIVE CONSOLE ===
            ui.vertical(|ui| {
                // Console toolbar (.ctool)
                egui::Frame::NONE
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0_f32, LINE))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Build Console").strong().size(13.5).color(ACCENT));

                            if let Some(ref b) = self.busy_step {
                                status_badge(ui, &format!("running: {}", b), ACCENT);
                            } else if let Some(ok) = self.last_job_ok {
                                if ok {
                                    status_badge(ui, "success", OK);
                                } else {
                                    status_badge(ui, "failed", BAD);
                                }
                            } else {
                                status_badge(ui, "idle", MUTED);
                            }

                            ui.add_space(6.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.log_filter)
                                    .hint_text("Filter log...")
                                    .desired_width(140.0),
                            );
                            ui.checkbox(&mut self.errors_only, RichText::new("Errors").size(12.0).color(MUTED));

                            {
                                if styled_small_btn(ui, "Clear", true).clicked() {
                                    self.logs.clear();
                                }
                                if styled_small_btn(ui, "Copy", true).clicked() {
                                    let all: String = self.logs.iter().map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n");
                                    ui.ctx().copy_text(all);
                                }
                                if self.busy_step.is_some() {
                                    let stop_btn = egui::Button::new(RichText::new("Stop").color(Color32::from_rgb(255, 194, 207)))
                                        .fill(Color32::from_rgb(74, 23, 48))
                                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(160, 58, 90)))
                                        .corner_radius(CornerRadius::same(7));
                                    if ui.add(stop_btn).clicked() {
                                        if let Some(ref c) = self.active_ctx {
                                            c.cancel();
                                        }
                                    }
                                }
                            }
                        });
                    });

                // Thin rainbow activity bar when running
                if self.busy_step.is_some() {
                    let (p_rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), egui::Sense::hover());
                    paint_rainbow_strip(ui.painter(), p_rect);
                }

                // Log body (.log)
                egui::Frame::NONE
                    .fill(CODE_BG)
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.set_height(ui.available_height());
                        let q = self.log_filter.to_lowercase();
                        egui::ScrollArea::vertical()
                            .id_salt("console_log")
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for ev in &self.logs {
                                    if self.errors_only && !matches!(ev.kind, LogKind::Stderr | LogKind::Error) {
                                        continue;
                                    }
                                    if !q.is_empty() && !ev.text.to_lowercase().contains(&q) {
                                        continue;
                                    }
                                    let col = match ev.kind {
                                        LogKind::Ui => Color32::from_rgb(111, 214, 255),
                                        LogKind::Info => OK,
                                        LogKind::Stderr | LogKind::Error => Color32::from_rgb(255, 154, 169),
                                        LogKind::Stdout => TEXT,
                                    };
                                    ui.label(RichText::new(&ev.text).monospace().size(12.0).color(col));
                                }
                            });
                    });
            });
        });
    }

    fn render_decompiler_tab(&mut self, ui: &mut egui::Ui) {
        let busy = self.busy_step.is_some();
        let mut newly_selected = None;

        ui.horizontal_top(|ui| {
            // Left: Function list (.flist)
            egui::Frame::NONE
                .fill(HEADER_BG)
                .stroke(Stroke::new(1.0_f32, LINE))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width((ui.available_width() * 0.3).clamp(200.0, 290.0));
                    ui.set_height(ui.available_height());
                    ui.vertical(|ui| {

                    ui.add(
                        egui::TextEdit::singleline(&mut self.func_filter)
                            .hint_text("Filter functions or VRAM...")
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                !busy && self.tools.ghidra.is_some(),
                                egui::Button::new(
                                    RichText::new("Ghidra All")
                                        .strong()
                                        .size(11.5)
                                        .color(Color32::from_rgb(4, 36, 26)),
                                )
                                .fill(N_GREEN)
                                .corner_radius(CornerRadius::same(7)),
                            )
                            .clicked()
                        {
                            self.spawn_step("ghidra-decompile");
                        }
                        if ui
                            .add_enabled(
                                !busy && self.tools.ghidra.is_some(),
                                egui::Button::new(RichText::new("Open Ghidra").size(11.5).color(Color32::WHITE))
                                    .fill(PRIMARY_BTN)
                                    .corner_radius(CornerRadius::same(7)),
                            )
                            .clicked()
                        {
                            self.spawn_step("ghidra-open");
                        }
                        if let Some(idx) = self.selected_func {
                            if let Some(entry) = self.funcs.get(idx).cloned() {
                                if styled_small_btn(ui, "Ghidra One", !busy && self.tools.ghidra.is_some()).clicked() {
                                    self.spawn_decompile_one(entry.clone(), true);
                                }
                                if styled_small_btn(ui, "m2c One", !busy).clicked() {
                                    self.spawn_decompile_one(entry, false);
                                }
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.separator();

                    let filter = self.func_filter.to_lowercase();
                    egui::ScrollArea::vertical().id_salt("func_list").show(ui, |ui| {
                        for (idx, f) in self.funcs.iter().enumerate() {
                            let vram_s = format!("{:08X}", f.vram);
                            if !filter.is_empty()
                                && !f.name.to_lowercase().contains(&filter)
                                && !vram_s.to_lowercase().contains(&filter)
                            {
                                continue;
                            }
                            let sel = self.selected_func == Some(idx);
                            let row_fill = if sel {
                                Color32::from_rgb(44, 34, 102)
                            } else {
                                Color32::TRANSPARENT
                            };
                            let resp = egui::Frame::NONE
                                .fill(row_fill)
                                .inner_margin(Margin { left: 8, right: 16, top: 4, bottom: 4 })
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let dot_col = if f.has_decomp { OK } else { Color32::from_rgb(50, 58, 92) };
                                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                                        ui.painter().circle_filled(dr.center(), 3.5, dot_col);
                                        ui.label(
                                            RichText::new(&f.name)
                                                .monospace()
                                                .size(12.0)
                                                .color(if sel { Color32::WHITE } else { TEXT }),
                                        );
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            ui.label(RichText::new(vram_s).monospace().size(11.0).color(DIM));
                                        });
                                    });
                                })
                                .response;
                            if sel {
                                let r = resp.rect;
                                ui.painter().rect_filled(
                                    Rect::from_min_max(r.min, Pos2::new(r.left() + 3.0, r.bottom())),
                                    CornerRadius::ZERO,
                                    N_PINK,
                                );
                            }
                            if resp.interact(egui::Sense::click()).clicked() {
                                newly_selected = Some(idx);
                            }
                        }
                    });
                    });
                });

            // Right: 3-pane side-by-side code view (Blue: MIPS ASM | Yellow: Recompiled C | Green: Decompiled C)
            let pane_w = ((ui.available_width() - 2.0 * ui.spacing().item_spacing.x) / 3.0).max(120.0);
            let pane_h = ui.available_height();

            code_column_pane(ui, "MIPS Assembly", "Splat .s", N_BLUE, &self.asm_cache, pane_w, pane_h, "pane_asm");
            code_column_pane(ui, "Recompiled C", "N64Recomp", N_YELLOW, &self.recomp_cache, pane_w, pane_h, "pane_recomp");
            code_column_pane(ui, "Decompiled C", "Ghidra / m2c", N_GREEN, &self.decomp_cache, pane_w, pane_h, "pane_decomp");
        });

        if let Some(idx) = newly_selected {
            self.select_func(idx);
        }
    }

    fn refresh_mods(&mut self) {
        let dir = self.selected_project().map(|p| p.dir.clone());
        if !self.mods_dirty && self.mods_for == dir {
            return;
        }
        self.mods_dirty = false;
        self.mods = dir.as_deref().map(|d| mods::list_mods(&self.cfg, d)).unwrap_or_default();
        if self.mods_for != dir {
            self.selected_mod = None;
            self.merge_with = None;
        }
        self.mods_for = dir;
        if self.selected_mod.as_ref().map_or(true, |id| !self.mods.iter().any(|m| &m.id == id)) {
            self.selected_mod = self.mods.first().map(|m| m.id.clone());
        }
    }

    /// Run a mod job on a worker thread (shares the console/history with pipeline steps).
    fn spawn_mod_job<F>(&mut self, label: &str, f: F)
    where
        F: FnOnce(&JobCtx, &AppConfig, &ToolStatus, &std::path::Path) -> Result<String, String> + Send + 'static,
    {
        if self.busy_step.is_some() {
            return;
        }
        let Some(proj_dir) = self.selected_project().map(|p| p.dir.clone()) else { return };
        let title = self.selected_project().map(|p| p.title.clone()).unwrap_or_default();
        let cfg = self.cfg.clone();
        let tools = self.tools.clone();
        let ctx = JobCtx::new(self.log_tx.clone());
        self.active_ctx = Some(ctx.clone());
        self.busy_step = Some(label.to_string());
        self.last_job_ok = None;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.history.push(JobRecord {
            id: format!("job_{}", now),
            kind: label.to_string(),
            project: title,
            status: "running".into(),
            started_at: now,
            finished_at: None,
            summary: String::new(),
        });
        self.logs.push(LogEvent { kind: LogKind::Ui, text: format!("▶ Running: {}", label) });
        let done_tx = self.done_tx.clone();
        let step = label.to_string();
        std::thread::spawn(move || {
            let res = f(&ctx, &cfg, &tools, &proj_dir);
            let (ok, summary) = match res {
                Ok(m) => {
                    ctx.log(LogKind::Info, m.clone());
                    (true, m)
                }
                Err(e) => {
                    ctx.log(LogKind::Error, format!("ERROR: {}", e));
                    (false, e)
                }
            };
            let _ = done_tx.send(JobFinished { step, ok, summary });
        });
    }

    fn render_mods_tab(&mut self, ui: &mut egui::Ui) {
        self.refresh_mods();
        let Some(proj) = self.selected_project().cloned() else {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| ui.label(RichText::new("Pick a game on the left to make mods for it.").color(MUTED)));
            return;
        };
        let busy = self.busy_step.is_some();
        let avail_w = ui.available_width();
        let left_w = (avail_w * 0.34).clamp(240.0, 360.0);
        ui.horizontal_top(|ui| {
            // === LEFT: mod list + new mod ===
            ui.vertical(|ui| {
                egui::Frame::NONE
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0_f32, LINE))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(left_w);
                        ui.set_max_width(left_w);
                        ui.set_min_height(ui.available_height() - 4.0);
                        section_header(ui, "NEW MOD");
                        ui.add(egui::TextEdit::singleline(&mut self.new_mod_name).hint_text("Mod name").desired_width(f32::INFINITY));
                        ui.add(egui::TextEdit::singleline(&mut self.new_mod_author).hint_text("Author (optional)").desired_width(f32::INFINITY));
                        ui.add_space(4.0);
                        let can_make = !busy && !self.new_mod_name.trim().is_empty() && proj.status.has_recomp;
                        if styled_small_btn(ui, "+ Create mod", can_make).clicked() {
                            match mods::create_mod(&proj.dir, &self.new_mod_name, &self.new_mod_author) {
                                Ok(dir) => {
                                    self.logs.push(LogEvent { kind: LogKind::Info, text: format!("Created mod in {}", dir.display()) });
                                    self.status_banner = format!("Mod created: {}", dir.display());
                                    self.selected_mod = dir.file_name().map(|n| n.to_string_lossy().to_string());
                                    self.new_mod_name.clear();
                                    self.mods_dirty = true;
                                }
                                Err(e) => {
                                    self.logs.push(LogEvent { kind: LogKind::Error, text: format!("ERROR: {}", e) });
                                    self.status_banner = e;
                                }
                            }
                        }
                        if !proj.status.has_recomp {
                            ui.add(egui::Label::new(RichText::new("Recompile the game first (Pipeline step 5).").size(11.5).color(WARN)).wrap());
                        }
                        ui.add_space(12.0);
                        section_header(ui, "MODS FOR THIS GAME");
                        if self.mods.is_empty() {
                            ui.label(RichText::new("No mods yet.").color(DIM));
                        }
                        egui::ScrollArea::vertical().id_salt("mods_list").max_height(ui.available_height() - 8.0).show(ui, |ui| {
                            for m in self.mods.clone() {
                                let sel = self.selected_mod.as_deref() == Some(m.id.as_str());
                                let fill = if sel { PANEL2 } else { PANEL };
                                let resp = egui::Frame::NONE
                                    .fill(fill)
                                    .stroke(Stroke::new(1.0_f32, if sel { ACCENT } else { LINE }))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(10, 6))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new(&m.display_name).strong().color(TEXT));
                                            ui.label(RichText::new(&m.version).size(11.0).color(DIM));
                                        });
                                        ui.horizontal_wrapped(|ui| {
                                            if m.installed {
                                                status_badge(ui, "installed", OK);
                                            } else if m.nrm.is_some() {
                                                status_badge(ui, "built", ACCENT);
                                            } else {
                                                status_badge(ui, "source", WARN);
                                            }
                                        });
                                    })
                                    .response
                                    .interact(egui::Sense::click());
                                if resp.clicked() {
                                    self.selected_mod = Some(m.id.clone());
                                }
                                ui.add_space(4.0);
                            }
                        });
                    });
            });

            // === RIGHT: selected mod ===
            ui.vertical(|ui| {
                egui::Frame::NONE
                    .fill(BG)
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let Some(m) = self.selected_mod.clone().and_then(|id| self.mods.iter().find(|m| m.id == id).cloned()) else {
                            section_header(ui, "MODS");
                            ui.add(egui::Label::new(RichText::new(
                                "Mods change a recompiled game without touching its code: replace game functions, \
                                 or run your own code when a game function starts. Create one on the left, edit its \
                                 C file, then Build and Install it into the PC build.").color(MUTED)).wrap());
                            return;
                        };
                        section_header(ui, &format!("{}  ({})", m.display_name, m.id));
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Folder:").color(MUTED));
                            ui.label(RichText::new(m.dir.display().to_string()).monospace().size(12.0).color(TEXT));
                        });
                        if let Some(n) = &m.nrm {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Mod file:").color(MUTED));
                                ui.label(RichText::new(n.display().to_string()).monospace().size(12.0).color(TEXT));
                            });
                        }
                        ui.add_space(8.0);
                        let has_src = m.dir.join("src").is_dir();
                        let built = m.nrm.is_some();
                        let has_exe = proj.status.has_exe;
                        ui.horizontal_wrapped(|ui| {
                            if styled_small_btn(ui, "Open folder", true).clicked() {
                                open_folder(&m.dir);
                            }
                            if styled_small_btn(ui, "Edit mod_main.c", has_src).clicked() {
                                let f = m.dir.join("src").join("mod_main.c");
                                open_folder(&f);
                            }
                            let dir = m.dir.clone();
                            if styled_small_btn(ui, "Build mod", !busy && has_src).clicked() {
                                self.spawn_mod_job(&format!("mod-build:{}", m.id), move |ctx, cfg, tools, p| {
                                    mods::build_mod(ctx, cfg, tools, p, &dir)
                                });
                            }
                            let dir = m.dir.clone();
                            if styled_small_btn(ui, "Install into game", !busy && built && has_exe).clicked() {
                                self.spawn_mod_job(&format!("mod-install:{}", m.id), move |ctx, cfg, _, p| {
                                    mods::install_mod(ctx, cfg, p, &dir)
                                });
                            }
                            let dir = m.dir.clone();
                            if styled_small_btn(ui, "Remove from game", !busy && m.installed).clicked() {
                                self.spawn_mod_job(&format!("mod-remove:{}", m.id), move |_, cfg, _, p| {
                                    mods::uninstall_mod(cfg, p, &dir)
                                });
                            }
                            if styled_small_btn(ui, "▶ Play", !busy && has_exe).clicked() {
                                self.spawn_step("play");
                            }
                        });
                        if !has_exe {
                            ui.add(egui::Label::new(RichText::new("Build the PC game (Pipeline step 10) to install and test mods.").size(11.5).color(WARN)).wrap());
                        }
                        ui.add_space(10.0);
                        section_header(ui, "ADVANCED");
                        let dir = m.dir.clone();
                        if trouble_row(ui, "Compile to C", "OfflineModRecomp: turn the built mod into C source (to ship it as native code)", N_BLUE, !busy && built) {
                            self.spawn_mod_job(&format!("mod-offline:{}", m.id), move |ctx, cfg, _, p| {
                                mods::offline_compile(ctx, cfg, p, &dir)
                            });
                        }
                        let others: Vec<ModInfo> = self.mods.iter().filter(|o| o.id != m.id && o.nrm.is_some()).cloned().collect();
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Merge with:").color(MUTED));
                            let cur = self.merge_with.clone().filter(|id| others.iter().any(|o| &o.id == id));
                            egui::ComboBox::from_id_salt("merge_with")
                                .selected_text(cur.clone().unwrap_or_else(|| "(pick a built mod)".into()))
                                .show_ui(ui, |ui| {
                                    for o in &others {
                                        ui.selectable_value(&mut self.merge_with, Some(o.id.clone()), &o.display_name);
                                    }
                                });
                            let other_dir = cur.and_then(|id| others.iter().find(|o| o.id == id).map(|o| o.dir.clone()));
                            let a = m.dir.clone();
                            if styled_small_btn(ui, "Merge", !busy && built && other_dir.is_some()).clicked() {
                                let b = other_dir.unwrap();
                                self.spawn_mod_job(&format!("mod-merge:{}", m.id), move |ctx, cfg, _, p| {
                                    mods::merge_mods(ctx, cfg, p, &a, &b)
                                });
                            }
                        });
                        ui.add(egui::Label::new(RichText::new("RecompModMerger: combine two built mods into one new mod.").size(11.5).color(DIM)).wrap());

                        ui.add_space(10.0);
                        section_header(ui, "CONSOLE");
                        egui::Frame::NONE
                            .fill(CODE_BG)
                            .stroke(Stroke::new(1.0_f32, LINE))
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                egui::ScrollArea::vertical()
                                    .id_salt("mods_console")
                                    .stick_to_bottom(true)
                                    .auto_shrink([false, false])
                                    .max_height((ui.available_height() - 10.0).max(120.0))
                                    .show(ui, |ui| {
                                        let start = self.logs.len().saturating_sub(300);
                                        for ev in &self.logs[start..] {
                                            let col = match ev.kind {
                                                LogKind::Ui => Color32::from_rgb(111, 214, 255),
                                                LogKind::Info => OK,
                                                LogKind::Stderr | LogKind::Error => Color32::from_rgb(255, 154, 169),
                                                LogKind::Stdout => TEXT,
                                            };
                                            ui.add(egui::Label::new(RichText::new(&ev.text).monospace().size(12.0).color(col)).wrap());
                                        }
                                    });
                            });
                    });
            });
        });
    }

    fn render_history_tab(&self, ui: &mut egui::Ui) {
        egui::Frame::NONE
            .fill(BG)
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("STATUS").strong().size(11.0).color(ACCENT));
                    ui.add_space(40.0);
                    ui.label(RichText::new("STEP").strong().size(11.0).color(ACCENT));
                    ui.add_space(80.0);
                    ui.label(RichText::new("GAME & SUMMARY").strong().size(11.0).color(ACCENT));
                });
                ui.separator();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for rec in self.history.iter().rev() {
                        let col = match rec.status.as_str() {
                            "success" | "done" => OK,
                            "failed" => BAD,
                            _ => WARN,
                        };
                        ui.horizontal(|ui| {
                            status_badge(ui, &rec.status, col);
                            ui.add_space(8.0);
                            ui.label(RichText::new(&rec.kind).strong().color(TEXT));
                            ui.label(RichText::new(format!("({})", rec.project)).color(ACCENT2));
                            ui.label(RichText::new(&rec.summary).color(MUTED));
                        });
                        ui.add_space(4.0);
                        ui.separator();
                    }
                });
            });
    }

    fn render_settings_tab(&self, ui: &mut egui::Ui) {
        egui::Frame::NONE
            .fill(BG)
            .inner_margin(Margin::same(18))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    section_header(ui, "STUDIO PATHS");
                    for (k, v) in [
                        ("Studio Root", self.cfg.studio_root.display().to_string()),
                        ("Projects Dir", self.cfg.projects_dir.display().to_string()),
                        ("Tools Dir", self.cfg.tools_dir.display().to_string()),
                        ("Server Assets", self.cfg.server_assets_dir.display().to_string()),
                        ("Runtime Root", self.cfg.runtime_root.display().to_string()),
                        ("Python Venv", self.cfg.venv_dir.display().to_string()),
                        ("AppImages Dir", self.cfg.appimages_dir.display().to_string()),
                    ] {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("{}:", k)).strong().color(MUTED));
                            ui.label(RichText::new(v).monospace().color(TEXT));
                        });
                    }
                    ui.add_space(14.0);
                    section_header(ui, "DETECTED TOOLCHAIN");
                    let fmt_opt = |p: &Option<PathBuf>| {
                        p.as_ref()
                            .map(|x| x.display().to_string())
                            .unwrap_or_else(|| "Not found".into())
                    };
                    for (k, v) in [
                        ("Python", fmt_opt(&self.tools.python)),
                        ("N64Recomp", fmt_opt(&self.tools.n64recomp)),
                        ("RSPRecomp", fmt_opt(&self.tools.rsprecomp)),
                        ("CMake", fmt_opt(&self.tools.cmake)),
                        ("Ninja", fmt_opt(&self.tools.ninja)),
                        ("Clang/C++", fmt_opt(&self.tools.clang)),
                        ("Cargo", fmt_opt(&self.tools.cargo)),
                        ("m2c", fmt_opt(&self.tools.m2c)),
                        ("Ghidra", self.tools.ghidra.as_ref().map(|g| g.dir.display().to_string()).unwrap_or_else(|| "Not found".into())),
                        ("appimagetool", fmt_opt(&self.tools.appimagetool)),
                    ] {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("{}:", k)).strong().color(MUTED));
                            ui.label(RichText::new(v).monospace().color(TEXT));
                        });
                    }
                });
            });
    }
}

// === Custom Painted Widgets Matching Original N64 Recomp Studio ===

fn paint_rainbow_strip(painter: &egui::Painter, rect: Rect) {
    let seg_w = rect.width() / RAINBOW.len() as f32;
    for (i, &col) in RAINBOW.iter().enumerate() {
        let x0 = rect.left() + i as f32 * seg_w;
        let x1 = if i + 1 == RAINBOW.len() { rect.right() } else { x0 + seg_w + 0.5 };
        painter.rect_filled(
            Rect::from_min_max(Pos2::new(x0, rect.top()), Pos2::new(x1, rect.bottom())),
            CornerRadius::ZERO,
            col,
        );
    }
}

fn draw_n64_logo_mark(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
    let p = ui.painter();
    let mid = rect.center();
    let r = CornerRadius::same(8);
    // 4 N64 quadrant colours behind "64"
    p.rect_filled(Rect::from_min_max(rect.min, mid), CornerRadius::ZERO, N_RED);
    p.rect_filled(Rect::from_min_max(Pos2::new(mid.x, rect.top()), Pos2::new(rect.right(), mid.y)), CornerRadius::ZERO, N_YELLOW);
    p.rect_filled(Rect::from_min_max(Pos2::new(rect.left(), mid.y), Pos2::new(mid.x, rect.bottom())), CornerRadius::ZERO, N_GREEN);
    p.rect_filled(Rect::from_min_max(mid, rect.max), CornerRadius::ZERO, N_BLUE);
    p.rect_stroke(rect, r, Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 90)), egui::StrokeKind::Inside);
    p.text(
        mid,
        egui::Align2::CENTER_CENTER,
        "64",
        egui::FontId::proportional(15.0),
        Color32::WHITE,
    );
}

fn tab_button(ui: &mut egui::Ui, current: &mut Tab, target: Tab, label: &str, count: Option<&str>) {
    let active = *current == target;
    let fill = if active {
        Color32::from_rgb(28, 30, 74)
    } else {
        Color32::TRANSPARENT
    };
    let resp = egui::Frame::NONE
        .fill(fill)
        .corner_radius(CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 })
        .inner_margin(Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(label)
                        .strong()
                        .size(13.5)
                        .color(if active { TEXT } else { MUTED }),
                );
                if let Some(n) = count {
                    ui.label(RichText::new(n).size(11.5).color(ACCENT));
                }
            });
        })
        .response;

    if active {
        let r = resp.rect;
        paint_rainbow_strip(
            ui.painter(),
            Rect::from_min_max(Pos2::new(r.left(), r.bottom() - 3.0), r.max),
        );
    }
    if resp.interact(egui::Sense::click()).clicked() {
        *current = target;
    }
}

fn rainbow_runall_button(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 38.0),
        if enabled { egui::Sense::click() } else { egui::Sense::hover() },
    );
    let p = ui.painter();
    let colors = [N_RED, Color32::from_rgb(255, 154, 46), N_GREEN, N_BLUE, PRIMARY_BTN];
    let seg_w = rect.width() / colors.len() as f32;
    for (i, &c) in colors.iter().enumerate() {
        let col = if enabled {
            if resp.hovered() { c.gamma_multiply(1.12) } else { c }
        } else {
            c.gamma_multiply(0.55)
        };
        let x0 = rect.left() + i as f32 * seg_w;
        let x1 = if i + 1 == colors.len() { rect.right() } else { x0 + seg_w + 0.5 };
        let first = i == 0;
        let last = i + 1 == colors.len();
        let r = CornerRadius { nw: if first { 8 } else { 0 }, sw: if first { 8 } else { 0 }, ne: if last { 8 } else { 0 }, se: if last { 8 } else { 0 } };
        p.rect_filled(Rect::from_min_max(Pos2::new(x0, rect.top()), Pos2::new(x1, rect.bottom())), r, col);
    }
    p.text(
        rect.center() + Vec2::new(1.0, 1.5),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(14.5),
        Color32::from_black_alpha(150),
    );
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(14.5),
        Color32::WHITE,
    );
    resp
}

fn section_header(ui: &mut egui::Ui, title: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).strong().size(11.0).color(ACCENT));
        let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 12.0), egui::Sense::hover());
        ui.painter().line_segment(
            [Pos2::new(r.left(), r.center().y), Pos2::new(r.right(), r.center().y)],
            Stroke::new(1.0_f32, LINE2),
        );
    });
    ui.add_space(4.0);
}

#[allow(clippy::too_many_arguments)]
fn original_step_card(
    ui: &mut egui::Ui,
    num: usize,
    title: &str,
    desc: &str,
    done: bool,
    running: bool,
    optional: bool,
    enabled: bool,
) -> bool {
    let mut clicked = false;
    let stripe_col = if running {
        ACCENT
    } else if done {
        OK
    } else {
        LINE2
    };
    let bg = if running {
        Color32::from_rgb(24, 42, 82)
    } else if done {
        Color32::from_rgb(22, 42, 66)
    } else {
        PANEL2
    };
    let border = if running {
        ACCENT
    } else if done {
        Color32::from_rgb(45, 130, 96)
    } else {
        LINE
    };

    let resp = egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin {
            left: 12,
            right: 10,
            top: 9,
            bottom: 9,
        })
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                // Circular step number / check badge
                let (cr, _) = ui.allocate_exact_size(Vec2::splat(28.0), egui::Sense::hover());
                let circle_col = if running {
                    ACCENT
                } else if done {
                    N_GREEN
                } else {
                    Color32::from_rgb(42, 41, 99)
                };
                let txt_col = if done && !running {
                    Color32::from_rgb(4, 36, 26)
                } else {
                    Color32::WHITE
                };
                ui.painter().circle_filled(cr.center(), 13.5, circle_col);
                if done && !running {
                    // a drawn tick (the UI font has no check-mark glyph)
                    let c = cr.center();
                    ui.painter().line(
                        vec![c + Vec2::new(-5.5, 0.5), c + Vec2::new(-1.5, 4.5), c + Vec2::new(6.0, -4.5)],
                        Stroke::new(2.4_f32, txt_col),
                    );
                } else {
                    ui.painter().text(cr.center(), egui::Align2::CENTER_CENTER, num.to_string(), egui::FontId::proportional(13.0), txt_col);
                }

                ui.add_space(4.0);
                // the texts wrap in what is left beside the Run button
                let text_w = (ui.available_width() - 76.0).max(80.0);
                ui.vertical(|ui| {
                    ui.set_max_width(text_w);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(title).strong().size(13.0).color(TEXT));
                        if optional {
                            pill(ui, RichText::new("optional").size(10.0).color(ACCENT2), Color32::TRANSPARENT, ACCENT2);
                        }
                    });
                    ui.add(egui::Label::new(RichText::new(desc).size(11.5).color(MUTED)).wrap());
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if styled_small_btn(ui, if done { "Re-run" } else { "Run" }, enabled).clicked() {
                        clicked = true;
                    }
                });
            });
        })
        .response;

    // 4px left status stripe
    let r = resp.rect;
    ui.painter().rect_filled(
        Rect::from_min_max(r.min, Pos2::new(r.left() + 4.0, r.bottom())),
        CornerRadius { nw: 10, sw: 10, ne: 0, se: 0 },
        stripe_col,
    );
    ui.add_space(6.0);
    clicked
}

fn trouble_row(ui: &mut egui::Ui, btn_label: &str, desc: &str, stripe: Color32, enabled: bool) -> bool {
    let mut clicked = false;
    let resp = egui::Frame::NONE
        .fill(PANEL2)
        .stroke(Stroke::new(1.0_f32, LINE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin {
            left: 12,
            right: 10,
            top: 7,
            bottom: 7,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let btn = egui::Button::new(RichText::new(btn_label).strong().size(12.0).color(TEXT))
                    .fill(Color32::from_rgb(37, 36, 90))
                    .stroke(Stroke::new(1.0_f32, LINE2))
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(138.0, 26.0));
                if ui.add_enabled(enabled, btn).clicked() {
                    clicked = true;
                }
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(desc).size(12.0).color(MUTED)).wrap());
            });
        })
        .response;

    let r = resp.rect;
    ui.painter().rect_filled(
        Rect::from_min_max(r.min, Pos2::new(r.left() + 4.0, r.bottom())),
        CornerRadius { nw: 10, sw: 10, ne: 0, se: 0 },
        stripe,
    );
    ui.add_space(5.0);
    clicked
}

#[allow(clippy::too_many_arguments)]
fn code_column_pane(
    ui: &mut egui::Ui,
    title: &str,
    sub: &str,
    top_bar: Color32,
    content: &str,
    w: f32,
    h: f32,
    id: &str,
) {
    ui.allocate_ui(Vec2::new(w, h), |ui| {
        ui.set_max_width(w);
        ui.vertical(|ui| {
            let hdr = egui::Frame::NONE
                .fill(PANEL)
                .stroke(Stroke::new(1.0_f32, LINE))
                .inner_margin(Margin {
                    left: 10,
                    right: 10,
                    top: 10,
                    bottom: 8,
                })
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.add(egui::Label::new(RichText::new(title).strong().size(13.0).color(TEXT)).truncate());
                        ui.add(egui::Label::new(RichText::new(sub).size(11.5).color(DIM)).truncate());
                    });
                })
                .response;
            let hr = hdr.rect;
            ui.painter().rect_filled(
                Rect::from_min_max(hr.min, Pos2::new(hr.right(), hr.top() + 3.0)),
                CornerRadius::ZERO,
                top_bar,
            );

            egui::Frame::NONE
                .fill(CODE_BG)
                .stroke(Stroke::new(1.0_f32, LINE))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.set_height(ui.available_height());
                    egui::ScrollArea::both().id_salt(id).show(ui, |ui| {
                        // code keeps its lines (the pane scrolls sideways)
                        ui.add(egui::Label::new(RichText::new(content).monospace().size(11.5).color(TEXT)).extend());
                    });
                });
        });
    });
}

fn styled_small_btn(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).size(12.0).color(TEXT))
        .fill(Color32::from_rgb(37, 36, 90))
        .stroke(Stroke::new(1.0_f32, LINE2))
        .corner_radius(CornerRadius::same(7));
    ui.add_enabled(enabled, btn)
}

fn status_badge(ui: &mut egui::Ui, text: &str, col: Color32) {
    pill(ui, RichText::new(text).size(11.0).color(col), Color32::from_rgb(28, 27, 71), col);
}

fn tool_chip(ui: &mut egui::Ui, name: &str, ok: bool) {
    let (col, bg) = if ok {
        (OK, Color32::from_rgb(16, 46, 44))
    } else {
        (Color32::from_rgb(255, 154, 169), Color32::from_rgb(56, 20, 42))
    };
    pill(ui, RichText::new(name).size(11.5).color(col), bg, col);
}

/// a small rounded label with a fill and outline, sized to its text whatever the parent layout
fn pill(ui: &mut egui::Ui, text: RichText, fill: Color32, stroke: Color32) {
    let galley = egui::WidgetText::from(text).into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, egui::TextStyle::Body);
    let size = galley.size() + Vec2::new(18.0, 6.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = ui.painter();
    p.rect(rect, CornerRadius::same((size.y / 2.0) as u8), fill, Stroke::new(1.0_f32, stroke), egui::StrokeKind::Inside);
    p.galley(rect.center() - galley.size() / 2.0, galley, stroke);
}

fn open_folder(path: &std::path::Path) {
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(path).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("explorer").arg(path).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(path).spawn();
}

fn apply_original_n64_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.faint_bg_color = PANEL2;
    visuals.extreme_bg_color = Color32::from_rgb(14, 13, 43);
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = PRIMARY_BTN;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, LINE);
    visuals.widgets.inactive.bg_fill = PANEL2;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, LINE2);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(44, 42, 108);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.bg_fill = PRIMARY_BTN;
    ctx.set_theme(egui::Theme::Dark); // not the system's light mode: the design is dark only
    ctx.set_visuals(visuals);
}

/// N64_SNAP=<file.ppm> (debug): show the tab named by N64_SNAP_TAB (pipeline, decompiler, history,
/// settings), save a screenshot of the window to the file and quit
fn snap_tick(ctx: &egui::Context, tab: &mut Tab) {
    let Ok(path) = std::env::var("N64_SNAP") else { return };
    let frame = ctx.cumulative_pass_nr();
    if frame == 0 {
        if let Some((w, h)) = std::env::var("N64_SNAP_SIZE").ok().and_then(|v| { let (a, b) = v.split_once('x')?; Some((a.parse::<f32>().ok()?, b.parse::<f32>().ok()?)) }) {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(w, h)));
        }
        *tab = match std::env::var("N64_SNAP_TAB").unwrap_or_default().as_str() {
            "decompiler" => Tab::Decompiler,
            "history" => Tab::History,
            "mods" => Tab::Mods,
            "settings" => Tab::Settings,
            _ => Tab::Pipeline,
        };
    }
    if frame == 40 {
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
    }
    let shot = ctx.input(|i| {
        i.events.iter().find_map(|e| match e {
            egui::Event::Screenshot { image, .. } => Some(image.clone()),
            _ => None,
        })
    });
    if let Some(img) = shot {
        let [w, h] = img.size;
        let mut out = format!("P6\n{w} {h}\n255\n").into_bytes();
        for p in &img.pixels {
            out.extend_from_slice(&[p.r(), p.g(), p.b()]);
        }
        let _ = fs::write(&path, out);
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
    ctx.request_repaint();
}
