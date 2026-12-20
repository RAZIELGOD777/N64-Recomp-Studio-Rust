#![allow(dead_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]
mod plat;
mod appimage;
mod c2cpp;
mod c2rs;
mod config;
mod recompile;
mod decomp_hints;
mod ghidra;
mod m2cprep;
mod mods;
mod n64tools;
mod pipeline;
mod project;
mod templates;
mod ui;

use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc;

fn main() -> eframe::Result<()> {
    plat::attach_console();
    let args: Vec<String> = std::env::args().collect();

    // CLI mode: --import <rom.z64|.v64|.n64>
    if let Some(i) = args.iter().position(|a| a == "--import") {
        let Some(rom_arg) = args.get(i + 1) else {
            eprintln!("Usage: n64-recomp-studio --import <rom.z64|.v64|.n64>");
            std::process::exit(1);
        };
        let cfg = config::AppConfig::load();
        match project::import_rom(&cfg, &PathBuf::from(rom_arg)) {
            Ok(p) => {
                println!("Imported {} ({}) -> {}", p.title, p.crc1, p.dir.display());
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("Import failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    // CLI mode: --mod <create|build|install|remove|to-c|merge> <project_dir> <mod name or folder> [second mod folder]
    if let Some(i) = args.iter().position(|a| a == "--mod") {
        let (Some(action), Some(proj)) = (args.get(i + 1), args.get(i + 2)) else {
            eprintln!("Usage: n64-recomp-studio --mod <create|build|install|remove|to-c|merge> <project_dir> <mod> [mod2]");
            std::process::exit(1);
        };
        let proj = PathBuf::from(proj);
        let arg = args.get(i + 3).cloned().unwrap_or_default();
        let mod_dir = {
            let p = PathBuf::from(&arg);
            if p.join("mod.toml").is_file() { p } else { mods::mods_root(&proj).join(&arg) }
        };
        let cfg = config::AppConfig::load();
        let tools = config::ToolStatus::detect(&cfg);
        let (tx, rx) = mpsc::channel::<config::LogEvent>();
        let printer = std::thread::spawn(move || {
            for ev in rx {
                println!("[{:?}] {}", ev.kind, ev.text);
            }
        });
        let ctx = config::JobCtx::new(tx);
        let res = match action.as_str() {
            "create" => mods::create_mod(&proj, &arg, args.get(i + 4).map(|s| s.as_str()).unwrap_or(""))
                .map(|d| format!("Created {}", d.display())),
            "build" => mods::build_mod(&ctx, &cfg, &tools, &proj, &mod_dir),
            "install" => mods::install_mod(&ctx, &cfg, &proj, &mod_dir),
            "remove" => mods::uninstall_mod(&cfg, &proj, &mod_dir),
            "to-c" => mods::offline_compile(&ctx, &cfg, &proj, &mod_dir),
            "merge" => {
                let b = args.get(i + 4).map(PathBuf::from).unwrap_or_default();
                let b = if b.join("mod.toml").is_file() { b } else { mods::mods_root(&proj).join(b) };
                mods::merge_mods(&ctx, &cfg, &proj, &mod_dir, &b)
            }
            _ => Err(format!("Unknown mod action: {}", action)),
        };
        drop(ctx);
        let _ = printer.join();
        match res {
            Ok(msg) => {
                println!("{}", msg);
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                std::process::exit(1);
            }
        }
    }

    // CLI mode: --step <step> [project_dir]
    if let Some(i) = args.iter().position(|a| a == "--step") {
        let step = args.get(i + 1).cloned().unwrap_or_default();
        let proj_dir = args.get(i + 2).map(PathBuf::from);
        let cfg = config::AppConfig::load();
        let tools = config::ToolStatus::detect(&cfg);
        let (tx, rx) = mpsc::channel::<config::LogEvent>();
        let printer = std::thread::spawn(move || {
            for ev in rx {
                println!("[{:?}] {}", ev.kind, ev.text);
            }
        });
        let ctx = config::JobCtx::new(tx);
        let res = pipeline::dispatch_step(&step, &ctx, &cfg, &tools, proj_dir.as_deref());
        drop(ctx);
        let _ = printer.join();
        match res {
            Ok(msg) => {
                println!("{}", msg);
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                std::process::exit(1);
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("N64 Recomp Studio")
            .with_app_id("n64-recomp-studio")
            .with_inner_size([1280.0, 760.0])
            .with_min_inner_size([880.0, 540.0])
            .with_maximized(true),
        ..Default::default()
    };

    eframe::run_native(
        "N64 Recomp Studio",
        options,
        Box::new(|cc| Ok(Box::new(ui::N64StudioApp::new(cc)))),
    )
}
