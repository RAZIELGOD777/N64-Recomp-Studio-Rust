use crate::config::{run_cmd, AppConfig, JobCtx, ToolStatus};
use crate::m2cprep::prepare_m2c_asm;
use crate::project::{decomp_path, func_index, read_func_asm, read_info_value, walk_files, FuncEntry};
use regex::Regex;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn is_ghidra_enabled(project_dir: &Path) -> bool {
    !project_dir.join("config").join("ghidra.off").is_file()
}

pub fn toggle_ghidra(ctx: &JobCtx, project_dir: &Path) -> Result<String, String> {
    let off = project_dir.join("config").join("ghidra.off");
    if let Some(p) = off.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    if off.is_file() {
        let _ = fs::remove_file(&off);
        let msg = "Ghidra ON: Find functions and Decompile will use Ghidra.";
        ctx.ui(msg);
        Ok(msg.into())
    } else {
        fs::write(
            &off,
            "Ghidra is off for this game. Delete this file or toggle Ghidra in Studio to re-enable.\n",
        )
        .map_err(|e| e.to_string())?;
        let msg = "Ghidra OFF for this game.";
        ctx.ui(msg);
        Ok(msg.into())
    }
}

pub fn open_ghidra_gui(ctx: &JobCtx, tools: &ToolStatus, project_dir: &Path) -> Result<String, String> {
    let gh = tools
        .ghidra
        .as_ref()
        .ok_or_else(|| "Ghidra not found (install Ghidra 12+ in ~/.local/opt or Tools/).".to_string())?;
    let gpr = project_dir.join("ghidra").join("n64.gpr");
    if !gpr.is_file() {
        return Err("No Ghidra project yet: click 'Ghidra Decompile' first to create ghidra/n64.gpr.".into());
    }
    let mut cmd = crate::plat::cmd(&gh.gui);
    cmd.arg(&gpr);
    for (k, v) in &gh.env {
        cmd.env(k, v);
    }
    cmd.spawn().map_err(|e| format!("Failed to launch Ghidra GUI: {}", e))?;
    let msg = format!("Opened {} in Ghidra.", gpr.display());
    ctx.ui(&msg);
    Ok(msg)
}

/// Build the exact `in.json` schema expected by `N64RSAnalyze.java`.
fn build_ghidra_input_json(project_dir: &Path) -> Result<Value, String> {
    let rom_path = project_dir.join("rom").join("base.z64");
    let rom_len = fs::metadata(&rom_path)
        .map_err(|e| format!("stat base.z64: {}", e))?
        .len() as usize;

    let mut sections: Vec<Value> = Vec::new();
    let mut names_map = serde_json::Map::new();

    // Parse symbols/*.toml if present
    let syms_files = walk_files(&project_dir.join("symbols"), |p| {
        p.extension().and_then(|e| e.to_str()) == Some("toml")
    });
    let sec_name_re = Regex::new(r#"^\s*name\s*=\s*"([^"]+)""#).unwrap();
    let rom_re = Regex::new(r"^\s*rom\s*=\s*(0x[0-9A-Fa-f]+|\d+)").unwrap();
    let vram_re = Regex::new(r"^\s*vram\s*=\s*(0x[0-9A-Fa-f]+|\d+)").unwrap();
    let size_re = Regex::new(r"^\s*size\s*=\s*(0x[0-9A-Fa-f]+|\d+)").unwrap();
    let fn_re = Regex::new(
        r#"\{\s*name\s*=\s*"([^"]+)"\s*,\s*vram\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*,\s*size\s*=\s*(0x[0-9A-Fa-f]+|\d+)"#,
    )
    .unwrap();

    if let Some(syms_path) = syms_files.first() {
        if let Ok(txt) = fs::read_to_string(syms_path) {
            let mut cur_name = String::new();
            let mut cur_rom = 0u64;
            let mut cur_vram = 0u64;
            let mut cur_size = 0u64;
            let mut cur_funcs: Vec<Value> = Vec::new();
            let mut in_sec = false;

            let flush = |sections: &mut Vec<Value>,
                         cur_name: &str,
                         cur_rom: u64,
                         cur_vram: u64,
                         cur_size: u64,
                         cur_funcs: &mut Vec<Value>| {
                if cur_size > 0 && (cur_rom as usize) < rom_len {
                    let clamped = cur_size.min((rom_len as u64).saturating_sub(cur_rom));
                    sections.push(json!({
                        "name": if cur_name.is_empty() { ".text" } else { cur_name },
                        "rom": cur_rom,
                        "vram": cur_vram,
                        "size": clamped,
                        "functions": std::mem::take(cur_funcs),
                    }));
                } else {
                    cur_funcs.clear();
                }
            };

            for line in txt.lines() {
                let t = line.trim();
                if t == "[[section]]" {
                    if in_sec {
                        flush(&mut sections, &cur_name, cur_rom, cur_vram, cur_size, &mut cur_funcs);
                    }
                    in_sec = true;
                    cur_name.clear();
                    cur_rom = 0;
                    cur_vram = 0;
                    cur_size = 0;
                    continue;
                }
                if !in_sec {
                    continue;
                }
                if let Some(cap) = sec_name_re.captures(t) {
                    cur_name = cap[1].to_string();
                } else if let Some(cap) = rom_re.captures(t) {
                    cur_rom = parse_u64(&cap[1]);
                } else if let Some(cap) = vram_re.captures(t) {
                    cur_vram = parse_u64(&cap[1]);
                } else if let Some(cap) = size_re.captures(t) {
                    cur_size = parse_u64(&cap[1]);
                } else if let Some(cap) = fn_re.captures(t) {
                    let fname = cap[1].to_string();
                    let fvram = parse_u64(&cap[2]);
                    let fsize = parse_u64(&cap[3]);
                    names_map.insert(format!("0x{:08x}", fvram), json!(fname));
                    cur_funcs.push(json!({
                        "name": fname,
                        "vram": fvram,
                        "size": fsize,
                    }));
                }
            }
            if in_sec {
                flush(&mut sections, &cur_name, cur_rom, cur_vram, cur_size, &mut cur_funcs);
            }
        }
    }

    // Fallback: if no symbols yet, map the main code segment starting at 0x1000
    if sections.is_empty() {
        let entry = read_info_value(project_dir, "EntryPoint")
            .map(|s| parse_u64(&s))
            .unwrap_or(0x8000_0400);
        let main_size = (0x10_0000usize).min(rom_len.saturating_sub(0x1000)) as u64;
        sections.push(json!({
            "name": ".text",
            "rom": 0x1000u64,
            "vram": entry,
            "size": main_size,
            "starts": [entry],
            "functions": [],
        }));
    }

    Ok(json!({
        "names": names_map,
        "sections": sections,
    }))
}

fn parse_u64(s: &str) -> u64 {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).unwrap_or(0)
    } else {
        t.parse::<u64>().unwrap_or(0)
    }
}

pub fn run_ghidra_pass(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
    decomp_dir: Option<&Path>,
) -> Result<i32, String> {
    let gh = tools
        .ghidra
        .as_ref()
        .ok_or_else(|| "Ghidra not installed (install Ghidra 12+ in ~/.local/opt or Tools/).".to_string())?;
    let rom = project_dir.join("rom").join("base.z64");
    if !rom.is_file() {
        return Err("rom/base.z64 not found.".into());
    }
    let gh_dir = project_dir.join("ghidra");
    fs::create_dir_all(&gh_dir).map_err(|e| e.to_string())?;
    let scripts_dir = cfg.ghidra_scripts_dir();

    let in_json = build_ghidra_input_json(project_dir)?;
    let in_path = gh_dir.join("in.json");
    let out_path = gh_dir.join("out.json");
    fs::write(&in_path, serde_json::to_string_pretty(&in_json).unwrap())
        .map_err(|e| format!("write in.json: {}", e))?;

    let gh_dir_s = gh_dir.to_string_lossy().into_owned();
    let rom_s = rom.to_string_lossy().into_owned();
    let scripts_s = scripts_dir.to_string_lossy().into_owned();
    let in_s = in_path.to_string_lossy().into_owned();
    let out_s = out_path.to_string_lossy().into_owned();
    let decomp_s = decomp_dir.map(|d| {
        let _ = fs::create_dir_all(d);
        d.to_string_lossy().into_owned()
    });

    let mut args: Vec<&str> = vec![
        &gh_dir_s,
        "n64",
        "-import",
        &rom_s,
        "-overwrite",
        "-processor",
        "MIPS:BE:64:64-32addr",
        "-loader",
        "BinaryLoader",
        "-noanalysis",
        "-scriptPath",
        &scripts_s,
        "-postScript",
        "N64RSAnalyze.java",
        &in_s,
        &out_s,
    ];
    if let Some(ref ds) = decomp_s {
        args.push(ds);
    }

    ctx.ui(format!(
        "Running Ghidra ({}) -> N64RSAnalyze.java{}...",
        gh.dir.file_name().unwrap_or_default().to_string_lossy(),
        if decomp_dir.is_some() { " + full C decompilation" } else { "" }
    ));
    run_cmd(ctx, &gh.headless, &args, Some(project_dir), Some(&gh.env))
}

pub fn ghidra_decompile_all(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let decomp_dir = project_dir.join("decomp");
    fs::create_dir_all(&decomp_dir).map_err(|e| e.to_string())?;
    let code = run_ghidra_pass(ctx, cfg, tools, project_dir, Some(&decomp_dir))?;
    if code != 0 {
        return Err(format!("Ghidra decompilation failed with exit code {}", code));
    }
    let count = walk_files(&decomp_dir, |p| {
        p.extension().and_then(|e| e.to_str()) == Some("c")
    })
    .len();
    write_decomp_bundle(project_dir);
    let msg = format!("Ghidra decompiled {} C files into decomp/.", count);
    ctx.ui(&msg);
    Ok(msg)
}

pub fn ghidra_decompile_one(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
    entry: &FuncEntry,
) -> Result<String, String> {
    let gh = tools
        .ghidra
        .as_ref()
        .ok_or_else(|| "Ghidra not installed.".to_string())?;
    let gh_dir = project_dir.join("ghidra");
    if !gh_dir.join("n64.gpr").is_file() {
        ctx.ui("Initializing Ghidra project (ghidra/n64.gpr) for first time...");
        let code = run_ghidra_pass(ctx, cfg, tools, project_dir, None)?;
        if code != 0 {
            return Err(format!("Ghidra project init failed (code {})", code));
        }
    }

    let dst = decomp_path(project_dir, &entry.name);
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let gh_dir_s = gh_dir.to_string_lossy().into_owned();
    let scripts_s = cfg.ghidra_scripts_dir().to_string_lossy().into_owned();
    let dst_s = dst.to_string_lossy().into_owned();
    let spec = format!("{}@0x{:08X}", entry.name, entry.vram);

    ctx.ui(format!("Ghidra decompiling {}...", spec));
    let code = run_cmd(
        ctx,
        &gh.headless,
        &[
            &gh_dir_s,
            "n64",
            "-process",
            "-noanalysis",
            "-readOnly",
            "-scriptPath",
            &scripts_s,
            "-postScript",
            "N64RSDecompFns.java",
            &dst_s,
            &spec,
        ],
        Some(project_dir),
        Some(&gh.env),
    )?;
    if code != 0 {
        return Err(format!("Ghidra N64RSDecompFns failed (code {})", code));
    }
    let c_code = fs::read_to_string(&dst).unwrap_or_default();
    ctx.ui(format!("Ghidra decompiled {} -> {}", entry.name, dst.display()));
    Ok(c_code)
}

pub fn ghidra_decompile_crash(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let gh = tools
        .ghidra
        .as_ref()
        .ok_or_else(|| "Ghidra not found.".to_string())?;
    let log_path = project_dir.join("reports").join("last_play.log");
    let log_txt = fs::read_to_string(&log_path)
        .map_err(|_| "No last_play.log found. Run the game first so a crash trace is recorded.".to_string())?;
    let fn_re = Regex::new(r"\b(func_([0-9A-Fa-f]{8}))\b").unwrap();
    let mut specs: Vec<String> = Vec::new();
    for cap in fn_re.captures_iter(&log_txt) {
        let spec = format!("{}@0x{}", &cap[1], &cap[2]);
        if !specs.contains(&spec) {
            specs.push(spec);
        }
        if specs.len() >= 12 {
            break;
        }
    }
    if specs.is_empty() {
        return Err("No func_XXXXXXXX addresses found in last_play.log.".into());
    }

    let gh_dir = project_dir.join("ghidra");
    if !gh_dir.join("n64.gpr").is_file() {
        run_ghidra_pass(ctx, cfg, tools, project_dir, None)?;
    }

    let out_file = project_dir.join("reports").join("ghidra_crash_decomp.c");
    let gh_dir_s = gh_dir.to_string_lossy().into_owned();
    let scripts_s = cfg.ghidra_scripts_dir().to_string_lossy().into_owned();
    let out_s = out_file.to_string_lossy().into_owned();

    let mut args: Vec<&str> = vec![
        &gh_dir_s,
        "n64",
        "-process",
        "-noanalysis",
        "-readOnly",
        "-scriptPath",
        &scripts_s,
        "-postScript",
        "N64RSDecompFns.java",
        &out_s,
    ];
    for s in &specs {
        args.push(s.as_str());
    }

    ctx.ui(format!("Decompiling {} crash functions in Ghidra...", specs.len()));
    let code = run_cmd(ctx, &gh.headless, &args, Some(project_dir), Some(&gh.env))?;
    if code != 0 {
        return Err(format!("Ghidra exited with code {}", code));
    }
    Ok(format!(
        "Decompiled {} crash functions -> {}",
        specs.len(),
        out_file.display()
    ))
}

pub fn m2c_decompile_one(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
    entry: &FuncEntry,
) -> Result<String, String> {
    let py = tools
        .python
        .as_ref()
        .ok_or_else(|| "Python not found. Run Setup Tools.".to_string())?;
    let m2c_dir = crate::config::find_m2c_dir(cfg)
        .ok_or_else(|| "m2c not found (Tools/m2c or bundled).".to_string())?;
    let raw_asm = read_func_asm(entry);
    let prepared = prepare_m2c_asm(project_dir, &raw_asm);
    let tmp_dir = project_dir.join("decomp").join("_tmp");
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let asm_tmp = tmp_dir.join(format!("{}.s", entry.name));
    fs::write(&asm_tmp, prepared).map_err(|e| e.to_string())?;

    let m2c_script = if m2c_dir.join("m2c.py").is_file() {
        m2c_dir.join("m2c.py")
    } else {
        m2c_dir.join("src").join("m2c").join("main.py")
    };
    let out = crate::plat::cmd(py)
        .args([
            m2c_script.to_string_lossy().as_ref(),
            "--target",
            "mips-ido-c",
            asm_tmp.to_string_lossy().as_ref(),
        ])
        .current_dir(&m2c_dir)
        .output()
        .map_err(|e| format!("Failed to run m2c: {}", e))?;

    let _ = fs::remove_file(&asm_tmp);
    let c_code = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() || c_code.trim().is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("m2c failed on {}: {}", entry.name, err.trim()));
    }
    let dst = decomp_path(project_dir, &entry.name);
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    fs::write(&dst, &c_code).map_err(|e| e.to_string())?;
    ctx.ui(format!("Decompiled {} -> {}", entry.name, dst.display()));
    Ok(c_code)
}

pub fn decompile_all(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    if is_ghidra_enabled(project_dir) && tools.ghidra.is_some() {
        ctx.ui("Decompiling all functions with Ghidra...");
        if let Ok(msg) = ghidra_decompile_all(ctx, cfg, tools, project_dir) {
            return Ok(msg);
        }
        ctx.stderr("Ghidra decompile failed; falling back to m2c...");
    }

    let funcs = func_index(project_dir);
    if funcs.is_empty() {
        return Err("No functions found in disasm/asm. Run Splat Split first.".into());
    }
    ctx.ui(format!("Decompiling {} functions with m2c...", funcs.len()));
    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    for (idx, f) in funcs.iter().enumerate() {
        if ctx.is_cancelled() {
            return Err("Cancelled".into());
        }
        if idx % 25 == 0 {
            ctx.ui(format!("m2c progress: {}/{} (ok: {}, failed: {})", idx, funcs.len(), ok_count, fail_count));
        }
        match m2c_decompile_one(ctx, cfg, tools, project_dir, f) {
            Ok(_) => ok_count += 1,
            Err(_) => fail_count += 1,
        }
    }
    write_decomp_bundle(project_dir);
    Ok(format!("Decompiled {} functions ({} failed).", ok_count, fail_count))
}

pub fn write_decomp_bundle(project_dir: &Path) {
    let decomp_dir = project_dir.join("decomp");
    let files = walk_files(&decomp_dir, |p| {
        p.extension().and_then(|e| e.to_str()) == Some("c")
            && p.file_name().and_then(|n| n.to_str()) != Some("all_decomp.c")
    });
    let mut bundle = String::from("/* N64 Recomp Studio — Combined Decompiled Functions */\n\n");
    for f in files {
        if let Ok(txt) = fs::read_to_string(&f) {
            bundle.push_str(&format!(
                "/* === {} === */\n{}\n\n",
                f.file_name().unwrap_or_default().to_string_lossy(),
                txt
            ));
        }
    }
    let _ = fs::write(decomp_dir.join("all_decomp.c"), bundle);
}
