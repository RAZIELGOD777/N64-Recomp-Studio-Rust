use crate::appimage::export_appimage;
use crate::c2cpp::translate_generated_to_cpp;
use crate::c2rs::{build_rust_game, translate_generated_to_rust};
use crate::config::{run_cmd, run_cmd_capture, AppConfig, JobCtx, ToolStatus};
use crate::decomp_hints::load_decomp_hints;
use crate::ghidra::{
    decompile_all, ghidra_decompile_all, ghidra_decompile_crash, is_ghidra_enabled,
    open_ghidra_gui, run_ghidra_pass, toggle_ghidra,
};
use crate::n64tools::{
    find_overlays, find_rsp_ucodes, identify_libultra, identify_tiny_libultra, FuncSpan,
    MainSegment, SeenLoad,
};
use crate::project::{
    be32, find_generated_dir, find_pc_exe, project_lang, read_info_value, safe_target_name,
    walk_files, OutputLang,
};
use crate::templates::{LOOP_POLL_CPP, NATIVE_CMAKE, TRACE_CPP, TRACE_H, UNIVERSAL_HOST_CPP};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

const HOST_OWNED_NAMES: &[&str] = &[
    "abs", "labs", "llabs", "div", "ldiv", "lldiv", "atoi", "atol", "atoll", "atof", "strtol",
    "strtoul", "strtoll", "strtoull", "strtod", "strtof", "exit", "abort", "atexit", "qsort",
    "bsearch", "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp",
    "strlen", "strcpy", "strncpy", "strcat", "strncat", "strcmp", "strncmp", "strchr", "strrchr",
    "strstr", "sprintf", "snprintf", "vsprintf", "vsnprintf", "printf", "fprintf", "puts", "putchar",
    "sin", "cos", "tan", "asin", "acos", "atan", "atan2", "sinf", "cosf", "tanf", "sqrt", "sqrtf",
    "floor", "floorf", "ceil", "ceilf", "fabs", "fabsf", "pow", "powf", "fmod", "fmodf", "main",
];

pub fn dispatch_step(
    step: &str,
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: Option<&Path>,
) -> Result<String, String> {
    match step {
        "setup-tools" => step_setup_tools(ctx, cfg, tools),
        "runtime-base" => step_runtime_base(ctx, cfg, tools),
        _ => {
            let proj = project_dir
                .ok_or_else(|| "Select or import a project first.".to_string())?;
            match step {
                "splat-config" => step_splat_config(ctx, tools, proj),
                "splat-split" => step_splat_split(ctx, tools, proj),
                "symbols" => step_symbols(ctx, cfg, tools, proj),
                "find-overlays" => step_find_overlays(ctx, cfg, proj),
                "discovery-config" => step_discovery_config(ctx, proj),
                "recomp" => step_recomp(ctx, cfg, tools, proj),
                "cpp" => step_cpp(ctx, proj),
                "rust" => step_rust(ctx, tools, proj),
                "rsp" => step_rsp(ctx, tools, proj),
                "build-exe" => step_build_exe(ctx, cfg, tools, proj),
                "play" => step_play_game(ctx, cfg, proj),
                "run-all" => step_run_all(ctx, cfg, tools, proj),
                "decompile" => decompile_all(ctx, cfg, tools, proj),
                "ghidra-decompile" => ghidra_decompile_all(ctx, cfg, tools, proj),
                "analyze" => step_analyze(ctx, cfg, proj),
                "autofix" => step_autofix(ctx, cfg, tools, proj),
                "ghidra-crash" => ghidra_decompile_crash(ctx, cfg, tools, proj),
                "ghidra-toggle" => toggle_ghidra(ctx, proj),
                "ghidra-open" => open_ghidra_gui(ctx, tools, proj),
                "report" => step_problem_report(ctx, cfg, proj),
                "trace" => step_trace_toggle(ctx, proj),
                "sound" => step_sound_mode(ctx, proj),
                "rebuild" => step_rebuild_from_functions(ctx, cfg, tools, proj),
                "forget" => step_forget_learned(ctx, proj),
                "appimage" => export_appimage(ctx, cfg, tools, proj),
                "texture-pack" => step_texture_pack(ctx, cfg, tools, proj),
                _ => Err(format!("Unknown pipeline step: {}", step)),
            }
        }
    }
}

pub fn step_setup_tools(ctx: &JobCtx, cfg: &AppConfig, tools: &ToolStatus) -> Result<String, String> {
    fs::create_dir_all(&cfg.tools_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&cfg.build_root).map_err(|e| e.to_string())?;

    // 1. Python venv + splat64
    let venv_py = if cfg!(windows) {
        cfg.venv_dir.join("Scripts/python.exe")
    } else {
        cfg.venv_dir.join("bin/python")
    };
    if !venv_py.is_file() {
        let sys_py = tools
            .python
            .as_ref()
            .ok_or_else(|| "System Python 3 not found. Install python3 first.".to_string())?;
        ctx.ui(format!("Creating Python venv at {}...", cfg.venv_dir.display()));
        let code = run_cmd(ctx, sys_py, &["-m", "venv", &cfg.venv_dir.to_string_lossy()], None, None)?;
        if code != 0 {
            return Err(format!("Failed to create Python venv (code {})", code));
        }
    }
    ctx.ui("Installing/verifying splat64 and pyyaml in venv...");
    let _ = run_cmd(ctx, &venv_py, &["-m", "pip", "install", "-q", "splat64[mips]", "pyyaml"], None, None);

    // 2. N64Recomp + RSPRecomp
    let recomp_dir = cfg.tools_dir.join("N64Recomp");
    if let Some(git) = &tools.git {
        if !recomp_dir.join("CMakeLists.txt").is_file() {
            ctx.ui("Cloning N64Recomp...");
            let code = run_cmd(
                ctx,
                git,
                &["clone", "--recursive", "https://github.com/N64Recomp/N64Recomp.git", &recomp_dir.to_string_lossy()],
                None,
                None,
            )?;
            if code != 0 {
                return Err(format!("git clone N64Recomp failed (code {})", code));
            }
        }
        let m2c_dir = cfg.tools_dir.join("m2c");
        if !m2c_dir.is_dir() {
            ctx.ui("Cloning m2c...");
            let _ = run_cmd(
                ctx,
                git,
                &["clone", "https://github.com/matt-kempster/m2c.git", &m2c_dir.to_string_lossy()],
                None,
                None,
            );
        }
    }

    if let Some(cmake) = &tools.cmake {
        if recomp_dir.join("CMakeLists.txt").is_file() {
            let bdir = recomp_dir.join("build");
            ctx.ui("Building N64Recomp & RSPRecomp...");
            let mut cargs = vec!["-S", recomp_dir.to_str().unwrap(), "-B", bdir.to_str().unwrap(), "-DCMAKE_BUILD_TYPE=Release"];
            if tools.ninja.is_some() {
                cargs.push("-G");
                cargs.push("Ninja");
            }
            let code = run_cmd(ctx, cmake, &cargs, None, None)?;
            if code != 0 {
                return Err(format!("CMake configure N64Recomp failed (code {})", code));
            }
            let code = run_cmd(ctx, cmake, &["--build", bdir.to_str().unwrap(), "--parallel"], None, None)?;
            if code != 0 {
                return Err(format!("CMake build N64Recomp failed (code {})", code));
            }
        }
    }

    ctx.ui("Tools setup complete.");
    Ok("Tools setup complete.".into())
}

pub fn step_runtime_base(ctx: &JobCtx, cfg: &AppConfig, tools: &ToolStatus) -> Result<String, String> {
    let git = tools
        .git
        .as_ref()
        .ok_or_else(|| "git not found in PATH.".to_string())?;
    fs::create_dir_all(&cfg.runtime_root).map_err(|e| e.to_string())?;

    let n64rt = cfg.runtime_root.join("N64ModernRuntime");
    if !n64rt.join("CMakeLists.txt").is_file() {
        ctx.ui("Cloning N64ModernRuntime...");
        let code = run_cmd(
            ctx,
            git,
            &["clone", "--recursive", "https://github.com/N64Recomp/N64ModernRuntime.git", &n64rt.to_string_lossy()],
            None,
            None,
        )?;
        if code != 0 {
            return Err(format!("git clone N64ModernRuntime failed (code {})", code));
        }
    }

    let rt64 = cfg.runtime_root.join("rt64");
    if !rt64.join("CMakeLists.txt").is_file() {
        ctx.ui("Cloning RT64...");
        let code = run_cmd(
            ctx,
            git,
            &["clone", "--recursive", "https://github.com/rt64/rt64.git", &rt64.to_string_lossy()],
            None,
            None,
        )?;
        if code != 0 {
            return Err(format!("git clone RT64 failed (code {})", code));
        }
    }

    ctx.ui("Runtime base ready (N64ModernRuntime + RT64).");
    Ok("Runtime base ready.".into())
}

pub fn step_splat_config(ctx: &JobCtx, tools: &ToolStatus, project_dir: &Path) -> Result<String, String> {
    let py = tools
        .python
        .as_ref()
        .ok_or_else(|| "Python 3.12 / venv not found. Run Setup Tools first.".to_string())?;
    let dis = project_dir.join("disasm");
    fs::create_dir_all(&dis).map_err(|e| e.to_string())?;

    let wrapper = r#"
import re, sys, inspect
from pathlib import Path
from splat.util.n64 import rominfo
from splat.scripts import create_config as cc

_gi = rominfo.get_info
def gi(*a, **k):
    r = _gi(*a, **k)
    try:
        r.name = re.sub(r'[^A-Za-z0-9 ._-]+', ' ', r.name).strip() or 'game'
    except Exception:
        pass
    return r
rominfo.get_info = gi

_pe = rominfo.N64EntrypointInfo.parse_rom_bytes
def pe(rom_bytes, *a, **k):
    try:
        return _pe(rom_bytes, *a, **k)
    except RuntimeError:
        b = bytearray(rom_bytes)
        for o in range(0x1000, min(len(b), 0x1400), 4):
            w = int.from_bytes(b[o:o+4], 'big')
            if (w >> 26) == 0 and (w & 0x3f) == 9:
                b[o:o+4] = ((w & 0x03E00000) | 8).to_bytes(4, 'big')
        return _pe(bytes(b), *a, **k)
rominfo.N64EntrypointInfo.parse_rom_bytes = staticmethod(pe)
cc.main(*[Path(sys.argv[1]), None][:len(inspect.signature(cc.main).parameters)])
"#;
    ctx.ui("Generating Splat YAML config...");
    let code = run_cmd(ctx, py, &["-c", wrapper, "../rom/base.z64"], Some(&dis), None)?;
    if code != 0 {
        return Err(format!("splat create_config failed with code {}", code));
    }
    Ok("Splat config generated.".into())
}

pub fn step_splat_split(ctx: &JobCtx, tools: &ToolStatus, project_dir: &Path) -> Result<String, String> {
    let py = tools
        .python
        .as_ref()
        .ok_or_else(|| "Python not found. Run Setup Tools first.".to_string())?;
    let dis = project_dir.join("disasm");
    let yamls = walk_files(&dis, |p| p.extension().and_then(|e| e.to_str()) == Some("yaml"));
    let yaml = yamls
        .first()
        .ok_or_else(|| "No Splat YAML found in disasm/. Run Splat Config first.".to_string())?;

    if !cfg!(windows) {
        if let Ok(y) = fs::read_to_string(yaml) {
            let re = Regex::new(r"(?m)^(\s*[A-Za-z_]*(?:path|dir|_path|_dir)[A-Za-z_]*\s*:\s*)(.*)$").unwrap();
            let fixed = re.replace_all(&y, |caps: &regex::Captures| {
                let v = &caps[2];
                if v.contains('\\') {
                    format!("{}{}", &caps[1], v.replace('\\', "/"))
                } else {
                    caps[0].to_string()
                }
            });
            if fixed.as_ref() != y.as_str() {
                let _ = fs::write(yaml, fixed.as_ref());
                ctx.ui("Normalized Windows backslashes in Splat YAML to forward slashes.");
            }
        }
    }

    let yname = yaml.file_name().unwrap().to_string_lossy().into_owned();
    ctx.ui(format!("Running splat split on {}...", yname));
    let code = run_cmd(ctx, py, &["-m", "splat", "split", &yname], yaml.parent(), None)?;
    if code != 0 {
        return Err(format!("splat split failed with code {}", code));
    }
    Ok("Splat split completed.".into())
}

pub fn step_symbols(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let rom_path = project_dir.join("rom").join("base.z64");
    let rom = fs::read(&rom_path).map_err(|e| format!("read base.z64: {}", e))?;
    let asm_dir = project_dir.join("disasm").join("asm");
    let asm_files = walk_files(&asm_dir, |p| p.extension().and_then(|e| e.to_str()) == Some("s"));
    if asm_files.is_empty() {
        return Err("No split assembly files in disasm/asm. Run Splat Split first.".into());
    }

    ctx.ui(format!("Scanning {} assembly files for functions...", asm_files.len()));
    let glabel_re = Regex::new(r"^\s*glabel\s+([A-Za-z_.$][A-Za-z0-9_.$]*)").unwrap();
    let endlabel_re = Regex::new(r"^\s*endlabel\s+([A-Za-z_.$][A-Za-z0-9_.$]*)").unwrap();
    let insn_re = Regex::new(r"/\*\s*([0-9A-Fa-f]+)\s+([0-9A-Fa-f]{8})\s+[0-9A-Fa-f]{8}\s*\*/").unwrap();

    let mut funcs: Vec<FuncSpan> = Vec::new();
    for f in &asm_files {
        let Ok(txt) = fs::read_to_string(f) else { continue };
        let mut cur_name: Option<String> = None;
        let mut start_rom: Option<usize> = None;
        let mut start_vram: Option<u32> = None;
        let mut last_rom: usize = 0;

        for line in txt.lines() {
            if let Some(cap) = glabel_re.captures(line) {
                if let (Some(nm), Some(sr), Some(sv)) = (cur_name.take(), start_rom.take(), start_vram.take()) {
                    let sz = last_rom.saturating_sub(sr) + 4;
                    if sz >= 4 && sr + sz <= rom.len() {
                        funcs.push(FuncSpan { name: nm, rom: sr, vram: sv, size: sz });
                    }
                }
                cur_name = Some(cap[1].to_string());
                start_rom = None;
                start_vram = None;
            } else if cur_name.is_some() {
                if let Some(cap) = insn_re.captures(line) {
                    let r = usize::from_str_radix(&cap[1], 16).unwrap_or(0);
                    let v = u32::from_str_radix(&cap[2], 16).unwrap_or(0);
                    if start_rom.is_none() {
                        start_rom = Some(r);
                        start_vram = Some(v);
                    }
                    last_rom = r;
                }
                if let Some(cap) = endlabel_re.captures(line) {
                    if cur_name.as_deref() == Some(&cap[1]) {
                        if let (Some(nm), Some(sr), Some(sv)) = (cur_name.take(), start_rom.take(), start_vram.take()) {
                            let sz = last_rom.saturating_sub(sr) + 4;
                            if sz >= 4 && sr + sz <= rom.len() {
                                funcs.push(FuncSpan { name: nm, rom: sr, vram: sv, size: sz });
                            }
                        }
                    }
                }
            }
        }
        if let (Some(nm), Some(sr), Some(sv)) = (cur_name.take(), start_rom.take(), start_vram.take()) {
            let sz = last_rom.saturating_sub(sr) + 4;
            if sz >= 4 && sr + sz <= rom.len() {
                funcs.push(FuncSpan { name: nm, rom: sr, vram: sv, size: sz });
            }
        }
    }

    // Apply decomp hints if available for this ROM SHA-1
    if let Some(hints) = load_decomp_hints(cfg, project_dir) {
        ctx.ui(format!(
            "Loaded decomp hints ({}) with {} known functions.",
            hints.source,
            hints.funcs.len()
        ));
        let by_rom: HashMap<usize, &str> = hints.funcs.iter().map(|h| (h.rom, h.name.as_str())).collect();
        for f in &mut funcs {
            if let Some(&hname) = by_rom.get(&f.rom) {
                f.name = hname.to_string();
            }
        }
    }

    // Match libultra signatures
    let sig_file = cfg.sig_file();
    let mut lib_hits = 0usize;
    if sig_file.is_file() {
        let hits = identify_libultra(&rom, &funcs, &sig_file);
        lib_hits = hits.len();
        for (idx, lname) in hits {
            if let Some(f) = funcs.get_mut(idx) {
                if f.name.starts_with("func_") {
                    f.name = lname;
                }
            }
        }
        ctx.ui(format!("Identified {} libultra functions via libultra.sig.", lib_hits));
    }

    // Match tiny COP0 / hardware register reader libultra functions missed by libultra.sig
    let mut tiny_hits = 0usize;
    for f in &mut funcs {
        if f.name.starts_with("func_") {
            if let Some(tname) = identify_tiny_libultra(&rom, f) {
                f.name = tname.to_string();
                tiny_hits += 1;
            }
        }
    }
    if tiny_hits > 0 {
        lib_hits += tiny_hits;
        ctx.ui(format!("Identified {} tiny COP0/HW libultra functions.", tiny_hits));
    }

    // Avoid host libc symbol name collisions
    let host_owned: HashSet<&str> = HOST_OWNED_NAMES.iter().copied().collect();
    let mut used_names: HashSet<String> = HashSet::new();
    for f in &mut funcs {
        if host_owned.contains(f.name.as_str()) {
            f.name = format!("game_{}_{:08X}", f.name, f.vram);
        }
        if !used_names.insert(f.name.clone()) {
            f.name = format!("{}_{:08X}", f.name, f.vram);
            used_names.insert(f.name.clone());
        }
    }

    funcs.sort_by_key(|f| (f.rom, f.vram));

    let syms_dir = project_dir.join("symbols");
    fs::create_dir_all(&syms_dir).map_err(|e| e.to_string())?;

    let mut toml = String::new();
    toml.push_str("# Generated by N64 Recomp Studio (Rust)\n");
    toml.push_str("[[section]]\n");
    toml.push_str("name = \".text\"\n");
    let first_rom = funcs.first().map(|f| f.rom).unwrap_or(0x1000);
    let first_vram = funcs.first().map(|f| f.vram).unwrap_or(0x8000_0400);
    let last_end = funcs.iter().map(|f| f.rom + f.size).max().unwrap_or(first_rom + 0x1000);
    toml.push_str(&format!("rom = 0x{:08X}\n", first_rom));
    toml.push_str(&format!("vram = 0x{:08X}\n", first_vram));
    toml.push_str(&format!("size = 0x{:X}\n", last_end.saturating_sub(first_rom)));
    toml.push_str("functions = [\n");
    for f in &funcs {
        toml.push_str(&format!(
            "    {{ name = \"{}\", vram = 0x{:08X}, size = 0x{:X} }},\n",
            f.name, f.vram, f.size
        ));
    }
    toml.push_str("]\n");

    let syms_toml = syms_dir.join("syms.toml");
    fs::write(&syms_toml, toml).map_err(|e| format!("write syms.toml: {}", e))?;

    // Optionally run Ghidra boundary refinement if enabled and installed
    if is_ghidra_enabled(project_dir) && tools.ghidra.is_some() {
        ctx.ui("Running optional Ghidra refinement pass...");
        if let Ok(0) = run_ghidra_pass(ctx, cfg, tools, project_dir, None) {
            let _ = fs::write(syms_dir.join("ghidra.applied"), "applied\n");
        }
    }

    let msg = format!(
        "Wrote {} functions ({} libultra) to {}",
        funcs.len(),
        lib_hits,
        syms_toml.display()
    );
    ctx.ui(&msg);
    Ok(msg)
}

pub fn step_find_overlays(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path) -> Result<String, String> {
    let rom = fs::read(project_dir.join("rom").join("base.z64"))
        .map_err(|e| format!("read base.z64: {}", e))?;
    let entry = read_info_value(project_dir, "EntryPoint")
        .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x8000_0400);
    let main = MainSegment {
        rom: 0x1000,
        rom_end: (0x10_1000usize).min(rom.len()),
        vram: entry,
    };

    let decomp_segs = load_decomp_hints(cfg, project_dir)
        .map(|h| h.segments)
        .unwrap_or_default();

    let mut seen_loads: Vec<SeenLoad> = Vec::new();
    let loads_path = project_dir.join("reports").join("dma_loads.txt");
    if let Ok(txt) = fs::read_to_string(&loads_path) {
        let re = Regex::new(r"rom=0x([0-9A-Fa-f]+)\s+vram=0x([0-9A-Fa-f]+)\s+size=0x([0-9A-Fa-f]+)").unwrap();
        for cap in re.captures_iter(&txt) {
            let r = usize::from_str_radix(&cap[1], 16).unwrap_or(0);
            let v = u32::from_str_radix(&cap[2], 16).unwrap_or(0);
            let sz = usize::from_str_radix(&cap[3], 16).unwrap_or(0);
            seen_loads.push(SeenLoad { rom: r, size: sz, vram: v });
        }
    }

    ctx.ui("Scanning ROM for code overlays...");
    let overlays = find_overlays(&rom, &main, &seen_loads, &decomp_segs);
    let syms_dir = project_dir.join("symbols");
    fs::create_dir_all(&syms_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&overlays).map_err(|e| e.to_string())?;
    fs::write(syms_dir.join("overlays.json"), json).map_err(|e| e.to_string())?;

    let msg = format!("Found {} overlay modules (saved to symbols/overlays.json).", overlays.len());
    ctx.ui(&msg);
    Ok(msg)
}

pub fn step_discovery_config(ctx: &JobCtx, project_dir: &Path) -> Result<String, String> {
    let cfg_dir = project_dir.join("config");
    fs::create_dir_all(&cfg_dir).map_err(|e| e.to_string())?;
    let entry = read_info_value(project_dir, "EntryPoint").unwrap_or_else(|| "0x80000400".into());

    let toml = format!(
        r#"# Generated by N64 Recomp Studio (Rust)
[input]
entrypoint = {entry}
output_func_path = "../generated"
relocatable_sections_path = "../symbols/syms.toml"
symbols_file_path = "../symbols/syms.toml"
rom_file_path = "../rom/base.z64"
single_file_output = false
functions_per_output_file = 50

[patches]
stubs = [
]
ignored = [
]
"#,
        entry = entry
    );

    let cfg_path = cfg_dir.join("recomp.toml");
    fs::write(&cfg_path, toml).map_err(|e| format!("write recomp.toml: {}", e))?;
    let msg = format!("Generated discovery config at {}", cfg_path.display());
    ctx.ui(&msg);
    Ok(msg)
}

pub fn step_recomp(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let n64recomp = tools
        .n64recomp
        .as_ref()
        .ok_or_else(|| "N64Recomp binary not found. Run Setup Tools first.".to_string())?;
    let cfg_path = project_dir.join("config").join("recomp.toml");
    if !cfg_path.is_file() {
        step_discovery_config(ctx, project_dir)?;
    }
    fs::create_dir_all(project_dir.join("generated")).map_err(|e| e.to_string())?;

    let err_fn_re = Regex::new(r"(?:Function|Failed to recompile|Error in function)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    let max_tries = 8;

    for attempt in 1..=max_tries {
        if ctx.is_cancelled() {
            return Err("Cancelled".into());
        }
        ctx.ui(format!("Running N64Recomp (attempt {}/{})...", attempt, max_tries));
        let (code, out, err) = run_cmd_capture(
            n64recomp,
            &[&cfg_path.to_string_lossy()],
            Some(&project_dir.join("config")),
            None,
        )?;
        for line in out.lines().chain(err.lines()) {
            ctx.stdout(line);
        }
        if code == 0 {
            let lang = project_lang(project_dir);
            if lang == OutputLang::Cpp {
                let _ = step_cpp(ctx, project_dir)?;
            } else if lang == OutputLang::Rust {
                let _ = step_rust(ctx, tools, project_dir)?;
            }
            let c_count = walk_files(&project_dir.join("generated"), |p| {
                p.extension().and_then(|e| e.to_str()) == Some("c")
            })
            .len();
            let msg = format!("N64Recomp succeeded ({} generated C files).", c_count);
            ctx.ui(&msg);
            return Ok(msg);
        }

        // Self-healing: extract offending function names and stub them in recomp.toml
        let combined = format!("{}\n{}", out, err);
        let mut to_stub: Vec<String> = Vec::new();
        for cap in err_fn_re.captures_iter(&combined) {
            let name = cap[1].to_string();
            if !to_stub.contains(&name) {
                to_stub.push(name);
            }
        }
        if to_stub.is_empty() {
            // If Ghidra symbols were applied, fall back once to Studio's own symbols
            let applied = project_dir.join("symbols").join("ghidra.applied");
            if applied.is_file() {
                ctx.ui("Recompile failed on Ghidra-refined symbols; retrying on Studio's own symbol list...");
                let _ = fs::remove_file(&applied);
                let _ = step_symbols(ctx, cfg, tools, project_dir);
                continue;
            }
            return Err(format!("N64Recomp failed with code {}", code));
        }

        ctx.ui(format!("Self-healing: stubbing {} failing function(s): {:?}", to_stub.len(), to_stub));
        if let Ok(mut toml_txt) = fs::read_to_string(&cfg_path) {
            let insert_lines: String = to_stub.iter().map(|n| format!("    \"{}\",\n", n)).collect();
            if let Some(pos) = toml_txt.find("stubs = [") {
                let insert_at = pos + "stubs = [".len();
                toml_txt.insert_str(insert_at, &format!("\n{}", insert_lines));
                let _ = fs::write(&cfg_path, toml_txt);
            }
        }
    }

    Err("N64Recomp failed after maximum self-heal attempts.".into())
}

pub fn step_cpp(ctx: &JobCtx, project_dir: &Path) -> Result<String, String> {
    let gen = find_generated_dir(project_dir)
        .ok_or_else(|| "No generated C files found. Run Recompile first.".to_string())?;
    let out = project_dir.join("generated_cpp");
    ctx.ui("Translating generated C files to C++17...");
    let stats = translate_generated_to_cpp(&gen, &out)?;
    let msg = format!("Translated {} files ({} functions) to C++17 in generated_cpp/.", stats.files, stats.functions);
    ctx.ui(&msg);
    Ok(msg)
}

pub fn step_rust(ctx: &JobCtx, tools: &ToolStatus, project_dir: &Path) -> Result<String, String> {
    let gen = find_generated_dir(project_dir)
        .ok_or_else(|| "No generated C files found. Run Recompile first.".to_string())?;
    let crate_dir = project_dir.join("generated_rust");
    ctx.ui("Translating generated C files to Rust crate...");
    let stats = translate_generated_to_rust(&gen, &crate_dir)?;
    ctx.ui(format!("Generated Rust crate ({} files, {} functions).", stats.files, stats.functions));
    if tools.cargo.is_some() {
        let built = build_rust_game(ctx, tools, &crate_dir)?;
        Ok(built)
    } else {
        Ok(format!("Generated Rust crate in {} (cargo not found to compile).", crate_dir.display()))
    }
}

pub fn step_rsp(ctx: &JobCtx, tools: &ToolStatus, project_dir: &Path) -> Result<String, String> {
    let rom = fs::read(project_dir.join("rom").join("base.z64"))
        .map_err(|e| format!("read base.z64: {}", e))?;
    let ucodes = find_rsp_ucodes(&rom);
    ctx.ui(format!("Detected {} RSP microcode candidate(s) in ROM.", ucodes.len()));
    let rsp_dir = project_dir.join("generated_rsp");
    fs::create_dir_all(&rsp_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&ucodes).map_err(|e| e.to_string())?;
    fs::write(rsp_dir.join("ucodes.json"), json).map_err(|e| e.to_string())?;

    if let Some(rsprecomp) = &tools.rsprecomp {
        ctx.ui(format!("RSPRecomp available at {}.", rsprecomp.display()));
    }
    Ok(format!("Saved {} RSP microcode entries to generated_rsp/ucodes.json.", ucodes.len()))
}

pub fn step_build_exe(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let cmake = tools
        .cmake
        .as_ref()
        .ok_or_else(|| "CMake not found in PATH.".to_string())?;
    let gen = find_generated_dir(project_dir)
        .ok_or_else(|| "No generated C files found. Run Recompile first.".to_string())?;
    if !tools.runtime_ready {
        return Err("Runtime base (N64ModernRuntime + RT64) not found. Run Build Runtime Base first.".into());
    }

    let safe = safe_target_name(project_dir);
    let title = read_info_value(project_dir, "Title").unwrap_or_else(|| safe.clone());
    let native_dir = project_dir.join("native_pc");
    let src_dir = native_dir.join("src");
    let build_dir = cfg.build_root.join("games").join(&safe);
    fs::create_dir_all(&src_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&build_dir).map_err(|e| e.to_string())?;

    // Stage loop_poll.cpp, sanitize generated C, inject loop polls, and generate missing libultra stubs
    sanitize_and_insert_loop_polls(ctx, &gen);
    write_missing_libultra_stubs(ctx, cfg, &gen);
    if project_dir.join("config").join("trace.on").is_file() {
        let _ = fs::write(gen.join("trace.h"), TRACE_H);
        let _ = fs::write(gen.join("n64rs_trace.cpp"), TRACE_CPP);
    } else {
        let _ = fs::remove_file(gen.join("trace.h"));
        let _ = fs::remove_file(gen.join("n64rs_trace.cpp"));
    }

    // Compute ROM CRC (CRC1 << 32 | CRC2)
    let rom_path = project_dir.join("rom").join("base.z64");
    let rom_crc = if let Ok(rom) = fs::read(&rom_path) {
        if rom.len() >= 0x18 {
            let c1 = be32(&rom, 0x10) as u64;
            let c2 = be32(&rom, 0x14) as u64;
            format!("0x{:016X}ULL", (c1 << 32) | c2)
        } else {
            "0ULL".into()
        }
    } else {
        "0ULL".into()
    };

    // Write universal_host.cpp
    let host_cpp = UNIVERSAL_HOST_CPP
        .replace("__TITLE__", &title.replace('"', "\\\""))
        .replace("__ROMCRC__", &rom_crc)
        .replace("__ROMREL__", "base.z64")
        .replace("__EEPKIND__", "0")
        .replace("__FR1__", "0")
        .replace("__RUNVAR__", "0")
        .replace("__FAULTVAR__", "0")
        .replace("__RAMMODULES__", "")
        .replace("__RAMFUNCFP__", "")
        .replace("__TLBMODULES__", "");
    fs::write(src_dir.join("universal_host.cpp"), host_cpp)
        .map_err(|e| format!("write universal_host.cpp: {}", e))?;

    // Compute relative path from native_pc to generated dir
    let gen_rel = gen
        .strip_prefix(project_dir)
        .map(|p| format!("../{}", p.to_string_lossy().replace('\\', "/")))
        .unwrap_or_else(|_| gen.to_string_lossy().replace('\\', "/"));

    let n64rt = cfg.runtime_root.join("N64ModernRuntime").to_string_lossy().replace('\\', "/");
    let rt64 = cfg.runtime_root.join("rt64").to_string_lossy().replace('\\', "/");
    let frontend = cfg.runtime_root.join("RecompFrontend").to_string_lossy().replace('\\', "/");

    let cmake_txt = NATIVE_CMAKE
        .replace("__TARGET__", &safe)
        .replace("__GEN__", &gen_rel)
        .replace("__N64RT__", &n64rt)
        .replace("__RT64__", &rt64)
        .replace("__FRONTEND__", &frontend);
    fs::write(native_dir.join("CMakeLists.txt"), cmake_txt)
        .map_err(|e| format!("write CMakeLists.txt: {}", e))?;

    // Resolve optional C++ or Rust target paths
    let lang = project_lang(project_dir);
    let cpp_dir = if lang == OutputLang::Cpp {
        let p = project_dir.join("generated_cpp");
        if p.is_dir() { p.to_string_lossy().into_owned() } else { String::new() }
    } else {
        String::new()
    };
    let rust_lib = if lang == OutputLang::Rust {
        let p = project_dir.join("generated_rust/target/release/libn64_recomp_game.a");
        if p.is_file() { p.to_string_lossy().into_owned() } else { String::new() }
    } else {
        String::new()
    };

    let cc = crate::config::which("clang").ok_or_else(|| "clang not found in PATH.".to_string())?;
    let cxx = crate::config::which("clang++").ok_or_else(|| "clang++ not found in PATH.".to_string())?;
    let ninja = tools.ninja.as_ref().ok_or_else(|| "ninja not found in PATH.".to_string())?;

    let cc_arg = format!("-DCMAKE_C_COMPILER={}", cc.display());
    let cxx_arg = format!("-DCMAKE_CXX_COMPILER={}", cxx.display());
    let ninja_arg = format!("-DCMAKE_MAKE_PROGRAM={}", ninja.display());
    let rust_arg = format!("-DN64RS_RUST_LIB={}", rust_lib);
    let cpp_arg = format!("-DN64RS_CPP_DIR={}", cpp_dir);

    ctx.ui(format!("Configuring native PC build for {} (clang + Ninja, RT64 Vulkan)...", safe));
    let code = run_cmd(
        ctx,
        cmake,
        &[
            "-S",
            native_dir.to_str().unwrap(),
            "-B",
            build_dir.to_str().unwrap(),
            "-G",
            "Ninja",
            "-DCMAKE_BUILD_TYPE=Release",
            &cc_arg,
            &cxx_arg,
            &ninja_arg,
            &rust_arg,
            &cpp_arg,
        ],
        Some(&native_dir),
        None,
    )?;
    if code != 0 {
        return Err(format!("CMake configure failed with code {}", code));
    }

    let jobs = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).max(2).to_string();
    ctx.ui(format!("Compiling {} ({} threads)...", safe, jobs));
    let code = run_cmd(
        ctx,
        cmake,
        &["--build", build_dir.to_str().unwrap(), "--target", &safe, "--parallel", &jobs],
        Some(&native_dir),
        None,
    )?;
    if code != 0 {
        return Err(format!("CMake build failed with code {}", code));
    }

    let built = build_dir.join(&safe);
    if !built.is_file() {
        return Err("Build finished, but output binary was not found.".into());
    }
    let out_dir = native_dir.join("build-linux");
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let dest = out_dir.join(&safe);
    let _ = fs::remove_file(&dest);
    fs::copy(&built, &dest).map_err(|e| format!("copy built binary: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
    }
    let map_src = build_dir.join(format!("{}.map", safe));
    if map_src.is_file() {
        let _ = fs::copy(&map_src, out_dir.join(format!("{}.map", safe)));
    }
    if rom_path.is_file() {
        let _ = fs::copy(&rom_path, build_dir.join("base.z64"));
        let _ = fs::copy(&rom_path, out_dir.join("base.z64"));
    }
    let gcdb = cfg.server_assets_dir.join("gamecontrollerdb.txt");
    if gcdb.is_file() {
        let _ = fs::copy(&gcdb, out_dir.join("gamecontrollerdb.txt"));
    }

    let msg = format!("SUCCESS: Built native PC executable -> {}", dest.display());
    ctx.ui(&msg);
    Ok(msg)
}

fn sanitize_and_insert_loop_polls(ctx: &JobCtx, gen: &Path) {
    let _ = fs::write(gen.join("n64rs_loop_poll.cpp"), LOOP_POLL_CPP);
    let c_file_re = Regex::new(r"^funcs_\d+\.c$").unwrap();
    let zero_write_re = Regex::new(r"(?m)^(\s*)0 = [^;\n]*;\s*$").unwrap();
    let label_re = Regex::new(r"(?m)^(\s*)(L_[0-9A-Fa-f]+):\s*$").unwrap();
    let mut patched_files = 0usize;

    let Ok(rd) = fs::read_dir(gen) else { return };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !c_file_re.is_match(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(orig) = fs::read_to_string(&path) else { continue };
        let mut text = zero_write_re
            .replace_all(&orig, "$1// (write to $zero dropped)")
            .into_owned();

        // Insert n64rs_loop_poll(rdram, ctx) after labels that are backward-jump targets
        if !text.contains("n64rs_loop_poll") && text.contains("goto L_") {
            let decl = "#ifdef __cplusplus\nextern \"C\"\n#endif\nvoid n64rs_loop_poll(uint8_t* rdram, recomp_context* ctx);\n";
            text.insert_str(0, decl);
            text = label_re
                .replace_all(&text, "$1$2:\n$1n64rs_loop_poll(rdram, ctx);")
                .into_owned();
        }

        if text != orig {
            let _ = fs::write(&path, text);
            patched_files += 1;
        }
    }
    if patched_files > 0 {
        ctx.ui(format!("Sanitized & injected loop polls in {} generated C file(s).", patched_files));
    }
}

fn write_missing_libultra_stubs(ctx: &JobCtx, cfg: &AppConfig, gen: &Path) {
    let funcs_h = gen.join("funcs.h");
    let Ok(h_txt) = fs::read_to_string(&funcs_h) else { return };

    let decl_re = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*_recomp)\s*\(").unwrap();
    let call_re = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*_recomp)\s*\(\s*rdram\s*,\s*ctx\s*\)").unwrap();
    let def_re = Regex::new(r"(?m)^(?:RECOMP_FUNC\s+)?void\s+([A-Za-z_][A-Za-z0-9_]*_recomp)\s*\(").unwrap();
    let rt_re = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*_recomp)\s*\(\s*(?:RDRAM_ARG|uint8_t\s*\*)").unwrap();

    let mut declared: HashSet<String> = HashSet::new();
    for cap in decl_re.captures_iter(&h_txt) {
        declared.insert(cap[1].to_string());
    }

    let mut defined: HashSet<String> = HashSet::new();
    for f in walk_files(gen, |p| p.extension().and_then(|e| e.to_str()) == Some("c")) {
        if let Ok(txt) = fs::read_to_string(&f) {
            for cap in call_re.captures_iter(&txt) {
                declared.insert(cap[1].to_string());
            }
            for cap in def_re.captures_iter(&txt) {
                defined.insert(cap[1].to_string());
            }
        }
    }

    let mut provided: HashSet<String> = HashSet::new();
    for sub in ["librecomp", "ultramodern"] {
        let dir = cfg.runtime_root.join("N64ModernRuntime").join(sub);
        for f in walk_files(&dir, |p| {
            matches!(p.extension().and_then(|e| e.to_str()), Some("c") | Some("cpp"))
        }) {
            if let Ok(txt) = fs::read_to_string(&f) {
                for cap in rt_re.captures_iter(&txt) {
                    provided.insert(cap[1].to_string());
                }
            }
        }
    }

    let mut missing: Vec<String> = declared
        .into_iter()
        .filter(|n| !provided.contains(n) && !defined.contains(n))
        .collect();
    missing.sort();

    let mut impls: HashMap<&str, &str> = HashMap::new();
    impls.insert("osPiRawReadIo_recomp", "{ uint32_t v = 0; n64rs_cart_read32((uint32_t)ctx->r4, &v); MEM_W(0, ctx->r5) = v; ctx->r2 = 0; }");
    impls.insert("__osPiRawReadIo_recomp", "{ uint32_t v = 0; n64rs_cart_read32((uint32_t)ctx->r4, &v); MEM_W(0, ctx->r5) = v; ctx->r2 = 0; }");
    impls.insert("osPiReadIo_recomp", "{ uint32_t v = 0; n64rs_cart_read32((uint32_t)ctx->r4, &v); MEM_W(0, ctx->r5) = v; ctx->r2 = 0; }");
    impls.insert("__osEPiRawReadIo_recomp", "{ uint32_t v = 0; n64rs_cart_read32((uint32_t)MEM_W(0xC, ctx->r4) | (uint32_t)ctx->r5, &v); MEM_W(0, ctx->r6) = v; ctx->r2 = 0; }");
    impls.insert("osEPiRawReadIo_recomp", "{ uint32_t v = 0; n64rs_cart_read32((uint32_t)MEM_W(0xC, ctx->r4) | (uint32_t)ctx->r5, &v); MEM_W(0, ctx->r6) = v; ctx->r2 = 0; }");
    impls.insert("osEPiReadIo_recomp", "{ uint32_t v = 0; n64rs_cart_read32((uint32_t)MEM_W(0xC, ctx->r4) | (uint32_t)ctx->r5, &v); MEM_W(0, ctx->r6) = v; ctx->r2 = 0; }");
    impls.insert("__osEPiRawWriteIo_recomp", "{ (void)rdram; ctx->r2 = 0; }");
    impls.insert("osGetIntMask_recomp", "{ (void)rdram; ctx->r2 = 0x003FFF01; }");
    impls.insert("osPiRawWriteIo_recomp", "{ (void)rdram; ctx->r2 = 0; }");
    impls.insert("__osPiRawWriteIo_recomp", "{ (void)rdram; ctx->r2 = 0; }");
    impls.insert("osPiWriteIo_recomp", "{ (void)rdram; ctx->r2 = 0; }");
    impls.insert("__osSpRawReadIo_recomp", "{ ctx->r2 = n64rs_sp_rw((uint32_t)ctx->r4, rdram, ctx->r5, 0, false); }");
    impls.insert("__osSpRawWriteIo_recomp", "{ ctx->r2 = n64rs_sp_rw((uint32_t)ctx->r4, rdram, 0, (uint32_t)ctx->r5, true); }");
    impls.insert("__osGetSR_recomp", "{ (void)rdram; ctx->r2 = 0x2000FF01; }");
    impls.insert("osViGetCurrentMode_recomp", "{ const uint32_t tv = (uint32_t)MEM_W(0, (gpr)(int32_t)0x80000300); ctx->r2 = tv == 0 ? 16 : (tv == 2 ? 30 : 2); }");
    impls.insert("__osSetSR_recomp", "{ (void)rdram; (void)ctx; }");

    let mut out = String::new();
    out.push_str("// Generated by N64 Recomp Studio (Rust): libultra internal stand-ins\n");
    out.push_str("#include <cstdio>\n#include \"recomp.h\"\nextern \"C\" {\n");
    out.push_str("int n64rs_cart_read32(uint32_t dev_addr, uint32_t* out);\n");
    out.push_str("static uint32_t n64rs_sp_mem[0x800];\n");
    out.push_str("static int32_t n64rs_sp_rw(uint32_t dev, uint8_t* rdram, gpr ptr, uint32_t value, bool write) {\n");
    out.push_str("    const uint32_t a = dev & 0x1FFFFFFFu; uint32_t v = 0;\n");
    out.push_str("    if (a >= 0x04000000u && a < 0x04002000u) { uint32_t& m = n64rs_sp_mem[(a & 0x1FFC) >> 2]; if (write) m = value; else v = m; }\n");
    out.push_str("    else if (a == 0x04040010u) v = 0x1;\n");
    out.push_str("    if (!write) MEM_W(0, ptr) = v; return 0;\n}\n");

    for n in &missing {
        if n == "__osPiRawStartDma_recomp" {
            out.push_str("void osPiRawStartDma_recomp(uint8_t* rdram, recomp_context* ctx);\n");
            out.push_str("__attribute__((weak)) void __osPiRawStartDma_recomp(uint8_t* rdram, recomp_context* ctx) { osPiRawStartDma_recomp(rdram, ctx); }\n");
        } else if let Some(&body) = impls.get(n.as_str()) {
            out.push_str(&format!("__attribute__((weak)) void {}(uint8_t* rdram, recomp_context* ctx) {}\n", n, body));
        } else {
            let clean = n.trim_end_matches("_recomp");
            out.push_str(&format!(
                "__attribute__((weak)) void {}(uint8_t* rdram, recomp_context* ctx) {{ static bool once = false; if (!once) {{ once = true; std::fprintf(stderr, \"[N64RS] {} is not implemented (stub)\\n\"); }} (void)rdram; ctx->r2 = 0; }}\n",
                n, clean
            ));
        }
    }
    out.push_str("}\n");

    let _ = fs::write(gen.join("n64rs_libultra_stubs.cpp"), out);
    if !missing.is_empty() {
        ctx.ui(format!(
            "Generated n64rs_libultra_stubs.cpp for {} missing libultra internal(s).",
            missing.len()
        ));
    }
}

pub fn step_play_game(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path) -> Result<String, String> {
    let exe = find_pc_exe(cfg, project_dir)
        .ok_or_else(|| "No built PC executable found. Run Build PC Game first.".to_string())?;
    let reports = project_dir.join("reports");
    fs::create_dir_all(&reports).map_err(|e| e.to_string())?;
    let log_file = reports.join("last_play.log");

    ctx.ui(format!("Launching {}...", exe.display()));
    let file = fs::File::create(&log_file).map_err(|e| e.to_string())?;
    let err_file = file.try_clone().map_err(|e| e.to_string())?;

    crate::plat::cmd(&exe)
        .current_dir(exe.parent().unwrap_or(project_dir))
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("Failed to launch {}: {}", exe.display(), e))?;

    Ok(format!("Launched {} (logging to reports/last_play.log).", exe.display()))
}

pub fn step_run_all(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    step_splat_config(ctx, tools, project_dir)?;
    step_splat_split(ctx, tools, project_dir)?;
    step_symbols(ctx, cfg, tools, project_dir)?;
    step_find_overlays(ctx, cfg, project_dir)?;
    step_discovery_config(ctx, project_dir)?;
    step_recomp(ctx, cfg, tools, project_dir)?;
    step_build_exe(ctx, cfg, tools, project_dir)?;
    Ok("Full N64 recompilation pipeline finished!".into())
}

pub fn step_analyze(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path) -> Result<String, String> {
    let rom = fs::read(project_dir.join("rom").join("base.z64"))
        .map_err(|e| format!("read base.z64: {}", e))?;
    let title = read_info_value(project_dir, "Title").unwrap_or_else(|| "Unknown".into());
    let entry = be32(&rom, 0x08);
    let ucodes = find_rsp_ucodes(&rom);
    let hints = load_decomp_hints(cfg, project_dir);

    let report = format!(
        "N64 Recomp Studio — Compatibility Analysis\n\
         ==========================================\n\
         Title:        {}\n\
         ROM Size:     {} MB ({} bytes)\n\
         Entry Point:  0x{:08X}\n\
         RSP Ucodes:   {}\n\
         Decomp Hints: {}\n",
        title,
        rom.len() / 1_048_576,
        rom.len(),
        entry,
        if ucodes.is_empty() {
            "None detected".into()
        } else {
            ucodes.iter().map(|u| u.kind.as_str()).collect::<Vec<_>>().join(", ")
        },
        hints
            .map(|h| format!("Matched ({} — {} funcs, {} segs)", h.source, h.funcs.len(), h.segments.len()))
            .unwrap_or_else(|| "None".into())
    );

    let reports = project_dir.join("reports");
    fs::create_dir_all(&reports).map_err(|e| e.to_string())?;
    let out = reports.join("compatibility.txt");
    fs::write(&out, &report).map_err(|e| e.to_string())?;
    for line in report.lines() {
        ctx.stdout(line);
    }
    Ok(format!("Wrote compatibility report to {}", out.display()))
}

pub fn step_autofix(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    ctx.ui("Checking last_play.log for runtime issues...");
    let log_path = project_dir.join("reports").join("last_play.log");
    let log_txt = fs::read_to_string(&log_path).unwrap_or_default();

    let miss_re = Regex::new(r"Function not found.*?0x([0-9A-Fa-f]{8})").unwrap();
    let mut missed: Vec<String> = Vec::new();
    for cap in miss_re.captures_iter(&log_txt) {
        let addr = format!("0x{}", &cap[1]);
        if !missed.contains(&addr) {
            missed.push(addr);
        }
    }
    if !missed.is_empty() {
        ctx.ui(format!("Detected {} missed function call(s): {:?}", missed.len(), missed));
    } else {
        ctx.ui("No missed calls found in last_play.log; refreshing overlays and rebuilding from functions...");
    }

    step_find_overlays(ctx, cfg, project_dir)?;
    step_rebuild_from_functions(ctx, cfg, tools, project_dir)?;
    Ok("Auto-fix cycle complete.".into())
}

pub fn step_problem_report(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path) -> Result<String, String> {
    let _ = step_analyze(ctx, cfg, project_dir);
    let reports = project_dir.join("reports");
    fs::create_dir_all(&reports).map_err(|e| e.to_string())?;
    let last_log = fs::read_to_string(reports.join("last_play.log")).unwrap_or_else(|_| "(no play log)".into());
    let compat = fs::read_to_string(reports.join("compatibility.txt")).unwrap_or_default();
    let out = reports.join("problem_report.txt");
    let body = format!("{}\n\n--- Last Play Log (tail) ---\n{}\n", compat, last_log);
    fs::write(&out, body).map_err(|e| e.to_string())?;
    let msg = format!("Wrote diagnostic report to {}", out.display());
    ctx.ui(&msg);
    Ok(msg)
}

pub fn step_trace_toggle(ctx: &JobCtx, project_dir: &Path) -> Result<String, String> {
    let flag = project_dir.join("config").join("trace.on");
    fs::create_dir_all(flag.parent().unwrap()).map_err(|e| e.to_string())?;
    if flag.is_file() {
        let _ = fs::remove_file(&flag);
        let msg = "Trace mode OFF (normal release build).";
        ctx.ui(msg);
        Ok(msg.into())
    } else {
        fs::write(&flag, "on\n").map_err(|e| e.to_string())?;
        let msg = "Trace mode ON (next Build PC Game will include diagnostic call tracing).";
        ctx.ui(msg);
        Ok(msg.into())
    }
}

pub fn step_sound_mode(ctx: &JobCtx, project_dir: &Path) -> Result<String, String> {
    let f = project_dir.join("config").join("sound_mode.txt");
    fs::create_dir_all(f.parent().unwrap()).map_err(|e| e.to_string())?;
    let cur = fs::read_to_string(&f).unwrap_or_else(|_| "auto".into());
    let next = match cur.trim() {
        "auto" => "hle",
        "hle" => "lle",
        "lle" => "mute",
        _ => "auto",
    };
    fs::write(&f, format!("{}\n", next)).map_err(|e| e.to_string())?;
    let msg = format!("Sound mode set to: {}", next);
    ctx.ui(&msg);
    Ok(msg)
}

pub fn step_rebuild_from_functions(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    step_symbols(ctx, cfg, tools, project_dir)?;
    step_discovery_config(ctx, project_dir)?;
    step_recomp(ctx, cfg, tools, project_dir)?;
    step_build_exe(ctx, cfg, tools, project_dir)?;
    Ok("Rebuilt game from functions.".into())
}

pub fn step_forget_learned(ctx: &JobCtx, project_dir: &Path) -> Result<String, String> {
    for rel in [
        "reports/dma_loads.txt",
        "reports/last_play.log",
        "symbols/ghidra.applied",
        "symbols/overlays.json",
    ] {
        let p = project_dir.join(rel);
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
    let msg = "Cleared learned runtime loads, overlay cache, and play logs for this project.";
    ctx.ui(msg);
    Ok(msg.into())
}

pub fn step_texture_pack(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let py = tools
        .python
        .as_ref()
        .ok_or_else(|| "Python not found.".to_string())?;
    let script = cfg.server_assets_dir.join("tools").join("make_texture_pack.py");
    if !script.is_file() {
        return Err(format!("Texture pack script not found at {}", script.display()));
    }
    ctx.ui("Running make_texture_pack.py...");
    let code = run_cmd(
        ctx,
        py,
        &[&script.to_string_lossy(), &project_dir.to_string_lossy()],
        Some(project_dir),
        None,
    )?;
    if code != 0 {
        return Err(format!("make_texture_pack.py failed with code {}", code));
    }
    Ok("Texture pack built.".into())
}
