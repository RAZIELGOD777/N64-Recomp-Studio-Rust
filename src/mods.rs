//! Mods: make, build, package and install mods for a recompiled game.
//!
//! A mod lives in `<project>/mods/<id>/` (mod.toml, src/*.c, include/, mod.ld).
//! Build: clang (MIPS) -> ld.lld -> RecompModTool -> `.nrm` (a zip the studio writes itself).
//! Install: copy the `.nrm` into the game's `userdata/mods/` and enable it in `userdata/mods.json`.
use crate::config::{find_n64recomp, run_cmd, which, AppConfig, JobCtx, ToolStatus};
use crate::project::{find_generated_dir, find_pc_exe};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ModInfo {
    pub id: String,
    pub dir: PathBuf,
    pub display_name: String,
    pub version: String,
    pub nrm: Option<PathBuf>,
    pub installed: bool,
}

const MODDING_H: &str = r#"#ifndef MODDING_H
#define MODDING_H
/* Markers understood by N64Recomp's RecompModTool (written by N64 Recomp Studio). */

/* Replace a game function: give your function the game function's name. */
#define RECOMP_PATCH        __attribute__((section(".recomp_patch")))
/* Same, but also when another mod already patched it. */
#define RECOMP_FORCE_PATCH  __attribute__((section(".recomp_force_patch")))
/* Make a function callable from other mods. */
#define RECOMP_EXPORT       __attribute__((section(".recomp_export")))
/* Declare an event other mods can listen to: RECOMP_DECLARE_EVENT(my_event(int x)); */
#define RECOMP_DECLARE_EVENT(sig) void sig __attribute__((section(".recomp_event")))
/* Use a function exported by another mod: RECOMP_IMPORT("other_mod", int f(int)); */
#define RECOMP_IMPORT(mod, sig) sig __attribute__((section(".recomp_import." mod)))
/* Run when another mod's event fires: RECOMP_CALLBACK("other_mod", my_event) void cb(int x) {...} */
#define RECOMP_CALLBACK(mod, event) __attribute__((section(".recomp_callback." mod ":" #event)))
/* Run at the start / at the return of a game function: RECOMP_HOOK("func_80001234") void h(void) {...} */
#define RECOMP_HOOK(func)        __attribute__((section(".recomp_hook." func)))
#define RECOMP_HOOK_RETURN(func) __attribute__((section(".recomp_hook_return." func)))

#endif
"#;

const MOD_LD: &str = r#"/* Mod link script (N64 Recomp Studio). Code and data share one base address;
   RecompModTool relocates the mod when the game loads it. Special .recomp_*
   sections that are not listed here keep their own names. */
SECTIONS {
    . = 0x81000000;
    .text : { *(.text .text.*) }
    .recomp_patch : { *(.recomp_patch) }
    .recomp_force_patch : { *(.recomp_force_patch) }
    .recomp_export : { *(.recomp_export) }
    .rodata : { *(.rodata .rodata.*) }
    .data : { *(.data .data.*) *(.sdata .sdata.*) }
    .bss (NOLOAD) : { *(.bss .bss.*) *(.sbss .sbss.*) *(COMMON) }
    /DISCARD/ : { *(.MIPS.*) *(.comment) *(.mdebug.*) *(.pdr) *(.reginfo) *(.eh_frame) *(.gnu.attributes) *(.llvm_addrsig) }
}
"#;

const MOD_MAIN_C: &str = r#"#include "modding.h"
#include "game_funcs.h"

/*
 * Your mod. Game functions are listed in include/game_funcs.h, using the names
 * from the studio's Decompiler tab (see their decompiled C there).
 *
 * Replace a game function:
 *     RECOMP_PATCH void func_80001234(void) { ... }
 *
 * Run code when a game function starts (the original still runs):
 *     RECOMP_HOOK("func_80001234") void on_func_80001234(void) { ... }
 */

int frames_seen; /* counts how often the hooked function ran */

RECOMP_HOOK("__HOOK_FUNC__") void my_mod_hook(void) {
    frames_seen++;
}
"#;

pub fn mods_root(project_dir: &Path) -> PathBuf {
    project_dir.join("mods")
}

fn sanitize_id(s: &str) -> String {
    let id: String = s
        .trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' })
        .collect();
    id.trim_matches('_').to_string()
}

fn toml_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn read_toml_key(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(v) = rest.strip_prefix('=') {
                let v = v.trim();
                return Some(v.trim_matches('"').to_string());
            }
        }
    }
    None
}

/// The symbol file of the recompile the PC build uses (section order must match the game).
pub fn reference_syms_file(project_dir: &Path) -> Option<PathBuf> {
    let gen = find_generated_dir(project_dir)?;
    let gen_c = fs::canonicalize(&gen).ok()?;
    let cfg_dir = project_dir.join("config");
    let mut fallback = None;
    for e in fs::read_dir(&cfg_dir).ok()?.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("toml") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&p) else { continue };
        let (Some(out), Some(syms)) = (
            read_toml_key(&text, "output_func_path"),
            read_toml_key(&text, "symbols_file_path"),
        ) else {
            continue;
        };
        let syms_p = cfg_dir.join(&syms);
        if !syms_p.is_file() {
            continue;
        }
        if fs::canonicalize(cfg_dir.join(&out)).ok().as_ref() == Some(&gen_c) {
            return Some(syms_p);
        }
        fallback.get_or_insert(syms_p);
    }
    fallback
}

/// All function names (and sizes) from a syms toml.
fn function_names(syms: &Path) -> Vec<String> {
    let text = fs::read_to_string(syms).unwrap_or_default();
    let re = regex::Regex::new(r#"\{\s*name\s*=\s*"([A-Za-z_][A-Za-z0-9_]*)""#).unwrap();
    let mut v: Vec<String> = re.captures_iter(&text).map(|c| c[1].to_string()).collect();
    v.sort();
    v.dedup();
    v
}

/// Where the built game keeps its userdata (mods/ and mods.json).
pub fn game_userdata_dir(cfg: &AppConfig, project_dir: &Path) -> Option<PathBuf> {
    find_pc_exe(cfg, project_dir).and_then(|e| e.parent().map(|d| d.join("userdata")))
}

pub fn list_mods(cfg: &AppConfig, project_dir: &Path) -> Vec<ModInfo> {
    let installed_dir = game_userdata_dir(cfg, project_dir).map(|d| d.join("mods"));
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(mods_root(project_dir)) else { return out };
    for e in rd.flatten() {
        let dir = e.path();
        let Ok(text) = fs::read_to_string(dir.join("mod.toml")) else { continue };
        let id = read_toml_key(&text, "id").unwrap_or_default();
        if id.is_empty() {
            continue;
        }
        let nrm = dir.join("out").join(format!("{}.nrm", id));
        let installed = installed_dir
            .as_ref()
            .map(|d| d.join(format!("{}.nrm", id)).is_file())
            .unwrap_or(false);
        out.push(ModInfo {
            display_name: read_toml_key(&text, "display_name").unwrap_or_else(|| id.clone()),
            version: read_toml_key(&text, "version").unwrap_or_default(),
            nrm: nrm.is_file().then_some(nrm),
            installed,
            id,
            dir,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn create_mod(project_dir: &Path, name: &str, author: &str) -> Result<PathBuf, String> {
    let id = sanitize_id(name);
    if id.is_empty() {
        return Err("Give the mod a name (letters, numbers, _).".into());
    }
    let dir = mods_root(project_dir).join(&id);
    if dir.exists() {
        return Err(format!("A mod called '{}' already exists.", id));
    }
    let syms = reference_syms_file(project_dir)
        .ok_or_else(|| "Recompile the game first (no symbol file found).".to_string())?;
    let funcs = function_names(&syms);
    let hook_func = funcs
        .iter()
        .find(|f| f.starts_with("func_"))
        .cloned()
        .unwrap_or_else(|| "entrypoint".into());

    fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(dir.join("include")).map_err(|e| e.to_string())?;
    let rel_syms = pathdiff(&syms, &dir);
    let display = if name.trim().is_empty() { id.clone() } else { name.trim().to_string() };
    let author = if author.trim().is_empty() { "Unknown" } else { author.trim() };
    let mod_toml = format!(
        r#"# Mod manifest (N64 Recomp Studio). Build it from the studio's Mods tab.
[manifest]
# Games built by N64 Recomp Studio load mods made for "universal".
game_id = "universal"
id = "{id}"
version = "1.0.0"
display_name = "{display}"
description = "{display}"
short_description = "{display}"
authors = ["{author}"]
minimum_recomp_version = "0.0.0"
# dependencies = ["other_mod_id:1.0.0"]

[inputs]
elf_path = "build/mod.elf"
mod_filename = "{id}"
func_reference_syms_file = "{syms}"
data_reference_syms_files = []
# additional_files = ["thumb.png"]
"#,
        id = id,
        display = toml_str(&display),
        author = toml_str(author),
        syms = toml_str(&rel_syms),
    );
    fs::write(dir.join("mod.toml"), mod_toml).map_err(|e| e.to_string())?;
    fs::write(dir.join("mod.ld"), MOD_LD).map_err(|e| e.to_string())?;
    fs::write(dir.join("include").join("modding.h"), MODDING_H).map_err(|e| e.to_string())?;
    write_game_funcs_h(&dir, &funcs)?;
    fs::write(dir.join("src").join("mod_main.c"), MOD_MAIN_C.replace("__HOOK_FUNC__", &hook_func))
        .map_err(|e| e.to_string())?;
    Ok(dir)
}

fn write_game_funcs_h(dir: &Path, funcs: &[String]) -> Result<(), String> {
    let mut h = String::from(
        "/* Functions of the game (from the studio's symbol table). Regenerated on every build. */\n\
         #ifndef GAME_FUNCS_H\n#define GAME_FUNCS_H\n",
    );
    for f in funcs {
        h.push_str(&format!("void {}();\n", f));
    }
    h.push_str("#endif\n");
    fs::write(dir.join("include").join("game_funcs.h"), h).map_err(|e| e.to_string())
}

/// Relative path from `base` to `target` (both absolute), for portable mod.toml files.
fn pathdiff(target: &Path, base: &Path) -> String {
    let t: Vec<_> = target.components().collect();
    let b: Vec<_> = base.components().collect();
    let common = t.iter().zip(b.iter()).take_while(|(a, b)| a == b).count();
    let mut p = PathBuf::new();
    for _ in common..b.len() {
        p.push("..");
    }
    for c in &t[common..] {
        p.push(c.as_os_str());
    }
    p.to_string_lossy().replace('\\', "/")
}

fn mod_tool(cfg: &AppConfig, name: &str) -> Option<PathBuf> {
    let bin = if cfg!(windows) { format!("{}.exe", name) } else { name.to_string() };
    find_n64recomp(cfg)
        .and_then(|p| p.parent().map(|d| d.join(&bin)))
        .filter(|p| p.is_file())
        .or_else(|| which(&bin))
}

fn mod_id_of(mod_dir: &Path) -> Result<String, String> {
    let text = fs::read_to_string(mod_dir.join("mod.toml")).map_err(|e| format!("mod.toml: {}", e))?;
    read_toml_key(&text, "id").ok_or_else(|| "mod.toml has no id".into())
}

pub fn build_mod(ctx: &JobCtx, cfg: &AppConfig, tools: &ToolStatus, project_dir: &Path, mod_dir: &Path) -> Result<String, String> {
    let id = mod_id_of(mod_dir)?;
    let clang = which("clang").ok_or_else(|| "clang not found (needed to compile mods for MIPS).".to_string())?;
    let lld = which("ld.lld").ok_or_else(|| "ld.lld not found (install lld).".to_string())?;
    let modtool = mod_tool(cfg, "RecompModTool").ok_or_else(|| "RecompModTool not found.".to_string())?;
    let _ = tools;

    if let Some(syms) = reference_syms_file(project_dir) {
        write_game_funcs_h(mod_dir, &function_names(&syms))?;
    }
    let build = mod_dir.join("build");
    let out = mod_dir.join("out");
    fs::create_dir_all(&build).map_err(|e| e.to_string())?;
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;

    let mut objs = Vec::new();
    let mut sources: Vec<PathBuf> = fs::read_dir(mod_dir.join("src"))
        .map_err(|e| format!("src/: {}", e))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("c"))
        .collect();
    sources.sort();
    if sources.is_empty() {
        return Err("No .c files in the mod's src/ folder.".into());
    }
    let inc = format!("-I{}", mod_dir.join("include").display());
    for src in &sources {
        let obj = build.join(format!("{}.o", src.file_stem().unwrap().to_string_lossy()));
        ctx.ui(format!("Compiling {}...", src.file_name().unwrap().to_string_lossy()));
        let code = run_cmd(
            ctx,
            &clang,
            &[
                "-target", "mips", "-mips2", "-mabi=32", "-O2", "-G0", "-mno-abicalls", "-mno-odd-spreg",
                "-fno-pic", "-fomit-frame-pointer", "-ffreestanding", "-fno-builtin", "-nostdinc",
                "-Wall", "-Wno-deprecated-non-prototype", "-Wno-unused-function",
                &inc, "-c", &src.to_string_lossy(), "-o", &obj.to_string_lossy(),
            ],
            Some(mod_dir),
            None,
        )?;
        if code != 0 {
            return Err(format!("Compiling {} failed.", src.display()));
        }
        objs.push(obj);
    }
    let elf = build.join("mod.elf");
    ctx.ui("Linking mod.elf...");
    let mut args: Vec<String> = vec![
        "-T".into(), mod_dir.join("mod.ld").to_string_lossy().into(),
        "--unresolved-symbols=ignore-all".into(), "--emit-relocs".into(), "-e".into(), "0".into(),
        "-o".into(), elf.to_string_lossy().into(),
    ];
    args.extend(objs.iter().map(|o| o.to_string_lossy().to_string()));
    let argv: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    if run_cmd(ctx, &lld, &argv, Some(mod_dir), None)? != 0 {
        return Err("Linking the mod failed.".into());
    }

    for f in ["mod_syms.bin", "mod_binary.bin", "mod.json"] {
        let _ = fs::remove_file(out.join(f));
    }
    ctx.ui("Running RecompModTool...");
    let toml = mod_dir.join("mod.toml");
    // RecompModTool ends by running `zip`; the studio writes the .nrm itself, so on Unix give
    // it a do-nothing `zip` (avoids a confusing error when zip is not installed).
    let mut env = std::collections::HashMap::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = build.join("zipshim");
        fs::create_dir_all(&shim).map_err(|e| e.to_string())?;
        let z = shim.join("zip");
        fs::write(&z, "#!/bin/sh\nexit 0\n").map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(&z, fs::Permissions::from_mode(0o755));
        let path = std::env::var("PATH").unwrap_or_default();
        env.insert("PATH".to_string(), format!("{}:{}", shim.display(), path));
    }
    let code = run_cmd(ctx, &modtool, &[&toml.to_string_lossy(), &out.to_string_lossy()], Some(mod_dir), Some(&env))?;
    // RecompModTool zips the result with the external `zip` program; the studio does that
    // itself, so only the three files it writes first matter.
    let parts = ["mod_syms.bin", "mod_binary.bin", "mod.json"];
    if parts.iter().any(|f| !out.join(f).is_file()) {
        return Err(format!("RecompModTool failed (code {}). See the log above.", code));
    }
    let nrm = out.join(format!("{}.nrm", id));
    let mut extra = Vec::new();
    if let Ok(text) = fs::read_to_string(&toml) {
        extra = additional_files(&text, mod_dir);
    }
    write_nrm(&nrm, &out, &parts, &extra)?;
    Ok(format!("Built mod {} -> {}", id, nrm.display()))
}

fn additional_files(toml_text: &str, mod_dir: &Path) -> Vec<PathBuf> {
    let Some(start) = toml_text.find("additional_files") else { return vec![] };
    let line_start = toml_text[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    if toml_text[line_start..start].trim_start().starts_with('#') {
        return vec![];
    }
    let rest = &toml_text[start..];
    let (Some(a), Some(b)) = (rest.find('['), rest.find(']')) else { return vec![] };
    rest[a + 1..b]
        .split(',')
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| !s.is_empty())
        .map(|s| mod_dir.join(s))
        .collect()
}

fn write_nrm(nrm: &Path, out: &Path, parts: &[&str], extra: &[PathBuf]) -> Result<(), String> {
    let file = fs::File::create(nrm).map_err(|e| format!("{}: {}", nrm.display(), e))?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(9));
    let mut files: Vec<PathBuf> = parts.iter().map(|p| out.join(p)).collect();
    files.extend(extra.iter().cloned());
    for p in files {
        let data = fs::read(&p).map_err(|e| format!("{}: {}", p.display(), e))?;
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        zip.start_file(name, opts).map_err(|e| e.to_string())?;
        zip.write_all(&data).map_err(|e| e.to_string())?;
    }
    zip.finish().map_err(|e| e.to_string())?;
    Ok(())
}

fn update_enabled(mods_json: &Path, id: &str, enable: bool) -> Result<(), String> {
    let mut v: serde_json::Value = fs::read_to_string(mods_json)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if !v.is_object() {
        v = serde_json::json!({});
    }
    let obj = v.as_object_mut().unwrap();
    for key in ["enabled_mods", "mod_order"] {
        let arr = obj.entry(key).or_insert_with(|| serde_json::json!([]));
        if !arr.is_array() {
            *arr = serde_json::json!([]);
        }
        let list = arr.as_array_mut().unwrap();
        list.retain(|x| x.as_str() != Some(id));
        if enable || key == "mod_order" {
            list.push(serde_json::Value::String(id.to_string()));
        }
    }
    obj.entry("latest_game_mode").or_insert_with(|| serde_json::json!(""));
    let text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
    fs::write(mods_json, text).map_err(|e| e.to_string())
}

pub fn install_mod(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path, mod_dir: &Path) -> Result<String, String> {
    let id = mod_id_of(mod_dir)?;
    let nrm = mod_dir.join("out").join(format!("{}.nrm", id));
    if !nrm.is_file() {
        return Err("Build the mod first.".into());
    }
    let ud = game_userdata_dir(cfg, project_dir)
        .ok_or_else(|| "Build the PC game first (Pipeline step 10).".to_string())?;
    let mods = ud.join("mods");
    fs::create_dir_all(&mods).map_err(|e| e.to_string())?;
    let dest = mods.join(format!("{}.nrm", id));
    fs::copy(&nrm, &dest).map_err(|e| e.to_string())?;
    update_enabled(&ud.join("mods.json"), &id, true)?;
    ctx.ui(format!("Copied to {}", dest.display()));
    Ok(format!("Installed and enabled {} — press Play to try it.", id))
}

pub fn uninstall_mod(cfg: &AppConfig, project_dir: &Path, mod_dir: &Path) -> Result<String, String> {
    let id = mod_id_of(mod_dir)?;
    let ud = game_userdata_dir(cfg, project_dir).ok_or_else(|| "No PC build found.".to_string())?;
    let _ = fs::remove_file(ud.join("mods").join(format!("{}.nrm", id)));
    update_enabled(&ud.join("mods.json"), &id, false)?;
    Ok(format!("Removed {} from the game.", id))
}

/// OfflineModRecomp: turn the built mod into C (for shipping a mod as native code).
pub fn offline_compile(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path, mod_dir: &Path) -> Result<String, String> {
    let id = mod_id_of(mod_dir)?;
    let tool = mod_tool(cfg, "OfflineModRecomp").ok_or_else(|| "OfflineModRecomp not found.".to_string())?;
    let out = mod_dir.join("out");
    if !out.join("mod_syms.bin").is_file() {
        return Err("Build the mod first.".into());
    }
    let syms = reference_syms_file(project_dir).ok_or_else(|| "No game symbol file.".to_string())?;
    let c = out.join(format!("{}_recompiled.c", id));
    let code = run_cmd(
        ctx,
        &tool,
        &[
            &out.join("mod_syms.bin").to_string_lossy(),
            &out.join("mod_binary.bin").to_string_lossy(),
            &syms.to_string_lossy(),
            &c.to_string_lossy(),
        ],
        Some(mod_dir),
        None,
    )?;
    if code != 0 || !c.is_file() {
        return Err(format!("OfflineModRecomp failed (code {}).", code));
    }
    Ok(format!("Mod compiled to C: {}", c.display()))
}

/// RecompModMerger: combine two built mods into one new mod `<a>_<b>`.
pub fn merge_mods(ctx: &JobCtx, cfg: &AppConfig, project_dir: &Path, a: &Path, b: &Path) -> Result<String, String> {
    let tool = mod_tool(cfg, "RecompModMerger").ok_or_else(|| "RecompModMerger not found.".to_string())?;
    let (ida, idb) = (mod_id_of(a)?, mod_id_of(b)?);
    let (oa, ob) = (a.join("out"), b.join("out"));
    for o in [&oa, &ob] {
        if !o.join("mod_syms.bin").is_file() {
            return Err(format!("Build {} first.", o.parent().unwrap().display()));
        }
    }
    let syms = reference_syms_file(project_dir).ok_or_else(|| "No game symbol file.".to_string())?;
    let id = format!("{}_{}", ida, idb);
    let dir = mods_root(project_dir).join(&id);
    let out = dir.join("out");
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let s = |p: PathBuf| p.to_string_lossy().to_string();
    let args = [
        s(syms),
        s(oa.join("mod_syms.bin")), s(oa.join("mod_binary.bin")),
        s(ob.join("mod_syms.bin")), s(ob.join("mod_binary.bin")),
        s(out.join("mod_syms.bin")), s(out.join("mod_binary.bin")),
    ];
    let argv: Vec<&str> = args.iter().map(|x| x.as_str()).collect();
    let code = run_cmd(ctx, &tool, &argv, Some(&dir), None)?;
    if code != 0 || !out.join("mod_binary.bin").is_file() {
        return Err(format!("RecompModMerger failed (code {}).", code));
    }
    // manifest: the first mod's, with the new id
    let mut man: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(oa.join("mod.json")).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let name_b = fs::read_to_string(ob.join("mod.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .and_then(|v| v["display_name"].as_str().map(String::from))
        .unwrap_or(idb.clone());
    man["id"] = serde_json::json!(id);
    let name_a = man["display_name"].as_str().unwrap_or(&ida).to_string();
    man["display_name"] = serde_json::json!(format!("{} + {}", name_a, name_b));
    fs::write(out.join("mod.json"), serde_json::to_string_pretty(&man).unwrap()).map_err(|e| e.to_string())?;
    let toml = format!(
        "# Merged from {} and {} by RecompModMerger. Not rebuildable from source: rebuild the two\n\
         # originals and merge again.\n[manifest]\ngame_id = \"universal\"\nid = \"{}\"\nversion = \"1.0.0\"\n\
         display_name = \"{}\"\n",
        ida, idb, id, toml_str(man["display_name"].as_str().unwrap_or(&id))
    );
    fs::write(dir.join("mod.toml"), toml).map_err(|e| e.to_string())?;
    let nrm = out.join(format!("{}.nrm", id));
    write_nrm(&nrm, &out, &["mod_syms.bin", "mod_binary.bin", "mod.json"], &[])?;
    Ok(format!("Merged into {} ({})", id, nrm.display()))
}
