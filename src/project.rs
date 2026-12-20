use crate::config::{sanitize, AppConfig};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputLang {
    C,
    Cpp,
    Rust,
}

impl OutputLang {
    pub fn as_str(&self) -> &'static str {
        match self {
            OutputLang::C => "c",
            OutputLang::Cpp => "cpp",
            OutputLang::Rust => "rust",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            OutputLang::C => "C",
            OutputLang::Cpp => "C++",
            OutputLang::Rust => "Rust",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cpp" | "c++" => OutputLang::Cpp,
            "rust" | "rs" => OutputLang::Rust,
            _ => OutputLang::C,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProjectStatus {
    pub has_rom: bool,
    pub has_splat_config: bool,
    pub has_splat_split: bool,
    pub has_symbols: bool,
    pub has_overlays: bool,
    pub has_discovery_config: bool,
    pub has_recomp: bool,
    pub has_cpp: bool,
    pub has_rust: bool,
    pub has_rsp: bool,
    pub has_exe: bool,
    pub exe_path: Option<PathBuf>,
    pub has_decomp: bool,
    pub decomp_count: usize,
    pub has_appimage: bool,
    pub trace_on: bool,
    pub ghidra_on: bool,
    pub sound_mode: String,
    pub lang: OutputLang,
    pub done_steps: usize,
    pub total_steps: usize,
}

impl Default for OutputLang {
    fn default() -> Self {
        OutputLang::C
    }
}

#[derive(Debug, Clone)]
pub struct Project {
    pub id: String,
    pub dir: PathBuf,
    pub title: String,
    pub cart_id: String,
    pub country: String,
    pub entry_point: String,
    pub crc1: String,
    pub crc2: String,
    pub sha1: String,
    pub format: String,
    pub original: String,
    pub status: ProjectStatus,
}

#[derive(Debug, Clone)]
pub struct FuncEntry {
    pub name: String,
    pub vram: u32,
    pub asm_file: PathBuf,
    pub start_line: usize,
    pub end_line: usize,
    pub has_decomp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub kind: String,
    pub project: String,
    pub status: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub summary: String,
}

pub fn be32(buf: &[u8], off: usize) -> u32 {
    if off + 4 > buf.len() {
        return 0;
    }
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub fn normalize_rom(raw: &[u8]) -> Result<(Vec<u8>, &'static str), String> {
    if raw.len() < 0x1000 {
        return Err("File is too small to be an N64 ROM (< 4 KB).".into());
    }
    let magic = [raw[0], raw[1], raw[2], raw[3]];
    match magic {
        [0x80, 0x37, 0x12, 0x40] => Ok((raw.to_vec(), "z64 big-endian")),
        [0x37, 0x80, 0x40, 0x12] => {
            let mut out = raw.to_vec();
            for chunk in out.chunks_exact_mut(2) {
                chunk.swap(0, 1);
            }
            Ok((out, "v64 byte-swapped -> z64"))
        }
        [0x40, 0x12, 0x37, 0x80] => {
            let mut out = raw.to_vec();
            for chunk in out.chunks_exact_mut(4) {
                chunk.reverse();
            }
            Ok((out, "n64 little-endian -> z64"))
        }
        _ => Err(format!(
            "Unrecognized N64 ROM header magic: {:02X} {:02X} {:02X} {:02X}",
            magic[0], magic[1], magic[2], magic[3]
        )),
    }
}

pub fn read_info_map(project_dir: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(txt) = fs::read_to_string(project_dir.join("PROJECT_INFO.txt")) else {
        return map;
    };
    for line in txt.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

pub fn read_info_value(project_dir: &Path, key: &str) -> Option<String> {
    read_info_map(project_dir).remove(key)
}

pub fn write_info_value(project_dir: &Path, key: &str, value: &str) -> Result<(), String> {
    let path = project_dir.join("PROJECT_INFO.txt");
    let txt = fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = txt.lines().map(|s| s.to_string()).collect();
    let prefix = format!("{}=", key);
    let mut replaced = false;
    for l in &mut lines {
        if l.starts_with(&prefix) {
            *l = format!("{}={}", key, value);
            replaced = true;
            break;
        }
    }
    if !replaced {
        lines.push(format!("{}={}", key, value));
    }
    fs::write(&path, lines.join("\n") + "\n").map_err(|e| format!("write PROJECT_INFO.txt: {}", e))
}

pub fn walk_files<F: Fn(&Path) -> bool>(dir: &Path, pred: F) -> Vec<PathBuf> {
    if !dir.exists() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if entry.file_type().is_file() && pred(entry.path()) {
            out.push(entry.into_path());
        }
    }
    out.sort();
    out
}

pub fn safe_target_name(project_dir: &Path) -> String {
    let base = project_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("n64game");
    let mut s: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if s.is_empty() {
        s = "n64game".into();
    }
    format!("{}_PC", s)
}

pub fn find_generated_dir(project_dir: &Path) -> Option<PathBuf> {
    let gen_root = project_dir.join("generated");
    let studio = gen_root.join("RecompiledFuncs_Studio");
    if studio.join("funcs.h").is_file() { return Some(studio); }
    if !gen_root.is_dir() {
        return None;
    }
    // Check subdirectories containing funcs.h (original Studio layout)
    if let Ok(rd) = fs::read_dir(&gen_root) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("funcs.h").is_file())
            .collect();
        dirs.sort();
        if let Some(d) = dirs.into_iter().last() {
            return Some(d);
        }
    }
    if gen_root.join("funcs.h").is_file()
        || !walk_files(&gen_root, |p| p.extension().and_then(|e| e.to_str()) == Some("c")).is_empty()
    {
        return Some(gen_root);
    }
    None
}

pub fn find_pc_exe(cfg: &AppConfig, project_dir: &Path) -> Option<PathBuf> {
    let safe = safe_target_name(project_dir);
    let exe_name = if cfg!(windows) {
        format!("{}.exe", safe)
    } else {
        safe.clone()
    };
    let candidates = [
        // Original N64 Recomp Studio Linux & Windows paths
        project_dir.join("native_pc").join("build-linux").join(&exe_name),
        cfg.build_root.join("games").join(&safe).join(&exe_name),
        project_dir.join("native_pc").join("build-windows").join("Release").join(&exe_name),
        cfg.build_root.join("games").join(&safe).join("Release").join(&exe_name),
        // Rust Studio build paths
        project_dir.join("build").join(&exe_name),
        project_dir.join("build").join("Release").join(&exe_name),
        project_dir.join("native").join("build").join(&exe_name),
        project_dir.join(&exe_name),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

pub fn project_lang(project_dir: &Path) -> OutputLang {
    let f = project_dir.join("config").join("lang.txt");
    if let Ok(s) = fs::read_to_string(f) {
        return OutputLang::from_str(&s);
    }
    OutputLang::C
}

pub fn set_project_lang(project_dir: &Path, lang: OutputLang) -> Result<(), String> {
    let dir = project_dir.join("config");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("lang.txt"), format!("{}\n", lang.as_str())).map_err(|e| e.to_string())
}

pub fn scan_project_status(cfg: &AppConfig, project_dir: &Path) -> ProjectStatus {
    let has_rom = project_dir.join("rom").join("base.z64").is_file();
    let has_splat_config = !walk_files(&project_dir.join("disasm"), |p| {
        p.extension().and_then(|e| e.to_str()) == Some("yaml")
    })
    .is_empty();
    let has_splat_split = !walk_files(&project_dir.join("disasm").join("asm"), |p| {
        p.extension().and_then(|e| e.to_str()) == Some("s")
    })
    .is_empty();
    let has_symbols = project_dir.join("symbols").join("syms.toml").is_file()
        || !walk_files(&project_dir.join("symbols"), |p| {
            p.extension().and_then(|e| e.to_str()) == Some("toml")
        })
        .is_empty();
    let has_overlays = project_dir.join("symbols").join("overlays.json").is_file()
        || project_dir.join("disasm").join("overlays.yaml").is_file();
    let has_discovery_config = project_dir.join("config").join("recomp.toml").is_file()
        || !walk_files(&project_dir.join("config"), |p| {
            p.extension().and_then(|e| e.to_str()) == Some("toml")
        })
        .is_empty();
    let has_recomp = find_generated_dir(project_dir).is_some();
    let has_cpp = !walk_files(&project_dir.join("generated_cpp"), |p| {
        p.extension().and_then(|e| e.to_str()) == Some("cpp")
    })
    .is_empty()
        || !walk_files(&project_dir.join("cpp"), |p| {
            p.extension().and_then(|e| e.to_str()) == Some("cpp")
        })
        .is_empty();
    let has_rust = project_dir.join("generated_rust").join("Cargo.toml").is_file()
        || project_dir.join("rust").join("Cargo.toml").is_file();
    let has_rsp = !walk_files(&project_dir.join("generated_rsp"), |p| {
        p.extension().and_then(|e| e.to_str()) == Some("cpp")
    })
    .is_empty()
        || !walk_files(&project_dir.join("rsp"), |p| {
            p.extension().and_then(|e| e.to_str()) == Some("cpp")
        })
        .is_empty();
    let exe_path = find_pc_exe(cfg, project_dir);
    let has_exe = exe_path.is_some();
    let decomp_files = walk_files(&project_dir.join("decomp"), |p| {
        p.extension().and_then(|e| e.to_str()) == Some("c")
    });
    let decomp_count = decomp_files.len();
    let has_decomp = decomp_count > 0;
    let target = safe_target_name(project_dir);
    let has_appimage = cfg.appimages_dir.join(format!("{}.AppImage", target)).is_file();
    let trace_on = project_dir.join("config").join("trace.on").is_file();
    let ghidra_on = !project_dir.join("config").join("ghidra.off").is_file();
    let sound_mode = fs::read_to_string(project_dir.join("config").join("sound_mode.txt"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "auto".into());
    let lang = project_lang(project_dir);

    let checks = [
        has_splat_config,
        has_splat_split,
        has_symbols,
        has_discovery_config,
        has_recomp,
        has_exe,
    ];
    let done_steps = checks.iter().filter(|&&b| b).count();

    ProjectStatus {
        has_rom,
        has_splat_config,
        has_splat_split,
        has_symbols,
        has_overlays,
        has_discovery_config,
        has_recomp,
        has_cpp,
        has_rust,
        has_rsp,
        has_exe,
        exe_path,
        has_decomp,
        decomp_count,
        has_appimage,
        trace_on,
        ghidra_on,
        sound_mode,
        lang,
        done_steps,
        total_steps: checks.len(),
    }
}

pub fn load_project(cfg: &AppConfig, dir: &Path) -> Option<Project> {
    if !dir.join("PROJECT_INFO.txt").is_file() {
        return None;
    }
    let info = read_info_map(dir);
    let id = dir.file_name()?.to_string_lossy().into_owned();
    let status = scan_project_status(cfg, dir);
    Some(Project {
        title: info.get("Title").cloned().unwrap_or_else(|| id.clone()),
        cart_id: info.get("CartID").cloned().unwrap_or_default(),
        country: info.get("Country").cloned().unwrap_or_default(),
        entry_point: info.get("EntryPoint").cloned().unwrap_or_else(|| "0x80000400".into()),
        crc1: info.get("CRC1").cloned().unwrap_or_default(),
        crc2: info.get("CRC2").cloned().unwrap_or_default(),
        sha1: info.get("SHA1").cloned().unwrap_or_default(),
        format: info.get("Format").cloned().unwrap_or_default(),
        original: info.get("Original").cloned().unwrap_or_default(),
        id,
        dir: dir.to_path_buf(),
        status,
    })
}

pub fn list_projects(cfg: &AppConfig) -> Vec<Project> {
    let Ok(rd) = fs::read_dir(&cfg.projects_dir) else {
        return Vec::new();
    };
    let mut projects = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(proj) = load_project(cfg, &p) {
                projects.push(proj);
            }
        }
    }
    projects.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
    projects
}

pub fn import_rom(cfg: &AppConfig, rom_path: &Path) -> Result<Project, String> {
    let raw = fs::read(rom_path).map_err(|e| format!("Failed to read ROM: {}", e))?;
    let (z64, fmt) = normalize_rom(&raw)?;

    let title_raw = &z64[0x20..0x34];
    let title: String = title_raw
        .iter()
        .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { ' ' })
        .collect::<String>()
        .trim()
        .to_string();
    let title = if title.is_empty() {
        rom_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("N64_Game")
            .to_string()
    } else {
        title
    };

    let cart_id: String = z64[0x3B..0x3E]
        .iter()
        .map(|&b| if b.is_ascii_alphanumeric() { b as char } else { '_' })
        .collect();
    let country = if z64[0x3E].is_ascii_alphanumeric() {
        (z64[0x3E] as char).to_string()
    } else {
        "U".into()
    };
    let entry = be32(&z64, 0x08);
    let crc1 = format!("{:08X}", be32(&z64, 0x10));
    let crc2 = format!("{:08X}", be32(&z64, 0x14));

    let mut hasher = Sha1::new();
    hasher.update(&z64);
    let sha1 = hex::encode_upper(hasher.finalize());
    let short_sha = &sha1[..8];

    let folder_name = format!(
        "{}_{}_{}_{}",
        sanitize(&title),
        sanitize(&cart_id),
        sanitize(&country),
        short_sha
    );
    let proj_dir = cfg.projects_dir.join(&folder_name);
    for sub in ["rom", "disasm", "symbols", "config", "generated", "decomp", "reports"] {
        fs::create_dir_all(proj_dir.join(sub)).map_err(|e| format!("mkdir {}: {}", sub, e))?;
    }
    fs::write(proj_dir.join("rom").join("base.z64"), &z64)
        .map_err(|e| format!("write base.z64: {}", e))?;

    let info = format!(
        "Title={}\nCartID={}\nCountry={}\nEntryPoint=0x{:08X}\nCRC1={}\nCRC2={}\nSHA1={}\nFormat={}\nOriginal={}\n",
        title,
        cart_id,
        country,
        entry,
        crc1,
        crc2,
        sha1,
        fmt,
        rom_path.display()
    );
    fs::write(proj_dir.join("PROJECT_INFO.txt"), info)
        .map_err(|e| format!("write PROJECT_INFO.txt: {}", e))?;

    load_project(cfg, &proj_dir).ok_or_else(|| "Failed to load newly imported project".into())
}

pub fn decomp_path(project_dir: &Path, func_name: &str) -> PathBuf {
    project_dir.join("decomp").join(format!("{}.c", sanitize(func_name)))
}

/// The decompiled C of a function, wherever it was written: decomp/<name>.c (one function at a time),
/// decomp/ghidra/<name>.c (Ghidra, all functions) or decomp/c/<name>.c (m2c / merged, all functions)
pub fn find_decomp(project_dir: &Path, func_name: &str) -> Option<PathBuf> {
    let file = format!("{}.c", sanitize(func_name));
    let d = project_dir.join("decomp");
    [d.join(&file), d.join("ghidra").join(&file), d.join("c").join(&file)].into_iter().find(|p| p.is_file())
}

pub fn func_index(project_dir: &Path) -> Vec<FuncEntry> {
    let asm_dir = project_dir.join("disasm").join("asm");
    let files = walk_files(&asm_dir, |p| p.extension().and_then(|e| e.to_str()) == Some("s"));
    let glabel_re = Regex::new(r"^\s*glabel\s+([A-Za-z_.$][A-Za-z0-9_.$]*)").unwrap();
    let endlabel_re = Regex::new(r"^\s*endlabel\s+([A-Za-z_.$][A-Za-z0-9_.$]*)").unwrap();
    let vram_re = Regex::new(r"/\*\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]{8})\s+[0-9A-Fa-f]{8}\s*\*/").unwrap();

    let mut out = Vec::new();
    for file in files {
        let Ok(txt) = fs::read_to_string(&file) else {
            continue;
        };
        let lines: Vec<&str> = txt.lines().collect();
        let mut cur_name: Option<String> = None;
        let mut cur_start = 0usize;
        let mut cur_vram = 0u32;

        for (i, line) in lines.iter().enumerate() {
            if let Some(cap) = glabel_re.captures(line) {
                if let Some(prev) = cur_name.take() {
                    let has_decomp = find_decomp(project_dir, &prev).is_some();
                    out.push(FuncEntry {
                        name: prev,
                        vram: cur_vram,
                        asm_file: file.clone(),
                        start_line: cur_start,
                        end_line: i,
                        has_decomp,
                    });
                }
                cur_name = Some(cap[1].to_string());
                cur_start = i;
                cur_vram = 0;
            } else if cur_name.is_some() && cur_vram == 0 {
                if let Some(cap) = vram_re.captures(line) {
                    cur_vram = u32::from_str_radix(&cap[1], 16).unwrap_or(0);
                }
            }
            if let Some(cap) = endlabel_re.captures(line) {
                if cur_name.as_deref() == Some(&cap[1]) {
                    let name = cur_name.take().unwrap();
                    let has_decomp = find_decomp(project_dir, &name).is_some();
                    out.push(FuncEntry {
                        name,
                        vram: cur_vram,
                        asm_file: file.clone(),
                        start_line: cur_start,
                        end_line: i + 1,
                        has_decomp,
                    });
                }
            }
        }
        if let Some(prev) = cur_name.take() {
            let has_decomp = find_decomp(project_dir, &prev).is_some();
            out.push(FuncEntry {
                name: prev,
                vram: cur_vram,
                asm_file: file.clone(),
                start_line: cur_start,
                end_line: lines.len(),
                has_decomp,
            });
        }
    }
    out.sort_by_key(|f| f.vram);
    out
}

pub fn read_func_asm(entry: &FuncEntry) -> String {
    let Ok(txt) = fs::read_to_string(&entry.asm_file) else {
        return String::new();
    };
    let lines: Vec<&str> = txt.lines().collect();
    let s = entry.start_line.min(lines.len());
    let e = entry.end_line.min(lines.len());
    lines[s..e].join("\n")
}

pub fn read_recomp_source(project_dir: &Path, func_name: &str) -> Option<String> {
    let gen_dir = find_generated_dir(project_dir)?;
    // N64Recomp renames functions whose names clash with C or its runtime (entrypoint -> recomp_entrypoint,
    // main -> game_main): try those spellings too
    let needles: Vec<String> = [func_name.to_string(), format!("recomp_{func_name}"), format!("game_{func_name}")]
        .iter()
        .map(|n| format!("RECOMP_FUNC void {}(", n))
        .collect();
    for file in walk_files(&gen_dir, |p| p.extension().and_then(|e| e.to_str()) == Some("c")) {
        let Ok(txt) = fs::read_to_string(&file) else {
            continue;
        };
        if let Some(pos) = needles.iter().find_map(|n| txt.find(n.as_str())) {
            let rest = &txt[pos..];
            let mut depth = 0i32;
            let mut seen_open = false;
            let mut end_idx = rest.len();
            for (idx, ch) in rest.char_indices() {
                if ch == '{' {
                    depth += 1;
                    seen_open = true;
                } else if ch == '}' {
                    depth -= 1;
                    if seen_open && depth <= 0 {
                        end_idx = idx + 1;
                        break;
                    }
                }
            }
            return Some(rest[..end_idx].to_string());
        }
    }
    None
}

pub fn load_job_history(cfg: &AppConfig) -> Vec<JobRecord> {
    let Ok(txt) = fs::read_to_string(cfg.history_file()) else {
        return Vec::new();
    };
    serde_json::from_str(&txt).unwrap_or_default()
}

pub fn save_job_history(cfg: &AppConfig, records: &[JobRecord]) {
    let path = cfg.history_file();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let slice = if records.len() > 200 {
        &records[records.len() - 200..]
    } else {
        records
    };
    if let Ok(json) = serde_json::to_string_pretty(slice) {
        let _ = fs::write(path, json);
    }
}
