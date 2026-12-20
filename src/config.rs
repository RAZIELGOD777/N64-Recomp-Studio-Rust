use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogKind {
    Stdout,
    Stderr,
    Ui,
    Info,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub kind: LogKind,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct JobFinished {
    pub step: String,
    pub ok: bool,
    pub summary: String,
}

#[derive(Clone)]
pub struct JobCtx {
    pub tx: Sender<LogEvent>,
    pub cancelled: Arc<AtomicBool>,
    pub active_child: Arc<Mutex<Option<u32>>>,
}

impl JobCtx {
    pub fn new(tx: Sender<LogEvent>) -> Self {
        Self {
            tx,
            cancelled: Arc::new(AtomicBool::new(false)),
            active_child: Arc::new(Mutex::new(None)),
        }
    }

    pub fn log(&self, kind: LogKind, msg: impl Into<String>) {
        let _ = self.tx.send(LogEvent {
            kind,
            text: msg.into(),
        });
    }

    pub fn ui(&self, msg: impl Into<String>) {
        self.log(LogKind::Ui, msg);
    }

    pub fn stdout(&self, msg: impl Into<String>) {
        self.log(LogKind::Stdout, msg);
    }

    pub fn stderr(&self, msg: impl Into<String>) {
        self.log(LogKind::Stderr, msg);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        if let Ok(guard) = self.active_child.lock() {
            if let Some(pid) = *guard {
                #[cfg(unix)]
                {
                    let _ = crate::plat::cmd("kill").args(["-TERM", &pid.to_string()]).status();
                }
                #[cfg(windows)]
                {
                    let _ = crate::plat::cmd("taskkill").args(["/PID", &pid.to_string(), "/F", "/T"]).status();
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub studio_root: PathBuf,
    pub projects_dir: PathBuf,
    pub tools_dir: PathBuf,
    pub server_assets_dir: PathBuf,
    pub build_root: PathBuf,
    pub runtime_root: PathBuf,
    pub venv_dir: PathBuf,
    pub data_dir: PathBuf,
    pub appimages_dir: PathBuf,
}

impl AppConfig {
    pub fn load() -> Self {
        let studio_root = detect_studio_root();
        let local_app_data = env::var("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                dirs_next::data_local_dir()
                    .unwrap_or_else(|| dirs_next::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".local/share"))
            });
        let n64rs_root = local_app_data.join("N64RS");
        let build_root = n64rs_root.join("build");
        let runtime_root = n64rs_root.join("runtime");
        let venv_dir = n64rs_root.join("venv");

        let server_assets_dir = studio_root.join("resources").join("app").join("server");
        let data_dir = env::var("N64_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                dirs_next::config_dir()
                    .unwrap_or_else(|| local_app_data.clone())
                    .join("n64recomp-studio-data")
            });

        Self {
            projects_dir: studio_root.join("Projects"),
            tools_dir: studio_root.join("Tools"),
            appimages_dir: studio_root.join("AppImages"),
            server_assets_dir,
            build_root,
            runtime_root,
            venv_dir,
            data_dir,
            studio_root,
        }
    }

    pub fn sig_file(&self) -> PathBuf {
        self.support_file("sigs").join("libultra.sig")
    }

    pub fn decomp_hints_root(&self) -> PathBuf {
        self.server_assets_dir.join("decomp_hints")
    }

    pub fn ghidra_scripts_dir(&self) -> PathBuf {
        self.support_file("ghidra")
    }

    /// The studio folder's copy, else the one shipped inside the download.
    fn support_file(&self, name: &str) -> PathBuf {
        let own = self.server_assets_dir.join(name);
        match bundled_tools_dir() {
            Some(b) if !own.is_dir() => b.join("support").join(name),
            _ => own,
        }
    }

    pub fn rt64_headers_dir(&self) -> PathBuf {
        self.server_assets_dir.join("rt64")
    }

    pub fn runtime_sources_dir(&self) -> PathBuf {
        self.server_assets_dir.join("runtime")
    }

    pub fn patches_dir(&self) -> PathBuf {
        self.server_assets_dir.join("patches")
    }

    pub fn history_file(&self) -> PathBuf {
        self.data_dir.join("jobs.json")
    }
}

fn detect_studio_root() -> PathBuf {
    if let Ok(p) = env::var("N64RS_STUDIO_ROOT") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return pb;
        }
    }
    // run as an AppImage: the executable sits in a temporary mount, so look where the AppImage file is
    if let Ok(img) = env::var("APPIMAGE") {
        for anc in PathBuf::from(img).ancestors() {
            if anc.join("Projects").is_dir() && anc.join("Tools").is_dir() {
                return anc.to_path_buf();
            }
        }
    }
    if let Ok(exe) = env::current_exe() {
        for anc in exe.ancestors() {
            if anc.join("Projects").is_dir() && anc.join("Tools").is_dir() {
                return anc.to_path_buf();
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors() {
            if anc.join("Projects").is_dir() && anc.join("Tools").is_dir() {
                return anc.to_path_buf();
            }
        }
    }
    if let Some(home) = dirs_next::home_dir() {
        let candidate = home.join("N64 Recomp Studio");
        if candidate.is_dir() {
            return candidate;
        }
    }
    PathBuf::from(".")
}

#[derive(Debug, Clone, Default)]
pub struct GhidraInfo {
    pub dir: PathBuf,
    pub headless: PathBuf,
    pub gui: PathBuf,
    pub env: HashMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct ToolStatus {
    pub python: Option<PathBuf>,
    pub splat_ok: bool,
    pub n64recomp: Option<PathBuf>,
    pub rsprecomp: Option<PathBuf>,
    pub cmake: Option<PathBuf>,
    pub ninja: Option<PathBuf>,
    pub clang: Option<PathBuf>,
    pub git: Option<PathBuf>,
    pub cargo: Option<PathBuf>,
    pub ghidra: Option<GhidraInfo>,
    pub m2c: Option<PathBuf>,
    pub appimagetool: Option<PathBuf>,
    pub runtime_ready: bool,
}

impl ToolStatus {
    pub fn detect(cfg: &AppConfig) -> Self {
        let python = find_python312(cfg);
        let splat_ok = python
            .as_ref()
            .map(|py| {
                crate::plat::cmd(py)
                    .args(["-c", "import splat"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        let n64recomp = find_n64recomp(cfg);
        let rsprecomp = find_rsprecomp(cfg);
        let cmake = which("cmake");
        let ninja = which("ninja");
        let clang = which("clang++").or_else(|| which("clang")).or_else(|| which("g++"));
        let git = which("git");
        let cargo = find_cargo();
        let ghidra = find_ghidra(cfg);
        let m2c = find_m2c_dir(cfg);
        let appimagetool = find_appimagetool(cfg);
        let runtime_ready = cfg
            .runtime_root
            .join("N64ModernRuntime")
            .join("CMakeLists.txt")
            .is_file()
            && cfg.runtime_root.join("rt64").join("CMakeLists.txt").is_file();

        Self {
            python,
            splat_ok,
            n64recomp,
            rsprecomp,
            cmake,
            ninja,
            clang,
            git,
            cargo,
            ghidra,
            m2c,
            appimagetool,
            runtime_ready,
        }
    }
}

pub fn which(cmd: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let full = dir.join(cmd);
        if full.is_file() {
            return Some(full);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{}.{}", cmd, ext));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

pub fn find_python312(cfg: &AppConfig) -> Option<PathBuf> {
    let venv_py = if cfg!(windows) {
        cfg.venv_dir.join("Scripts").join("python.exe")
    } else {
        cfg.venv_dir.join("bin").join("python")
    };
    if venv_py.is_file() {
        return Some(venv_py);
    }
    for name in ["python3.12", "python3.11", "python3", "python"] {
        if let Some(p) = which(name) {
            return Some(p);
        }
    }
    None
}

/// Tools shipped inside the AppImage (usr/lib/n64-recomp-studio/tools), if any.
pub fn bundled_tools_dir() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let dir = if cfg!(windows) {
        exe.parent()?.join("bundled") // next to the .exe
    } else {
        exe.parent()?.parent()?.join("lib").join("n64-recomp-studio").join("tools")
    };
    if dir.is_dir() { Some(dir) } else { None }
}

/// m2c: the user's Tools/m2c first, then the bundled copy.
pub fn find_m2c_dir(cfg: &AppConfig) -> Option<PathBuf> {
    let mut dirs = vec![cfg.tools_dir.join("m2c")];
    if let Some(b) = bundled_tools_dir() {
        dirs.push(b.join("m2c"));
    }
    dirs.into_iter()
        .find(|d| d.join("m2c.py").is_file() || d.join("src").is_dir())
}

pub fn find_n64recomp(cfg: &AppConfig) -> Option<PathBuf> {
    let bin = if cfg!(windows) { "N64Recomp.exe" } else { "N64Recomp" };
    let candidates = [
        cfg.tools_dir.join("N64Recomp").join("build").join(bin),
        cfg.tools_dir.join("N64Recomp").join("build").join("Release").join(bin),
        cfg.tools_dir.join("N64Recomp").join(bin),
        cfg.build_root.join("N64Recomp").join("build").join(bin),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Some(b) = bundled_tools_dir() {
        let c = b.join("N64Recomp").join(bin);
        if c.is_file() {
            return Some(c);
        }
    }
    which(bin)
}

pub fn find_rsprecomp(cfg: &AppConfig) -> Option<PathBuf> {
    let bin = if cfg!(windows) { "RSPRecomp.exe" } else { "RSPRecomp" };
    let candidates = [
        cfg.tools_dir.join("N64Recomp").join("build").join(bin),
        cfg.tools_dir.join("N64Recomp").join("build").join("Release").join(bin),
        cfg.tools_dir.join("N64Recomp").join(bin),
        cfg.build_root.join("N64Recomp").join("build").join(bin),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Some(b) = bundled_tools_dir() {
        let c = b.join("N64Recomp").join(bin);
        if c.is_file() {
            return Some(c);
        }
    }
    which(bin)
}

pub fn find_cargo() -> Option<PathBuf> {
    if let Some(p) = which("cargo") {
        return Some(p);
    }
    if let Some(home) = dirs_next::home_dir() {
        let p = home.join(".cargo").join("bin").join(if cfg!(windows) { "cargo.exe" } else { "cargo" });
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn find_appimagetool(cfg: &AppConfig) -> Option<PathBuf> {
    if let Some(p) = which("appimagetool") {
        return Some(p);
    }
    let candidates = [
        cfg.tools_dir.join("appimagetool"),
        cfg.tools_dir.join("appimagetool-x86_64.AppImage"),
        dirs_next::home_dir()
            .unwrap_or_default()
            .join(".local/bin/appimagetool"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

pub fn find_ghidra(cfg: &AppConfig) -> Option<GhidraInfo> {
    let mut roots = vec![cfg.tools_dir.clone()];
    if let Some(home) = dirs_next::home_dir() {
        roots.push(home.join(".local/opt"));
        roots.push(home.join("opt"));
        roots.push(home.join("Applications"));
    }
    roots.push(PathBuf::from("/opt"));

    let headless_name = if cfg!(windows) { "analyzeHeadless.bat" } else { "analyzeHeadless" };
    let gui_name = if cfg!(windows) { "ghidraRun.bat" } else { "ghidraRun" };

    let mut groups: Vec<Vec<PathBuf>> = Vec::new();
    for root in roots {
        let Ok(rd) = fs::read_dir(&root) else { continue };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        entries.reverse();
        groups.push(entries);
    }
    groups.push(crate::plat::ghidra_dirs());
    for entries in groups {
        for dir in entries {
            let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.to_lowercase().contains("ghidra") {
                continue;
            }
            let headless = dir.join("support").join(headless_name);
            let gui = dir.join(gui_name);
            if headless.is_file() {
                let mut env_map = HashMap::new();
                if let Some(java_home) = find_java_home() {
                    env_map.insert("JAVA_HOME".into(), java_home.to_string_lossy().into_owned());
                }
                return Some(GhidraInfo {
                    dir,
                    headless,
                    gui,
                    env: env_map,
                });
            }
        }
    }
    None
}

fn find_java_home() -> Option<PathBuf> {
    if let Ok(jh) = env::var("JAVA_HOME") {
        let p = PathBuf::from(jh);
        if p.is_dir() {
            return Some(p);
        }
    }
    for base in ["/usr/lib/jvm", "/opt/java"] {
        let Ok(rd) = fs::read_dir(base) else { continue };
        let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        dirs.reverse();
        for d in dirs {
            if d.join("bin/java").is_file() {
                return Some(d);
            }
        }
    }
    None
}

pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "game".into()
    } else {
        trimmed.into()
    }
}

pub fn run_cmd(
    ctx: &JobCtx,
    cmd: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: Option<&HashMap<String, String>>,
) -> Result<i32, String> {
    if ctx.is_cancelled() {
        return Err("Cancelled".into());
    }
    let mut command = crate::plat::cmd(cmd);
    command.args(args);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    if let Some(env_map) = extra_env {
        for (k, v) in env_map {
            command.env(k, v);
        }
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|e| format!("Failed to spawn {}: {}", cmd.display(), e))?;
    let pid = child.id();
    if let Ok(mut guard) = ctx.active_child.lock() {
        *guard = Some(pid);
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let tx_out = ctx.tx.clone();
    let t_out = std::thread::spawn(move || {
        if let Some(out) = stdout {
            let reader = BufReader::new(out);
            for line in reader.lines().map_while(Result::ok) {
                let _ = tx_out.send(LogEvent {
                    kind: LogKind::Stdout,
                    text: line,
                });
            }
        }
    });

    let tx_err = ctx.tx.clone();
    let t_err = std::thread::spawn(move || {
        if let Some(err) = stderr {
            let reader = BufReader::new(err);
            for line in reader.lines().map_while(Result::ok) {
                let _ = tx_err.send(LogEvent {
                    kind: LogKind::Stderr,
                    text: line,
                });
            }
        }
    });

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for {}: {}", cmd.display(), e))?;
    let _ = t_out.join();
    let _ = t_err.join();

    if let Ok(mut guard) = ctx.active_child.lock() {
        *guard = None;
    }

    Ok(status.code().unwrap_or(-1))
}

pub fn run_cmd_capture(
    cmd: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: Option<&HashMap<String, String>>,
) -> Result<(i32, String, String), String> {
    let mut command = crate::plat::cmd(cmd);
    command.args(args);
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    if let Some(env_map) = extra_env {
        for (k, v) in env_map {
            command.env(k, v);
        }
    }
    let out = command
        .output()
        .map_err(|e| format!("Failed to run {}: {}", cmd.display(), e))?;
    Ok((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}
