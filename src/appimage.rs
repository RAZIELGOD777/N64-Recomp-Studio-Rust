use crate::config::{run_cmd, sanitize, AppConfig, JobCtx, ToolStatus};
use crate::project::{find_pc_exe, read_info_value, safe_target_name};
use std::fs;
use std::path::Path;

fn hash_str(s: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in s.bytes() {
        h = (h ^ (b as u32)).wrapping_mul(16777619);
    }
    h
}

struct XorRng(u32);
impl XorRng {
    fn new(seed: u32) -> Self {
        Self(if seed == 0 { 1 } else { seed })
    }
    fn next_f64(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        (x as f64) / 4294967296.0
    }
}

fn esc_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn hsl(h: i32, s: i32, l: i32) -> String {
    let hh = ((h % 360) + 360) % 360;
    format!("hsl({},{}%,{}%)", hh, s, l)
}

fn wrap_title(title: &str, width: usize, max_lines: usize) -> Vec<String> {
    let words: Vec<&str> = title.split_whitespace().collect();
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for w in words {
        if cur.is_empty() {
            cur.push_str(w);
        } else if cur.len() + 1 + w.len() <= width {
            cur.push(' ');
            cur.push_str(w);
        } else {
            out.push(cur);
            cur = w.to_string();
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.len() > max_lines && max_lines > 0 {
        let mut head = out[..max_lines - 1].to_vec();
        head.push(out[max_lines - 1..].join(" "));
        return head;
    }
    if out.is_empty() {
        out.push("N64".into());
    }
    out
}

fn cartridge_svg(title: &str, hue: i32, w: f64) -> String {
    let h = w * 0.78;
    let lw = w * 0.80;
    let lh = h * 0.56;
    let lx = (w - lw) / 2.0;
    let ly = h * 0.34;
    let lines = wrap_title(&title.to_uppercase(), 16, 3);
    let max_len = lines.iter().map(|l| l.len()).max().unwrap_or(1) as f64;
    let fs = ((lw * 0.9) / (max_len * 0.74)).min(lh / (lines.len() as f64 * 1.25 + 0.9));
    let ty = ly + lh * 0.42 - ((lines.len() as f64 - 1.0) * fs * 1.12) / 2.0;

    let mut ridges = String::new();
    for i in 0..7 {
        let y = h * 0.07 + (i as f64) * h * 0.031;
        ridges.push_str(&format!(
            r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" rx="{:.1}" fill="#000" opacity="0.28"/>"##,
            w * 0.2, y, w * 0.6, h * 0.012, h * 0.006
        ));
    }
    let colors = ["#e5262f", "#f9c41c", "#14a34a", "#2563d4"];
    let mut dots = String::new();
    for (i, c) in colors.iter().enumerate() {
        let cx = lx + lw * 0.5 + (i as f64 - 1.5) * lw * 0.075;
        let cy = ly + lh * 0.86;
        dots.push_str(&format!(
            r##"<circle cx="{:.1}" cy="{:.1}" r="{:.1}" fill="{}" stroke="#fff" stroke-opacity="0.5"/>"##,
            cx, cy, lw * 0.024, c
        ));
    }
    let mut text_svg = String::new();
    for (i, l) in lines.iter().enumerate() {
        let y = ty + (i as f64) * fs * 1.12 + fs * 0.36;
        text_svg.push_str(&format!(
            r##"<text x="{:.1}" y="{:.1}" font-family="DejaVu Sans" font-weight="bold" font-size="{:.1}" text-anchor="middle" fill="#fffaf0">{}</text>"##,
            w / 2.0, y, fs, esc_xml(l)
        ));
    }

    format!(
        r##"<g>
  <defs>
    <linearGradient id="shell" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#6b7080"/><stop offset="0.45" stop-color="#4a4e5a"/><stop offset="1" stop-color="#2c2f37"/>
    </linearGradient>
    <linearGradient id="label" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="{l1}"/><stop offset="0.55" stop-color="{l2}"/><stop offset="1" stop-color="{l3}"/>
    </linearGradient>
  </defs>
  <path d="M {x0:.1} {y0:.1} Q {x0:.1} 0 {x1:.1} 0 L {x2:.1} 0 Q {x3:.1} 0 {x3:.1} {y0:.1} L {w:.1} {y1:.1} Q {w:.1} {h:.1} {x4:.1} {h:.1} L {x5:.1} {h:.1} Q 0 {h:.1} 0 {y1:.1} Z" fill="url(#shell)"/>
  {ridges}
  <rect x="{lx:.1}" y="{ly:.1}" width="{lw:.1}" height="{lh:.1}" rx="{rx:.1}" fill="url(#label)"/>
  {text_svg}
  {dots}
</g>"##,
        l1 = hsl(hue, 85, 58),
        l2 = hsl(hue + 40, 80, 42),
        l3 = hsl(hue + 80, 75, 26),
        x0 = w * 0.04,
        y0 = h * 0.12,
        x1 = w * 0.16,
        x2 = w * 0.84,
        x3 = w * 0.96,
        w = w,
        h = h,
        y1 = h * 0.94,
        x4 = w * 0.94,
        x5 = w * 0.06,
        ridges = ridges,
        lx = lx,
        ly = ly,
        lw = lw,
        lh = lh,
        rx = w * 0.022,
        text_svg = text_svg,
        dots = dots
    )
}

pub fn background_svg(title: &str, w: f64, h: f64) -> String {
    let seed = hash_str(title);
    let mut r = XorRng::new(seed);
    let hue = (seed % 360) as i32;
    let horizon = h * 0.64;
    let mut stars = String::new();
    for _ in 0..140 {
        let x = r.next_f64() * w;
        let y = r.next_f64() * horizon * 0.85;
        let s = r.next_f64() * 1.8 + 0.4;
        let op = 0.25 + r.next_f64() * 0.6;
        stars.push_str(&format!(
            r##"<circle cx="{:.1}" cy="{:.1}" r="{:.2}" fill="#fff" opacity="{:.2}"/>"##,
            x, y, s, op
        ));
    }
    let cw = w * 0.30;
    let cx = w * 0.62;
    let cy = h * 0.20;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
  <defs>
    <linearGradient id="sky" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#070b24"/><stop offset="0.35" stop-color="#1b1048"/><stop offset="0.62" stop-color="{sky}"/><stop offset="0.64" stop-color="#ff7a4d"/><stop offset="1" stop-color="#14061e"/>
    </linearGradient>
    <linearGradient id="floor" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#2a0e3c"/><stop offset="1" stop-color="#07030f"/>
    </linearGradient>
  </defs>
  <rect width="{w}" height="{h}" fill="url(#sky)"/>
  {stars}
  <rect y="{horizon:.1}" width="{w}" height="{fh:.1}" fill="url(#floor)"/>
  <g transform="translate({cx:.1},{cy:.1}) rotate(-7 {rcx:.1} {rcy:.1})">{cart}</g>
</svg>"##,
        w = w,
        h = h,
        sky = hsl(320 + (hue % 30), 55, 26),
        stars = stars,
        horizon = horizon,
        fh = h - horizon,
        cx = cx,
        cy = cy,
        rcx = cw / 2.0,
        rcy = cw * 0.39,
        cart = cartridge_svg(title, hue, cw)
    )
}

pub fn icon_svg(title: &str, s: f64) -> String {
    let seed = hash_str(title);
    let hue = (seed % 360) as i32;
    let short: String = title.chars().take(12).collect();
    let cw = s * 0.74;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{s}" height="{s}" viewBox="0 0 {s} {s}">
  <defs>
    <linearGradient id="tile" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#1b1048"/><stop offset="0.6" stop-color="{mid}"/><stop offset="1" stop-color="#ff7a4d"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="{inner}" height="{inner}" rx="{rx:.1}" fill="url(#tile)"/>
  <g transform="translate({tx:.1},{ty:.1})">{cart}</g>
</svg>"##,
        s = s,
        mid = hsl(320 + (hue % 30), 55, 28),
        inner = s - 8.0,
        rx = s * 0.2,
        tx = (s - cw) / 2.0,
        ty = s * 0.2,
        cart = cartridge_svg(&short, hue, cw)
    )
}

pub fn export_appimage(
    ctx: &JobCtx,
    cfg: &AppConfig,
    tools: &ToolStatus,
    project_dir: &Path,
) -> Result<String, String> {
    let exe = find_pc_exe(cfg, project_dir)
        .ok_or_else(|| "No built PC executable found. Run Build PC Game first.".to_string())?;
    let rom = project_dir.join("rom").join("base.z64");
    if !rom.is_file() {
        return Err("ROM rom/base.z64 not found.".into());
    }
    let title = read_info_value(project_dir, "Title").unwrap_or_else(|| safe_target_name(project_dir));
    let safe = safe_target_name(project_dir);
    let stage = project_dir.join("build").join("AppDir");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(stage.join("usr/bin")).map_err(|e| e.to_string())?;
    fs::create_dir_all(stage.join("usr/share/icons/hicolor/scalable/apps")).map_err(|e| e.to_string())?;

    fs::copy(&exe, stage.join("usr/bin").join(&safe)).map_err(|e| format!("copy exe: {}", e))?;
    fs::copy(&rom, stage.join("usr/bin/base.z64")).map_err(|e| format!("copy rom: {}", e))?;

    let icon_name = format!("{}.svg", sanitize(&safe).to_lowercase());
    let icon_content = icon_svg(&title, 256.0);
    fs::write(stage.join(&icon_name), &icon_content).map_err(|e| e.to_string())?;
    fs::write(stage.join("usr/share/icons/hicolor/scalable/apps").join(&icon_name), &icon_content)
        .map_err(|e| e.to_string())?;
    fs::write(stage.join("usr/bin/background.svg"), background_svg(&title, 1920.0, 1080.0))
        .map_err(|e| e.to_string())?;

    let desktop = format!(
        "[Desktop Entry]\nType=Application\nName={}\nExec={}\nIcon={}\nCategories=Game;\n",
        title,
        safe,
        sanitize(&safe).to_lowercase()
    );
    fs::write(stage.join(format!("{}.desktop", safe)), desktop).map_err(|e| e.to_string())?;

    let apprun = format!(
        "#!/bin/sh\nHERE=\"$(dirname \"$(readlink -f \"$0\")\")\"\ncd \"$HERE/usr/bin\"\nexec \"./{}\" \"$@\"\n",
        safe
    );
    let apprun_path = stage.join("AppRun");
    fs::write(&apprun_path, apprun).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&apprun_path, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(stage.join("usr/bin").join(&safe), fs::Permissions::from_mode(0o755));
    }

    fs::create_dir_all(&cfg.appimages_dir).map_err(|e| e.to_string())?;
    let out = cfg.appimages_dir.join(format!("{}.AppImage", safe));

    let Some(tool) = &tools.appimagetool else {
        return Err(format!(
            "AppDir staged at {}, but `appimagetool` was not found in PATH or Tools/.",
            stage.display()
        ));
    };

    ctx.ui(format!("Packing AppImage -> {} ...", out.display()));
    let mut env = std::collections::HashMap::new();
    env.insert("ARCH".into(), "x86_64".into());
    let code = run_cmd(
        ctx,
        tool,
        &[&stage.to_string_lossy(), &out.to_string_lossy()],
        None,
        Some(&env),
    )?;
    if code != 0 {
        return Err(format!("appimagetool exited with code {}", code));
    }
    let mb = fs::metadata(&out).map(|m| m.len() / 1_048_576).unwrap_or(0);
    let msg = format!("Exported AppImage: {} ({} MB)", out.display(), mb);
    ctx.ui(&msg);
    Ok(msg)
}
