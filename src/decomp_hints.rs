use crate::config::AppConfig;
use crate::project::walk_files;
use regex::Regex;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct SplatSubsegment {
    pub start: Option<usize>,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct SplatSegment {
    pub start: Option<usize>,
    pub kind: String,
    pub name: Option<String>,
    pub vram: Option<u32>,
    pub subs: Vec<SplatSubsegment>,
}

#[derive(Debug, Clone)]
pub struct ParsedSplatYaml {
    pub sha1: Option<String>,
    pub segments: Vec<SplatSegment>,
}

#[derive(Debug, Clone)]
pub struct CodeSegment {
    pub name: Option<String>,
    pub rom: usize,
    pub rom_end: usize,
    pub text_end: usize,
    pub vram: u32,
}

#[derive(Debug, Clone)]
pub struct SymbolAddr {
    pub name: String,
    pub vram: u32,
    pub kind: Option<String>,
    pub rom: Option<usize>,
    pub segment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HintFunc {
    pub name: String,
    pub rom: usize,
    pub vram: u32,
}

#[derive(Debug, Clone)]
pub struct DecompHints {
    pub sha1: String,
    pub source: String,
    pub segments: Vec<CodeSegment>,
    pub funcs: Vec<HintFunc>,
    pub rom_len: usize,
}

fn parse_num(s: &str) -> Option<usize> {
    let t = s.trim().trim_matches(|c| c == '\'' || c == '"');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
        t.parse::<usize>().ok()
    } else {
        None
    }
}

fn strip_comment(line: &str) -> &str {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return "";
    }
    if let Some(idx) = line.find(" #") {
        &line[..idx]
    } else if let Some(idx) = line.find("\t#") {
        &line[..idx]
    } else {
        line
    }
}

fn is_code_sub(t: &str) -> bool {
    matches!(t, "asm" | "c" | "hasm" | "cpp" | "textbin" | "lib" | "pad")
}

fn inline_list(s: &str) -> Option<Vec<String>> {
    let inner = s.strip_prefix('[')?.strip_suffix(']')?;
    Some(
        inner
            .split(',')
            .map(|x| x.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
            .collect(),
    )
}

pub fn parse_splat_yaml(text: &str) -> ParsedSplatYaml {
    let lines: Vec<&str> = text.lines().collect();
    let sha1_re = Regex::new(r"^\s*sha1:\s*([0-9a-fA-F]{40})").unwrap();
    let kv_re = Regex::new(r"^([A-Za-z_]+):\s*(.*)$").unwrap();

    let mut sha1 = None;
    for l in &lines {
        if let Some(cap) = sha1_re.captures(l) {
            sha1 = Some(cap[1].to_ascii_lowercase());
            break;
        }
    }

    let mut si = lines
        .iter()
        .position(|l| strip_comment(l).trim() == "segments:");
    if si.is_none() {
        let first = lines.iter().position(|l| {
            let t = strip_comment(l).trim_start();
            t.starts_with("- name:") || t.starts_with("- type:") || t.starts_with("- [")
        });
        if let Some(f) = first {
            si = Some(f.saturating_sub(1));
        } else {
            return ParsedSplatYaml {
                sha1,
                segments: Vec::new(),
            };
        }
    }
    let si = si.unwrap();

    let mut item_indent: Option<usize> = None;
    for l in &lines[(si + 1).min(lines.len())..] {
        let raw = strip_comment(l);
        let ind = raw.len() - raw.trim_start().len();
        if raw.trim_start().starts_with("- ") {
            item_indent = Some(ind);
            break;
        }
    }
    let Some(item_indent) = item_indent else {
        return ParsedSplatYaml {
            sha1,
            segments: Vec::new(),
        };
    };

    let mut segs: Vec<(HashMap<String, String>, Vec<HashMap<String, String>>)> = Vec::new();
    let mut in_subs = false;
    let mut sub_indent: Option<usize> = None;

    for l in &lines[(si + 1).min(lines.len())..] {
        let raw = strip_comment(l);
        if raw.trim().is_empty() {
            continue;
        }
        let ind = raw.len() - raw.trim_start().len();
        let body = raw.trim();
        if ind <= item_indent && !body.starts_with('-') {
            break;
        }
        if ind == item_indent && body.starts_with("- ") {
            let rest = body[2..].trim();
            in_subs = false;
            sub_indent = None;
            let mut map = HashMap::new();
            if let Some(il) = inline_list(rest) {
                if let Some(v) = il.first() {
                    map.insert("start".into(), v.clone());
                }
                map.insert("type".into(), il.get(1).cloned().unwrap_or_else(|| "bin".into()));
                if let Some(v) = il.get(2) {
                    map.insert("name".into(), v.clone());
                }
            } else if let Some(cap) = kv_re.captures(rest) {
                map.insert(cap[1].to_string(), cap[2].to_string());
            }
            segs.push((map, Vec::new()));
            continue;
        }
        let Some((cur_map, cur_subs)) = segs.last_mut() else {
            continue;
        };
        if ind > item_indent && body == "subsegments:" {
            in_subs = true;
            sub_indent = None;
            continue;
        }
        if in_subs && body.starts_with("- ") {
            if sub_indent.is_none() {
                sub_indent = Some(ind);
            }
            if sub_indent == Some(ind) {
                let rest = body[2..].trim();
                let mut smap = HashMap::new();
                if let Some(il) = inline_list(rest) {
                    if let Some(v) = il.first() {
                        smap.insert("start".into(), v.clone());
                    }
                    if let Some(v) = il.get(1) {
                        smap.insert("type".into(), v.clone());
                    }
                } else if let Some(cap) = kv_re.captures(rest) {
                    smap.insert(cap[1].to_string(), cap[2].to_string());
                }
                cur_subs.push(smap);
                continue;
            }
        }
        if let Some(cap) = kv_re.captures(body) {
            if in_subs && sub_indent.map(|si| ind > si).unwrap_or(false) {
                if let Some(last_sub) = cur_subs.last_mut() {
                    last_sub.insert(cap[1].to_string(), cap[2].to_string());
                }
            } else if ind > item_indent {
                if in_subs && sub_indent.map(|si| ind <= si).unwrap_or(false) {
                    in_subs = false;
                }
                cur_map.insert(cap[1].to_string(), cap[2].to_string());
            }
        }
    }

    let segments = segs
        .into_iter()
        .map(|(m, subs)| SplatSegment {
            start: m.get("start").and_then(|v| parse_num(v)),
            kind: m.get("type").map(|v| v.trim().to_string()).unwrap_or_default(),
            name: m
                .get("name")
                .map(|v| v.trim().trim_matches(|c| c == '\'' || c == '"').to_string()),
            vram: m.get("vram").and_then(|v| parse_num(v)).map(|n| n as u32),
            subs: subs
                .into_iter()
                .map(|sm| SplatSubsegment {
                    start: sm.get("start").and_then(|v| parse_num(v)),
                    kind: sm.get("type").map(|v| v.trim().to_string()).unwrap_or_default(),
                })
                .collect(),
        })
        .collect();

    ParsedSplatYaml { sha1, segments }
}

pub fn code_segments(parsed: &ParsedSplatYaml, rom_len: usize) -> Vec<CodeSegment> {
    let segs = &parsed.segments;
    let mut out = Vec::new();
    for (i, s) in segs.iter().enumerate() {
        if s.kind != "code" {
            continue;
        }
        let (Some(start), Some(vram)) = (s.start, s.vram) else {
            continue;
        };
        let mut end = rom_len;
        for next in &segs[i + 1..] {
            if let Some(ns) = next.start {
                if ns > start {
                    end = ns;
                    break;
                }
            }
        }
        end = end.min(rom_len);
        if end <= start {
            continue;
        }
        let subs: Vec<&SplatSubsegment> = s
            .subs
            .iter()
            .filter(|x| {
                x.start.map(|st| st >= start && st < end).unwrap_or(false) && !x.kind.ends_with("bss")
            })
            .collect();
        let mut text_end = end;
        if !subs.is_empty() {
            let last_code = subs.iter().rposition(|x| is_code_sub(&x.kind));
            let Some(last_code) = last_code else {
                continue;
            };
            let last_code_start = subs[last_code].start.unwrap();
            for sub in &subs[last_code + 1..] {
                if !is_code_sub(&sub.kind) {
                    if let Some(st) = sub.start {
                        if st > last_code_start {
                            text_end = st;
                            break;
                        }
                    }
                }
            }
        }
        out.push(CodeSegment {
            name: s.name.clone(),
            rom: start,
            rom_end: end,
            text_end,
            vram,
        });
    }
    out
}

pub fn parse_symbol_addrs(text: &str) -> Vec<SymbolAddr> {
    let line_re = Regex::new(
        r"^\s*([A-Za-z_][A-Za-z0-9_$]*)\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;\s*(?://(.*))?$",
    )
    .unwrap();
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(cap) = line_re.captures(line) else {
            continue;
        };
        let mut attrs: HashMap<String, String> = HashMap::new();
        if let Some(comment) = cap.get(3) {
            for tok in comment.as_str().split_whitespace() {
                if let Some((k, v)) = tok.split_once(':') {
                    attrs.insert(k.to_string(), v.to_string());
                }
            }
        }
        if attrs.get("ignore").map(|v| v == "true").unwrap_or(false) {
            continue;
        }
        let Some(vram) = parse_num(&cap[2]) else {
            continue;
        };
        out.push(SymbolAddr {
            name: cap[1].to_string(),
            vram: vram as u32,
            kind: attrs.get("type").cloned(),
            rom: attrs.get("rom").and_then(|v| parse_num(v)),
            segment: attrs.get("segment").cloned(),
        });
    }
    out
}

pub fn load_decomp_hints(cfg: &AppConfig, project_dir: &Path) -> Option<DecompHints> {
    let rom_dir = project_dir.join("rom");
    let cart = ["base.orig.z64", "base.z64"]
        .iter()
        .map(|n| rom_dir.join(n))
        .find(|p| p.is_file())?;
    let rom = fs::read(&cart).ok()?;
    let mut hasher = Sha1::new();
    hasher.update(&rom);
    let sha1 = hex::encode(hasher.finalize());

    let dirs: Vec<_> = [
        cfg.decomp_hints_root().join(&sha1),
        project_dir.join("decomp"),
    ]
    .into_iter()
    .filter(|d| d.is_dir())
    .collect();
    if dirs.is_empty() {
        return None;
    }

    let mut files = Vec::new();
    for d in dirs {
        files.extend(walk_files(&d, |_| true));
    }

    let mut segments: Vec<CodeSegment> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    for f in &files {
        let ext = f
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext != "yaml" && ext != "yml" {
            continue;
        }
        let Ok(txt) = fs::read_to_string(f) else {
            continue;
        };
        let parsed = parse_splat_yaml(&txt);
        if let Some(ref ysha) = parsed.sha1 {
            if ysha != &sha1 {
                continue;
            }
        }
        let segs: Vec<CodeSegment> = code_segments(&parsed, rom.len())
            .into_iter()
            .filter(|s| !segments.iter().any(|o| o.rom == s.rom))
            .collect();
        if segs.is_empty() {
            continue;
        }
        segments.extend(segs);
        if let Some(name) = f.file_name().and_then(|n| n.to_str()) {
            sources.push(name.to_string());
        }
    }
    if segments.is_empty() {
        return None;
    }
    segments.sort_by_key(|s| s.rom);
    for i in 0..segments.len().saturating_sub(1) {
        let nx = segments[i + 1].rom;
        if segments[i].rom_end > nx {
            segments[i].rom_end = nx;
            segments[i].text_end = segments[i].text_end.min(nx);
        }
    }

    let mut syms = Vec::new();
    for f in &files {
        let ext = f
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext != "txt" {
            continue;
        }
        if let Ok(txt) = fs::read_to_string(f) {
            syms.extend(parse_symbol_addrs(&txt));
        }
    }

    let labelish = Regex::new(
        r"^(D_|B_|jtbl_|jpt_|L[0-9A-F]{8}|\.L|sym_|bss_|data_|rodata_|STR_|str_|RO_|lbl_)",
    )
    .unwrap();
    let mut funcs = Vec::new();
    let mut seen_rom = HashSet::new();
    for y in syms {
        if let Some(ref k) = y.kind {
            if k != "func" {
                continue;
            }
        } else if labelish.is_match(&y.name) {
            continue;
        }
        let seg = if let Some(r) = y.rom {
            segments.iter().find(|s| r >= s.rom && r < s.text_end)
        } else if let Some(ref seg_name) = y.segment {
            segments.iter().find(|s| {
                s.name.as_deref() == Some(seg_name.as_str())
                    && y.vram >= s.vram
                    && y.vram < s.vram.wrapping_add((s.text_end - s.rom) as u32)
            })
        } else {
            let hits: Vec<&CodeSegment> = segments
                .iter()
                .filter(|s| {
                    y.vram >= s.vram
                        && y.vram < s.vram.wrapping_add((s.text_end - s.rom) as u32)
                })
                .collect();
            if hits.len() == 1 {
                Some(hits[0])
            } else {
                None
            }
        };
        let Some(seg) = seg else { continue };
        let r = y
            .rom
            .unwrap_or_else(|| seg.rom + (y.vram.wrapping_sub(seg.vram)) as usize);
        if (r & 3) != 0 || r < seg.rom || r >= seg.text_end || r + 4 > rom.len() {
            continue;
        }
        if !seen_rom.insert(r) {
            continue;
        }
        funcs.push(HintFunc {
            name: y.name,
            rom: r,
            vram: seg.vram.wrapping_add((r - seg.rom) as u32),
        });
    }

    Some(DecompHints {
        sha1,
        source: sources.join(", "),
        segments,
        funcs,
        rom_len: rom.len(),
    })
}
