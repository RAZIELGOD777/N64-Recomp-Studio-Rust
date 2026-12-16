use crate::project::{be32, walk_files};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
struct DataTable {
    addr: Option<u32>,
    words: Vec<Option<u32>>,
}

fn data_tables(project_dir: &Path) -> HashMap<String, DataTable> {
    let mut map: HashMap<String, DataTable> = HashMap::new();
    let asm_dir = project_dir.join("disasm").join("asm");
    let lab_re = Regex::new(r"^(?:dlabel|glabel|jlabel)\s+([A-Za-z_.$][\w.$]*)").unwrap();
    let word_re = Regex::new(
        r"/\*\s*[0-9A-Fa-f]+\s+([0-9A-Fa-f]{8})\s+[0-9A-Fa-f]+\s*\*/\s*\.word\s+(\S+)",
    )
    .unwrap();
    let sym_addr_re = Regex::new(r"^(?:\.L|L|jmp_|\.L_)?([0-9A-Fa-f]{8})$").unwrap();

    for f in walk_files(&asm_dir, |p| p.extension().and_then(|e| e.to_str()) == Some("s")) {
        let Ok(txt) = fs::read_to_string(&f) else { continue };
        if !txt.contains(".word") {
            continue;
        }
        let mut cur_name: Option<String> = None;
        for line in txt.lines() {
            let t = line.trim();
            if let Some(cap) = lab_re.captures(t) {
                let name = cap[1].to_string();
                map.insert(
                    name.clone(),
                    DataTable {
                        addr: None,
                        words: Vec::new(),
                    },
                );
                cur_name = Some(name);
                continue;
            }
            let Some(ref cname) = cur_name else { continue };
            if t.starts_with("enddlabel") || t.starts_with("endlabel") || t.starts_with(".size") {
                cur_name = None;
                continue;
            }
            if let Some(cap) = word_re.captures(line) {
                if let Some(entry) = map.get_mut(cname) {
                    if entry.addr.is_none() {
                        entry.addr = u32::from_str_radix(&cap[1], 16).ok();
                    }
                    let v = &cap[2];
                    if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                        entry.words.push(u32::from_str_radix(hex, 16).ok());
                    } else if let Some(sc) = sym_addr_re.captures(v) {
                        entry.words.push(u32::from_str_radix(&sc[1], 16).ok());
                    } else {
                        entry.words.push(None);
                    }
                }
            } else if t.contains(".float")
                || t.contains(".double")
                || t.contains(".asciz")
                || t.contains(".ascii")
                || t.contains(".byte")
                || t.contains(".short")
                || t.contains(".half")
            {
                cur_name = None;
            }
        }
    }
    map
}

fn rom_bytes(project_dir: &Path) -> Option<Vec<u8>> {
    for name in ["base.z64", "rom.z64"] {
        let p = project_dir.join("rom").join(name);
        if p.is_file() {
            return fs::read(p).ok();
        }
    }
    None
}

pub fn prepare_m2c_asm(project_dir: &Path, asm_text: &str) -> String {
    let lines: Vec<&str> = asm_text.lines().collect();
    let vram_re = Regex::new(r"/\*\s*([0-9A-Fa-f]+)\s+([0-9A-Fa-f]{8})\s+[0-9A-Fa-f]{8}\s*\*/").unwrap();
    let jr_re = Regex::new(r"\bjr\s+\$(\w+)").unwrap();
    let sltiu_re = Regex::new(r"\bsltiu\s+\$\w+,\s*\$\w+,\s*(0x[0-9A-Fa-f]+|\d+)").unwrap();
    let addr_plus_re = Regex::new(r"([0-9A-Fa-f]{8})\s*(?:\+\s*(0x[0-9A-Fa-f]+|\d+))?$").unwrap();
    let branch_re = Regex::new(
        r"^\s*(?:/\*.*?\*/\s*)?(b\w*)\s+(?:[^,]+,\s*)*([A-Za-z_]\w*?_([0-9A-Fa-f]{8}))\s*$",
    )
    .unwrap();
    let comment_re = Regex::new(r"/\*.*?\*/").unwrap();
    let local_label_re = Regex::new(r"^\.L([0-9A-Fa-f]{8}):$").unwrap();

    let mut vrams: Vec<Option<u32>> = Vec::with_capacity(lines.len());
    let mut rom_delta: Option<i64> = None;
    for l in &lines {
        if let Some(cap) = vram_re.captures(l) {
            let rom_off = i64::from_str_radix(&cap[1], 16).ok();
            let vram = u32::from_str_radix(&cap[2], 16).ok();
            if rom_delta.is_none() {
                if let (Some(r), Some(v)) = (rom_off, vram) {
                    rom_delta = Some(r - (v as i64));
                }
            }
            vrams.push(vram);
        } else {
            vrams.push(None);
        }
    }
    let known: Vec<u32> = vrams.iter().flatten().copied().collect();
    let lo = known.iter().copied().min().unwrap_or(0);
    let hi = known.iter().copied().max().unwrap_or(0);

    let mut renames: HashMap<String, String> = HashMap::new();
    let mut wanted: Vec<String> = Vec::new();
    let mut wanted_set: HashSet<String> = HashSet::new();
    let mut case_count: HashMap<String, usize> = HashMap::new();

    for (i, line) in lines.iter().enumerate() {
        let Some(jr) = jr_re.captures(line) else { continue };
        let reg = &jr[1];
        if reg == "ra" {
            continue;
        }
        let lw_pat = format!(r"\blw\s+\${},\s*%lo\(([^)]+)\)", regex::escape(reg));
        let Ok(lw_re) = Regex::new(&lw_pat) else { continue };
        let start_k = i.saturating_sub(12);
        for k in (start_k..i).rev() {
            if let Some(lw) = lw_re.captures(lines[k]) {
                let sym = lw[1].trim().to_string();
                let is_jtbl_name = sym.starts_with("jtbl")
                    || sym.starts_with("jpt_")
                    || sym.starts_with("lbl_")
                    || sym.starts_with("jumptable_");
                let nm = if is_jtbl_name && !sym.contains(' ') {
                    if wanted_set.insert(sym.clone()) {
                        wanted.push(sym.clone());
                    }
                    Some(sym)
                } else if let Some(ac) = addr_plus_re.captures(&sym) {
                    let base = u32::from_str_radix(&ac[1], 16).unwrap_or(0);
                    let add = ac.get(2).map(|m| parse_u32_lit(m.as_str())).unwrap_or(0);
                    let nn = format!("jtbl_{:08X}", base.wrapping_add(add));
                    renames.insert(sym, nn.clone());
                    if wanted_set.insert(nn.clone()) {
                        wanted.push(nn.clone());
                    }
                    Some(nn)
                } else {
                    None
                };
                if let Some(nm) = nm {
                    let q_start = k.saturating_sub(12);
                    for q in (q_start..k).rev() {
                        if let Some(c) = sltiu_re.captures(lines[q]) {
                            case_count.insert(nm, parse_u32_lit(&c[1]) as usize);
                            break;
                        }
                    }
                }
                break;
            }
        }
    }

    let tables = data_tables(project_dir);
    let rom = rom_bytes(project_dir);
    let mut labels_needed: HashSet<u32> = HashSet::new();
    let mut rodata: Vec<String> = Vec::new();
    let in_fn = |w: u32| w >= lo && w <= hi.wrapping_add(4) && (w & 3) == 0;

    for name in &wanted {
        let mut words: Vec<Option<u32>> = tables
            .get(name)
            .map(|t| t.words.clone())
            .unwrap_or_default();

        if words.is_empty() {
            if let (Some(rom_buf), Some(delta)) = (&rom, rom_delta) {
                if name.len() >= 8 {
                    if let Ok(addr) = u32::from_str_radix(&name[name.len() - 8..], 16) {
                        let off = (addr as i64) + delta;
                        if off >= 0 {
                            let off = off as usize;
                            for i in 0..256 {
                                if off + i * 4 + 4 <= rom_buf.len() {
                                    words.push(Some(be32(rom_buf, off + i * 4)));
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut entries: Vec<u32> = Vec::new();
        for w in &words {
            match w {
                Some(v) if in_fn(*v) => entries.push(*v),
                _ => break,
            }
        }
        let need = case_count.get(name).copied().unwrap_or(0);
        if need > 0 && entries.len() > need {
            entries.truncate(need);
        }
        if entries.is_empty() {
            continue;
        }
        rodata.push(format!("glabel {}", name));
        for w in entries {
            labels_needed.insert(w);
            rodata.push(format!(".word .L{:08X}", w));
        }
        rodata.push(String::new());
    }

    let mut branch_fix: HashMap<String, String> = HashMap::new();
    for l in &lines {
        if let Some(cap) = branch_re.captures(l) {
            if &cap[1] == "break" {
                continue;
            }
            if let Ok(a) = u32::from_str_radix(&cap[3], 16) {
                if a >= lo && a <= hi && (a & 3) == 0 {
                    branch_fix.insert(cap[2].to_string(), format!(".L{:08X}", a));
                    labels_needed.insert(a);
                }
            }
        }
    }

    let mut have: HashSet<u32> = HashSet::new();
    for l in &lines {
        if let Some(cap) = local_label_re.captures(l.trim()) {
            if let Ok(v) = u32::from_str_radix(&cap[1], 16) {
                have.insert(v);
            }
        }
    }

    let mut body: Vec<String> = Vec::new();
    for (i, raw_line) in lines.iter().enumerate() {
        if let Some(v) = vrams[i] {
            if labels_needed.contains(&v) && !have.contains(&v) {
                body.push(format!(".L{:08X}:", v));
                have.insert(v);
            }
        }
        let t = raw_line.trim();
        if t.is_empty()
            || t.starts_with("nonmatching")
            || t.starts_with("endlabel")
            || t.starts_with(".size")
            || t.starts_with(".end")
        {
            continue;
        }
        if t.starts_with("glabel") || t.starts_with("jlabel") || t.starts_with("dlabel") {
            let fixed = t
                .replacen("jlabel", "glabel", 1)
                .replacen("dlabel", "glabel", 1);
            body.push(fixed);
            continue;
        }
        let mut l = comment_re.replace_all(raw_line, "").trim_end().to_string();
        for (old, nn) in &renames {
            l = l.replace(&format!("({})", old), &format!("({})", nn));
        }
        if !branch_fix.is_empty() {
            for (old, nn) in &branch_fix {
                if l.ends_with(old.as_str()) {
                    let prefix_len = l.len() - old.len();
                    l.replace_range(prefix_len.., nn);
                }
            }
        }
        body.push(l);
    }

    let mut out = vec![
        ".set noat".to_string(),
        ".set noreorder".to_string(),
        ".section .text, \"ax\"".to_string(),
        String::new(),
    ];
    out.extend(body);
    out.push(String::new());
    if !rodata.is_empty() {
        out.push(".section .rodata".to_string());
        out.push(String::new());
        out.extend(rodata);
    }
    out.join("\n")
}

fn parse_u32_lit(s: &str) -> u32 {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).unwrap_or(0)
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}
