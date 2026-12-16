use crate::decomp_hints::CodeSegment;
use crate::project::be32;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct SigReloc {
    pub kind: u8, // 4 = .targ26, 5 = .hi16, 6 = .lo16
    pub offset: usize,
}

#[derive(Debug, Clone)]
pub struct Signature {
    pub name: String,
    pub size: usize,
    pub crc_a: u32,
    pub crc_b: u32,
    pub relocs: Vec<SigReloc>,
}

#[derive(Debug, Clone)]
pub struct SigDatabase {
    pub all: Vec<Signature>,
    pub by_size: HashMap<usize, Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct FuncSpan {
    pub name: String,
    pub rom: usize,
    pub vram: u32,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MainSegment {
    pub rom: usize,
    pub rom_end: usize,
    pub vram: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayModule {
    pub name: String,
    pub rom: usize,
    pub rom_end: usize,
    pub text_end: usize,
    pub vram: u32,
    pub source: String,
    pub tlb: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RspUcode {
    pub rom: usize,
    pub size: usize,
    pub data_rom: usize,
    pub data_size: usize,
    pub kind: String,
    pub crc: u32,
}

#[derive(Debug, Clone)]
pub struct SeenLoad {
    pub rom: usize,
    pub size: usize,
    pub vram: u32,
}

pub fn crc32_slice(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

pub fn load_signatures(file: &Path) -> Result<SigDatabase, String> {
    let txt = fs::read_to_string(file)
        .map_err(|e| format!("Failed to read signature file {}: {}", file.display(), e))?;
    let mut all: Vec<Signature> = Vec::new();
    for raw in txt.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        if parts[0].starts_with('.') {
            let kind = match parts[0] {
                ".targ26" => 4,
                ".hi16" => 5,
                ".lo16" => 6,
                _ => continue,
            };
            if let Some(cur) = all.last_mut() {
                for o in parts.iter().skip(2) {
                    if let Ok(off) = o.parse::<usize>() {
                        cur.relocs.push(SigReloc { kind, offset: off });
                    }
                }
            }
            continue;
        }
        if parts.len() < 4 {
            continue;
        }
        let Ok(size) = parts[1].parse::<usize>() else {
            continue;
        };
        let Ok(crc_a) = parse_u32_any(parts[2]) else {
            continue;
        };
        let Ok(crc_b) = parse_u32_any(parts[3]) else {
            continue;
        };
        all.push(Signature {
            name: parts[0].to_string(),
            size,
            crc_a,
            crc_b,
            relocs: Vec::new(),
        });
    }
    for s in &mut all {
        s.relocs.sort_by_key(|r| r.offset);
    }
    let mut by_size: HashMap<usize, Vec<usize>> = HashMap::new();
    for (idx, s) in all.iter().enumerate() {
        if s.size < 8 {
            continue;
        }
        by_size.entry(s.size).or_default().push(idx);
    }
    Ok(SigDatabase { all, by_size })
}

fn parse_u32_any(s: &str) -> Result<u32, std::num::ParseIntError> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        s.parse::<u32>()
    }
}

fn test_sig(rom: &[u8], off: usize, sig: &Signature, scratch: &mut [u8]) -> bool {
    if off + sig.size > rom.len() || sig.size > scratch.len() {
        return false;
    }
    scratch[..sig.size].copy_from_slice(&rom[off..off + sig.size]);
    for r in &sig.relocs {
        let o = r.offset;
        if o + 4 > sig.size {
            continue;
        }
        if r.kind == 4 {
            scratch[o] &= 0xfc;
            scratch[o + 1] = 0;
            scratch[o + 2] = 0;
            scratch[o + 3] = 0;
        } else {
            scratch[o + 2] = 0;
            scratch[o + 3] = 0;
        }
    }
    if crc32_slice(&scratch[..sig.size.min(8)]) != sig.crc_a {
        return false;
    }
    crc32_slice(&scratch[..sig.size]) == sig.crc_b
}

fn test_head(rom: &[u8], off: usize, sig: &Signature, scratch: &mut [u8]) -> bool {
    let head_len = sig.size.min(8);
    if off + head_len > rom.len() {
        return false;
    }
    scratch[..head_len].copy_from_slice(&rom[off..off + head_len]);
    for r in &sig.relocs {
        let o = r.offset;
        if o + 4 > head_len {
            break;
        }
        if r.kind == 4 {
            scratch[o] &= 0xfc;
            scratch[o + 1] = 0;
            scratch[o + 2] = 0;
            scratch[o + 3] = 0;
        } else {
            scratch[o + 2] = 0;
            scratch[o + 3] = 0;
        }
    }
    crc32_slice(&scratch[..head_len]) == sig.crc_a
}

fn touches_hw(rom: &[u8], f: &FuncSpan) -> bool {
    let end = (f.rom + f.size).min(rom.len());
    let mut o = f.rom;
    while o + 4 <= end {
        let w = be32(rom, o);
        if (w >> 26) == 0x0f {
            let imm = w & 0xffff;
            if (0xa400..=0xa480).contains(&imm) || (0xb000..=0xbfff).contains(&imm) {
                return true;
            }
        }
        o += 4;
    }
    false
}

fn uses_cop0(rom: &[u8], f: &FuncSpan) -> bool {
    let end = (f.rom + f.size).min(rom.len());
    let mut o = f.rom;
    while o + 4 <= end {
        let w = be32(rom, o);
        if (w >> 26) == 0x10 {
            return true;
        }
        o += 4;
    }
    false
}

fn hw_consistent(rom: &[u8], f: &FuncSpan, name: &str) -> bool {
    let needs_hw = name.starts_with("__osSp")
        || name.starts_with("osSp")
        || name.starts_with("__osDp")
        || name.starts_with("osDp")
        || name.starts_with("__osPi")
        || name.starts_with("osPi")
        || name.starts_with("__osSi")
        || name.starts_with("osSi")
        || name.starts_with("__osAi")
        || name.starts_with("osAi")
        || name.starts_with("__osVi")
        || name.starts_with("osVi");
    if needs_hw && !touches_hw(rom, f) && f.size >= 0x30 {
        return false;
    }
    let needs_cop0 = name.contains("IntMask")
        || name.contains("DisableInt")
        || name.contains("RestoreInt")
        || name.contains("GetCount")
        || name.contains("SetCompare")
        || name.contains("MapTLB")
        || name.contains("UnmapTLB")
        || name.contains("InvalDCache")
        || name.contains("InvalICache")
        || name.contains("WritebackDCache");
    if needs_cop0 && !uses_cop0(rom, f) && !touches_hw(rom, f) && f.size <= 0x40 {
        return false;
    }
    true
}

pub fn identify_libultra(
    rom: &[u8],
    funcs: &[FuncSpan],
    sig_file: &Path,
) -> HashMap<usize, String> {
    let Ok(db) = load_signatures(sig_file) else {
        return HashMap::new();
    };
    let mut scratch = vec![0u8; 0x10000];
    let mut found: HashMap<usize, String> = HashMap::new();
    let mut sizes: Vec<usize> = db.by_size.keys().copied().collect();
    sizes.sort_by(|a, b| b.cmp(a));

    for (i, f) in funcs.iter().enumerate() {
        if f.size > 0xffff || f.size < 8 || f.rom + f.size > rom.len() {
            continue;
        }
        let mut hit: Option<&Signature> = None;
        if let Some(exact) = db.by_size.get(&f.size) {
            for &idx in exact {
                let s = &db.all[idx];
                if test_sig(rom, f.rom, s, &mut scratch) && hw_consistent(rom, f, &s.name) {
                    hit = Some(s);
                    break;
                }
            }
        }
        if hit.is_none() {
            for &sz in &sizes {
                if sz > f.size || sz + 0x10 < f.size {
                    continue;
                }
                if let Some(bucket) = db.by_size.get(&sz) {
                    for &idx in bucket {
                        let s = &db.all[idx];
                        if test_sig(rom, f.rom, s, &mut scratch) && hw_consistent(rom, f, &s.name) {
                            hit = Some(s);
                            break;
                        }
                    }
                }
                if hit.is_some() {
                    break;
                }
            }
        }
        if hit.is_none() && f.size > 0x50 {
            // Try head match for functions with minor compiler tail differences
            if let Some(exact) = db.by_size.get(&f.size) {
                let mut candidates: Vec<&Signature> = Vec::new();
                for &idx in exact {
                    let s = &db.all[idx];
                    if test_head(rom, f.rom, s, &mut scratch) && hw_consistent(rom, f, &s.name) {
                        candidates.push(s);
                    }
                }
                if candidates.len() == 1 {
                    hit = Some(candidates[0]);
                }
            }
        }
        if let Some(s) = hit {
            found.insert(i, s.name.clone());
        }
    }
    found
}

pub fn plausible_insn(w: u32) -> bool {
    if w == 0 {
        return true; // nop
    }
    let op = w >> 26;
    match op {
        0 => {
            let fn_code = w & 0x3f;
            let sa = (w >> 6) & 0x1f;
            match fn_code {
                0x00 | 0x02 | 0x03 | 0x38 | 0x3a | 0x3b | 0x3c | 0x3e | 0x3f => (w >> 21) & 0x1f == 0,
                0x04 | 0x06 | 0x07 | 0x14 | 0x16 | 0x17 | 0x20..=0x27 | 0x2a | 0x2b | 0x2c..=0x2f => sa == 0,
                0x08 => ((w >> 11) & 0x3ff) == 0, // jr
                0x09 => ((w >> 16) & 0x1f) == 0 && sa == 0, // jalr
                0x0c | 0x0d => true, // syscall / break
                0x10 | 0x12 => ((w >> 16) & 0x3ff) == 0 && sa == 0, // mfhi / mflo
                0x11 | 0x13 => ((w >> 6) & 0x7fff) == 0, // mthi / mtlo
                0x18..=0x1f => ((w >> 6) & 0x3ff) == 0, // mult / div
                0x30..=0x36 => true, // traps
                _ => false,
            }
        }
        1 => {
            let rt = (w >> 16) & 0x1f;
            matches!(rt, 0 | 1 | 2 | 3 | 0x10 | 0x11 | 0x12 | 0x13)
        }
        2 | 3 => true, // j / jal
        4..=7 | 0x14..=0x17 => true, // branches
        8..=0x0f => {
            if op == 0x0f {
                ((w >> 21) & 0x1f) == 0 // lui
            } else {
                true
            }
        }
        0x10 | 0x11 => true, // COP0 / COP1
        0x18..=0x1b => true, // daddi / ldl / ldr
        0x20..=0x26 | 0x28..=0x2b | 0x2e | 0x30 | 0x31 | 0x35 | 0x37 | 0x38 | 0x39 | 0x3d | 0x3f => true,
        _ => false,
    }
}

pub fn function_starts(rom: &[u8], start: usize, end: usize) -> Vec<usize> {
    let mut starts = Vec::new();
    let end = end.min(rom.len());
    let mut o = start;
    while o + 4 <= end {
        let w = be32(rom, o);
        // addiu sp, sp, -imm
        if (w & 0xffff_8000) == 0x27bd_8000 {
            starts.push(o);
        }
        o += 4;
    }
    starts
}

pub fn count_jr_ra(rom: &[u8], start: usize, end: usize) -> usize {
    let end = end.min(rom.len());
    let mut count = 0;
    let mut o = start;
    while o + 4 <= end {
        if be32(rom, o) == 0x03e0_0008 {
            count += 1;
        }
        o += 4;
    }
    count
}

pub fn text_end(rom: &[u8], start: usize, end: usize) -> usize {
    let end = end.min(rom.len());
    let mut last_ret = start;
    let mut o = start;
    while o + 4 <= end {
        let w = be32(rom, o);
        if w == 0x03e0_0008 {
            last_ret = (o + 8).min(end);
        }
        o += 4;
    }
    if last_ret > start { last_ret } else { end }
}

pub fn score_vram(rom: &[u8], start: usize, end: usize, vram: u32, starts: &HashSet<usize>) -> i32 {
    let end = end.min(rom.len());
    let mut score = 0i32;
    let mut o = start;
    while o + 4 <= end {
        let w = be32(rom, o);
        if (w >> 26) == 3 {
            // jal
            let target = (vram & 0xf000_0000) | ((w & 0x03ff_ffff) << 2);
            if target >= vram && (target - vram) as usize <= (end - start) {
                let target_rom = start + (target - vram) as usize;
                if starts.contains(&target_rom) {
                    score += 3;
                } else {
                    score += 1;
                }
            }
        }
        o += 4;
    }
    score
}

pub fn looks_like_code(rom: &[u8], s: usize, e: usize) -> bool {
    if e <= s || e > rom.len() || (e - s) < 0x40 {
        return false;
    }
    let total = (e - s) / 4;
    let mut ok = 0usize;
    let mut non_zero = 0usize;
    let mut jr_ra = 0usize;
    let mut o = s;
    while o + 4 <= e {
        let w = be32(rom, o);
        if w != 0 {
            non_zero += 1;
        }
        if plausible_insn(w) {
            ok += 1;
        }
        if w == 0x03e0_0008 {
            jr_ra += 1;
        }
        o += 4;
    }
    non_zero > total / 4 && ok * 100 >= total * 85 && jr_ra >= 1
}

pub fn find_overlays(
    rom: &[u8],
    main: &MainSegment,
    seen_loads: &[SeenLoad],
    decomp_segs: &[CodeSegment],
) -> Vec<OverlayModule> {
    let mut mods: Vec<OverlayModule> = Vec::new();

    // 1. Decomp hints segments (highest trust)
    for seg in decomp_segs {
        if seg.rom == main.rom {
            continue;
        }
        mods.push(OverlayModule {
            name: seg
                .name
                .clone()
                .unwrap_or_else(|| format!("ovl_{:06X}", seg.rom)),
            rom: seg.rom,
            rom_end: seg.rom_end,
            text_end: seg.text_end,
            vram: seg.vram,
            source: "decomp_hints".into(),
            tlb: (seg.vram & 0x8000_0000) == 0,
        });
    }

    // 2. Runtime-observed DMA loads
    for load in seen_loads {
        if load.rom < main.rom_end || load.rom + load.size > rom.len() {
            continue;
        }
        if !looks_like_code(rom, load.rom, load.rom + load.size) {
            continue;
        }
        if mods.iter().any(|m| m.rom == load.rom && m.vram == load.vram) {
            continue;
        }
        let te = text_end(rom, load.rom, load.rom + load.size);
        mods.push(OverlayModule {
            name: format!("ovl_{:06X}", load.rom),
            rom: load.rom,
            rom_end: load.rom + load.size,
            text_end: te,
            vram: load.vram,
            source: "runtime_load".into(),
            tlb: (load.vram & 0x8000_0000) == 0,
        });
    }

    // 3. Scan main segment for overlay tables: (vramStart, vramEnd, romStart, romEnd) or (romStart, romEnd, vramStart, vramEnd)
    let mut o = main.rom;
    let scan_end = main.rom_end.min(rom.len()).saturating_sub(16);
    while o <= scan_end {
        let w0 = be32(rom, o);
        let w1 = be32(rom, o + 4);
        let w2 = be32(rom, o + 8);
        let w3 = be32(rom, o + 12);

        // Pattern A: romStart, romEnd, vramStart, vramEnd
        let pat_a = w0 >= main.rom_end as u32
            && w1 > w0
            && (w1 as usize) <= rom.len()
            && (w1 - w0) >= 0x100
            && (w1 - w0) <= 0x40_0000
            && (w0 & 3) == 0
            && (w1 & 3) == 0
            && (w2 >= 0x8000_0000 && w2 < 0x8080_0000)
            && w3 > w2
            && (w3 - w2) >= (w1 - w0)
            && (w3 - w2) <= (w1 - w0) + 0x20_0000;

        // Pattern B: vramStart, vramEnd, romStart, romEnd
        let pat_b = (w0 >= 0x8000_0000 && w0 < 0x8080_0000)
            && w1 > w0
            && w2 >= main.rom_end as u32
            && w3 > w2
            && (w3 as usize) <= rom.len()
            && (w3 - w2) >= 0x100
            && (w3 - w2) <= 0x40_0000
            && (w2 & 3) == 0
            && (w3 & 3) == 0
            && (w1 - w0) >= (w3 - w2)
            && (w1 - w0) <= (w3 - w2) + 0x20_0000;

        if pat_a || pat_b {
            let (r_start, r_end, v_start) = if pat_a {
                (w0 as usize, w1 as usize, w2)
            } else {
                (w2 as usize, w3 as usize, w0)
            };
            if looks_like_code(rom, r_start, r_end)
                && !mods.iter().any(|m| m.rom == r_start && m.vram == v_start)
            {
                let te = text_end(rom, r_start, r_end);
                mods.push(OverlayModule {
                    name: format!("ovl_{:06X}", r_start),
                    rom: r_start,
                    rom_end: r_end,
                    text_end: te,
                    vram: v_start,
                    source: "table".into(),
                    tlb: false,
                });
            }
        }
        o += 4;
    }

    // Deduplicate and merge overlapping modules with same VRAM delta
    mods.sort_by_key(|m| (m.rom, m.vram));
    let mut merged: Vec<OverlayModule> = Vec::new();
    for m in mods {
        if let Some(last) = merged.last_mut() {
            let same_delta =
                last.vram.wrapping_sub(last.rom as u32) == m.vram.wrapping_sub(m.rom as u32);
            if same_delta && m.rom <= last.rom_end {
                last.rom_end = last.rom_end.max(m.rom_end);
                last.text_end = last.text_end.max(m.text_end);
                continue;
            }
        }
        merged.push(m);
    }
    merged
}

pub fn find_rsp_ucodes(rom: &[u8]) -> Vec<RspUcode> {
    let mut out = Vec::new();
    let markers: &[(&[u8], &str)] = &[
        (b"RSP Gfx ucode F3DEX2", "F3DEX2"),
        (b"RSP Gfx ucode F3DEX", "F3DEX"),
        (b"RSP Gfx ucode F3DZEX", "F3DZEX"),
        (b"RSP Gfx ucode S2DEX", "S2DEX"),
        (b"RSP Gfx ucode L3DEX", "L3DEX"),
        (b"RSP SW Version:", "Fast3D"),
        (b"RSP Audio ucode", "Audio"),
        (b"aspMain", "Audio"),
    ];
    for &(needle, kind) in markers {
        let mut pos = 0usize;
        while pos + needle.len() <= rom.len() {
            if let Some(rel) = rom[pos..].windows(needle.len()).position(|w| w == needle) {
                let hit = pos + rel;
                let data_rom = hit & !0xf;
                let data_size = 0x800usize.min(rom.len().saturating_sub(data_rom));
                let crc = crc32_slice(&rom[data_rom..data_rom + data_size]);
                out.push(RspUcode {
                    rom: data_rom.saturating_sub(0x1000),
                    size: 0x1000,
                    data_rom,
                    data_size,
                    kind: kind.to_string(),
                    crc,
                });
                pos = hit + needle.len();
            } else {
                break;
            }
        }
    }
    out
}

pub fn yaz0_decode(src: &[u8], off: usize) -> Option<Vec<u8>> {
    if off + 16 > src.len() || &src[off..off + 4] != b"Yaz0" {
        return None;
    }
    let out_len = be32(src, off + 4) as usize;
    if out_len == 0 || out_len > 0x200_0000 {
        return None;
    }
    let mut out = Vec::with_capacity(out_len);
    let mut ip = off + 16;
    let mut bits = 0u8;
    let mut mask = 0u8;
    while out.len() < out_len && ip < src.len() {
        if mask == 0 {
            bits = src[ip];
            ip += 1;
            mask = 0x80;
        }
        if (bits & mask) != 0 {
            if ip >= src.len() {
                break;
            }
            out.push(src[ip]);
            ip += 1;
        } else {
            if ip + 1 >= src.len() {
                break;
            }
            let b1 = src[ip] as usize;
            let b2 = src[ip + 1] as usize;
            ip += 2;
            let dist = (((b1 & 0x0f) << 8) | b2) + 1;
            let mut len = b1 >> 4;
            if len == 0 {
                if ip >= src.len() {
                    break;
                }
                len = src[ip] as usize + 0x12;
                ip += 1;
            } else {
                len += 2;
            }
            if dist > out.len() {
                return None;
            }
            for _ in 0..len {
                if out.len() >= out_len {
                    break;
                }
                let byte = out[out.len() - dist];
                out.push(byte);
            }
        }
        mask >>= 1;
    }
    if out.len() == out_len {
        Some(out)
    } else {
        None
    }
}

pub fn swd_expand(src: &[u8], mut pos: usize, limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut flags = 0u8;
    let mut bits = 0u8;
    while pos < src.len() && out.len() < limit {
        if bits == 0 {
            flags = src[pos];
            pos += 1;
            bits = 8;
        }
        if (flags & 0x80) != 0 {
            if pos >= src.len() {
                break;
            }
            out.push(src[pos]);
            pos += 1;
        } else {
            if pos + 1 >= src.len() {
                break;
            }
            let b0 = src[pos] as usize;
            let b1 = src[pos + 1] as usize;
            pos += 2;
            let len = (b0 >> 4) + 3;
            let dist = (((b0 & 0x0f) << 8) | b1) + 1;
            if dist > out.len() {
                break;
            }
            for _ in 0..len {
                if out.len() >= limit {
                    break;
                }
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
        flags <<= 1;
        bits -= 1;
    }
    if out.is_empty() { None } else { Some(out) }
}

const TINY_LIBULTRA: &[(&str, &[u32])] = &[
    ("osGetCount", &[0x40024800, 0x03e00008, 0x00000000]),
    ("__osSetCount", &[0x40844800, 0x03e00008, 0x00000000]),
    ("__osGetSR", &[0x40026000, 0x03e00008, 0x00000000]),
    ("__osSetSR", &[0x40846000, 0x00000000, 0x03e00008, 0x00000000]),
    ("__osSetSR", &[0x40846000, 0x03e00008, 0x00000000]),
    ("__osGetCompare", &[0x40025800, 0x03e00008, 0x00000000]),
    ("__osSetCompare", &[0x40845800, 0x03e00008, 0x00000000]),
    ("__osGetCause", &[0x40026800, 0x03e00008, 0x00000000]),
    ("__osGetConfig", &[0x40028000, 0x03e00008, 0x00000000]),
    ("__osSetConfig", &[0x40848000, 0x03e00008, 0x00000000]),
    ("__osSetWatchLo", &[0x40849000, 0x03e00008, 0x00000000]),
    ("__osGetFpcCsr", &[0x4442f800, 0x03e00008, 0x00000000]),
    ("__osSetFpcCsr", &[0x4442f800, 0x44c4f800, 0x03e00008, 0x00000000]),
];

fn tiny_reg_reader_name(addr: u32) -> Option<&'static str> {
    match addr {
        0xa4500004 => Some("osAiGetLength"),
        0xa450000c => Some("osAiGetStatus"),
        0xa4040010 => Some("__osSpGetStatus"),
        0xa410000c => Some("osDpGetStatus"),
        0xa4600010 => Some("osPiGetStatus"),
        0xa4800018 => Some("__osSiGetStatus"),
        0xa4400010 => Some("osViGetCurrentLine"),
        _ => None,
    }
}

pub fn identify_tiny_libultra(rom: &[u8], f: &FuncSpan) -> Option<&'static str> {
    if f.rom + f.size > rom.len() || f.size < 8 || f.size > 0x80 {
        return None;
    }
    // 1. Exact COP0/FPC tiny instruction sequences
    for &(name, pat) in TINY_LIBULTRA {
        let bytes = pat.len() * 4;
        if f.size >= bytes && f.size <= bytes + 8 {
            let mut ok = true;
            for (i, &w) in pat.iter().enumerate() {
                if be32(rom, f.rom + i * 4) != w {
                    ok = false;
                    break;
                }
            }
            if ok {
                // Only zeros may trail
                let mut o = bytes;
                while o + 4 <= f.size {
                    if be32(rom, f.rom + o) != 0 {
                        ok = false;
                        break;
                    }
                    o += 4;
                }
                if ok {
                    return Some(name);
                }
            }
        }
    }

    // 2. Tiny hardware register readers ("return *(u32*)REG;")
    let mut hi: Option<u32> = None;
    let mut lo: i32 = 0;
    let mut load_off: Option<i32> = None;
    let mut base: u32 = 2;
    let mut jr = false;
    let mut o = 0usize;
    while o + 4 <= f.size {
        let w = be32(rom, f.rom + o);
        let op = w >> 26;
        let rs = (w >> 21) & 31;
        let rt = (w >> 16) & 31;
        let imm = (w & 0xffff) as u16;
        if op == 0x0f && hi.is_none() {
            hi = Some((imm as u32) << 16);
            base = rt;
        } else if (op == 0x0d || op == 0x09) && hi.is_some() && rt == base && rs == base {
            lo = if op == 0x0d { imm as i32 } else { (imm as i16) as i32 };
        } else if op == 0x23 && rt == 2 && hi.is_some() && rs == base {
            load_off = Some((imm as i16) as i32);
        } else if w == 0x03e0_0008 {
            jr = true;
        } else if w != 0 {
            return None;
        }
        o += 4;
    }
    if let (Some(h), Some(loff)) = (hi, load_off) {
        if jr {
            let addr = h.wrapping_add((lo + loff) as u32);
            if let Some(name) = tiny_reg_reader_name(addr) {
                if name != "osDpGetStatus" && name != "osViGetCurrentLine" && (base != 2 || f.size > 0x14) {
                    return None;
                }
                return Some(name);
            }
        }
    }
    None
}
