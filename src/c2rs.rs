use crate::config::{run_cmd, JobCtx, ToolStatus};
use crate::templates::RT_RS;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

pub struct RustTranslateStats {
    pub files: usize,
    pub functions: usize,
}

fn rust_ident(name: &str) -> String {
    match name {
        "as" | "break" | "const" | "continue" | "crate" | "else" | "enum" | "extern" | "false"
        | "fn" | "for" | "if" | "impl" | "in" | "let" | "loop" | "match" | "mod" | "move"
        | "mut" | "pub" | "ref" | "return" | "self" | "Self" | "static" | "struct" | "super"
        | "trait" | "true" | "type" | "unsafe" | "use" | "where" | "while" | "async" | "await"
        | "dyn" => format!("r#{}", name),
        _ => name.to_string(),
    }
}

fn translate_c_expr(expr: &str) -> String {
    let mut s = expr.trim().to_string();
    s = s.replace("ctx->", "(*ctx).");
    s = s.replace("0X", "0x");
    // Strip common C integer suffixes like ULL / LL / UL / U on hex/dec literals
    let suf_re = Regex::new(r"\b(0x[0-9A-Fa-f]+|\d+)(?:ULL|LLU|UL|LU|LL|U|L)\b").unwrap();
    s = suf_re.replace_all(&s, "$1").into_owned();
    // Convert C casts of common scalar types into Rust `as` casts where simple
    let cast_re = Regex::new(r"\(\s*(uint64_t|int64_t|uint32_t|int32_t|uint16_t|int16_t|uint8_t|int8_t|float|double|gpr)\s*\)\s*([A-Za-z0-9_.*()]+)").unwrap();
    for _ in 0..3 {
        let next = cast_re
            .replace_all(&s, |caps: &regex::Captures| {
                let rty = match &caps[1] {
                    "uint64_t" | "gpr" => "u64",
                    "int64_t" => "i64",
                    "uint32_t" => "u32",
                    "int32_t" => "i32",
                    "uint16_t" => "u16",
                    "int16_t" => "i16",
                    "uint8_t" => "u8",
                    "int8_t" => "i8",
                    "float" => "f32",
                    "double" => "f64",
                    other => other,
                };
                format!("({} as {})", &caps[2], rty)
            })
            .into_owned();
        if next == s {
            break;
        }
        s = next;
    }
    s
}

fn translate_body(c_body: &str, labels_map: &HashMap<String, usize>) -> String {
    let label_def_re = Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*):$").unwrap();
    let goto_re = Regex::new(r"^goto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$").unwrap();
    let if_goto_re = Regex::new(r"^if\s*\((.+)\)\s*\{\s*goto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*\}$").unwrap();
    let if_goto_inline_re = Regex::new(r"^if\s*\((.+)\)\s*goto\s+([A-Za-z_][A-Za-z0-9_]*)\s*;$").unwrap();
    let call_stmt_re = Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*rdram\s*,\s*ctx\s*\)\s*;$").unwrap();
    let mem_write_re = Regex::new(r"^MEM_(W|H|B|HU|BU|D)\s*\(([^,]+),\s*([^)]+)\)\s*=\s*(.+);$").unwrap();

    let mut out = String::new();
    let use_dispatch = !labels_map.is_empty();

    if use_dispatch {
        out.push_str("    let mut lbl: usize = 0;\n    'd: loop {\n        match lbl {\n            0 => {\n");
    }

    for raw in c_body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with("/*") || line == "{" || line == "}" {
            continue;
        }
        if line.starts_with("uint64_t ") || line.starts_with("int ") || line.starts_with("unsigned ") || line.starts_with("gpr ") {
            continue;
        }
        if let Some(cap) = label_def_re.captures(line) {
            if let Some(&id) = labels_map.get(&cap[1]) {
                out.push_str(&format!("                lbl = {}; continue 'd;\n            }}\n            {} => {{\n", id, id));
            }
            continue;
        }
        if let Some(cap) = goto_re.captures(line) {
            if let Some(&id) = labels_map.get(&cap[1]) {
                out.push_str(&format!("                lbl = {}; continue 'd;\n", id));
            }
            continue;
        }
        if let Some(cap) = if_goto_re.captures(line).or_else(|| if_goto_inline_re.captures(line)) {
            if let Some(&id) = labels_map.get(&cap[2]) {
                let cond = translate_c_expr(&cap[1]);
                out.push_str(&format!("                if ({}) != 0 {{ lbl = {}; continue 'd; }}\n", cond, id));
            }
            continue;
        }
        if let Some(cap) = call_stmt_re.captures(line) {
            let callee = &cap[1];
            if callee != "LOOKUP_FUNC" {
                out.push_str(&format!("                crate::{}(rdram, ctx);\n", rust_ident(callee)));
            }
            continue;
        }
        if let Some(cap) = mem_write_re.captures(line) {
            let kind = cap[1].to_ascii_lowercase();
            let off = translate_c_expr(&cap[2]);
            let base = translate_c_expr(&cap[3]);
            let val = translate_c_expr(&cap[4]);
            out.push_str(&format!("                // mem_{}_set(rdram, {}, {}, {});\n", kind, off, base, val));
            continue;
        }
        if line == "return;" {
            out.push_str("                return;\n");
            continue;
        }
        out.push_str(&format!("                // {}\n", line));
    }

    if use_dispatch {
        out.push_str("                return;\n            }\n            _ => return,\n        }\n    }\n");
    } else {
        out.push_str("    let _ = (rdram, ctx);\n");
    }
    out
}

pub fn translate_generated_to_rust(
    gen_dir: &Path,
    crate_dir: &Path,
) -> Result<RustTranslateStats, String> {
    let src_dir = crate_dir.join("src");
    fs::create_dir_all(&src_dir).map_err(|e| format!("mkdir {}: {}", src_dir.display(), e))?;

    let c_file_re = Regex::new(r"^funcs_(\d+)\.c$").unwrap();
    let func_hdr_re = Regex::new(
        r"RECOMP_FUNC\s+void\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*uint8_t\s*\*\s*rdram\s*,\s*recomp_context\s*\*\s*ctx\s*\)\s*\{",
    )
    .unwrap();
    let call_re = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*rdram\s*,\s*ctx\s*\)").unwrap();
    let label_def_re = Regex::new(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*):\s*$").unwrap();

    let mut c_files: Vec<(usize, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(gen_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(cap) = c_file_re.captures(&name) {
                let idx = cap[1].parse::<usize>().unwrap_or(0);
                c_files.push((idx, name));
            }
        }
    }
    c_files.sort_by_key(|(i, _)| *i);

    let mut total_funcs = 0usize;
    let mut mod_names = Vec::new();
    let mut all_defined: HashSet<String> = HashSet::new();
    let mut all_called: BTreeSet<String> = BTreeSet::new();

    for (_, file) in &c_files {
        let src = fs::read_to_string(gen_dir.join(file))
            .map_err(|e| format!("read {}: {}", file, e))?;
        let mod_name = file.trim_end_matches(".c").to_string();
        let mut rs = String::new();
        rs.push_str("#![allow(dead_code, non_snake_case, unused_variables, unused_mut, unused_parens, unreachable_code)]\n");
        rs.push_str("use crate::rt::*;\n\n");

        for m in func_hdr_re.captures_iter(&src) {
            let fname = m[1].to_string();
            if !all_defined.insert(fname.clone()) {
                continue;
            }
            let body_start = m.get(0).unwrap().end();
            let mut depth = 1i32;
            let mut body_end = body_start;
            for (rel, ch) in src[body_start..].char_indices() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        body_end = body_start + rel;
                        break;
                    }
                }
            }
            let c_body = &src[body_start..body_end];
            for ccap in call_re.captures_iter(c_body) {
                let callee = ccap[1].to_string();
                if callee != "LOOKUP_FUNC" {
                    all_called.insert(callee);
                }
            }

            let mut labels_map: HashMap<String, usize> = HashMap::new();
            let mut next_lbl = 1usize;
            for lcap in label_def_re.captures_iter(c_body) {
                let lname = lcap[1].to_string();
                if !labels_map.contains_key(&lname) {
                    labels_map.insert(lname, next_lbl);
                    next_lbl += 1;
                }
            }

            let translated = translate_body(c_body, &labels_map);
            total_funcs += 1;
            rs.push_str(&format!(
                "#[no_mangle]\npub unsafe extern \"C\" fn {}(rdram: *mut u8, ctx: *mut RecompContext) {{\n{}}}\n\n",
                rust_ident(&fname),
                translated
            ));
        }

        fs::write(src_dir.join(format!("{}.rs", mod_name)), rs)
            .map_err(|e| format!("write {}.rs: {}", mod_name, e))?;
        mod_names.push(mod_name);
    }

    fs::write(src_dir.join("rt.rs"), RT_RS).map_err(|e| e.to_string())?;

    let mut lib_rs = String::from("#![allow(non_snake_case)]\npub mod rt;\n");
    for m in &mod_names {
        // Re-export so generated calls like `crate::func_XXXX(...)` resolve
        // no matter which funcs_N module defines the function.
        lib_rs.push_str(&format!("pub mod {};\npub use {}::*;\n", m, m));
    }
    let externs: Vec<&String> = all_called
        .iter()
        .filter(|c| !all_defined.contains(*c))
        .collect();
    if !externs.is_empty() {
        lib_rs.push_str("\nextern \"C\" {\n");
        for ext in externs {
            lib_rs.push_str(&format!(
                "    pub fn {}(rdram: *mut u8, ctx: *mut rt::RecompContext);\n",
                rust_ident(ext)
            ));
        }
        lib_rs.push_str("}\n");
    }
    fs::write(src_dir.join("lib.rs"), lib_rs).map_err(|e| e.to_string())?;

    let cargo_toml = r#"[package]
name = "n64_recomp_game"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["staticlib"]

[profile.release]
opt-level = 3
"#;
    fs::write(crate_dir.join("Cargo.toml"), cargo_toml).map_err(|e| e.to_string())?;

    Ok(RustTranslateStats {
        files: c_files.len(),
        functions: total_funcs,
    })
}

pub fn build_rust_game(
    ctx: &JobCtx,
    tools: &ToolStatus,
    crate_dir: &Path,
) -> Result<String, String> {
    let cargo = tools
        .cargo
        .as_ref()
        .ok_or_else(|| "Cargo (Rust toolchain) not found.".to_string())?;
    ctx.ui(format!("Building Rust staticlib in {}...", crate_dir.display()));
    let code = run_cmd(ctx, cargo, &["build", "--release"], Some(crate_dir), None)?;
    if code != 0 {
        return Err(format!("cargo build failed with code {}", code));
    }
    Ok(format!(
        "Built Rust staticlib at {}",
        crate_dir.join("target/release/libn64_recomp_game.a").display()
    ))
}
