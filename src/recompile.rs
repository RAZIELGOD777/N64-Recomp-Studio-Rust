use crate::config::{run_cmd_capture, JobCtx};
use regex::Regex;
use std::{collections::HashSet, fs, path::Path};
use toml_edit::{value, Array, DocumentMut, Item, Table};

fn failed_function(log: &str) -> Option<String> {
    let re = Regex::new(r"(?m)^[ \t]*(?:Error (?:in )?recompiling|Failed to recompile(?: function)?|Error in function)\s+(func_[0-9a-fA-F]{8})\b").unwrap();
    re.captures(log).map(|c| c[1].to_owned())
}

fn read_config(path: &Path) -> Result<DocumentMut, String> {
    let mut doc = fs::read_to_string(path)
        .map_err(|e| e.to_string())?
        .parse::<DocumentMut>()
        .map_err(|e| e.to_string())?;
    if !doc.get("input").is_some_and(Item::is_table) {
        return Err("Missing [input] table".into());
    }
    let input = &mut doc["input"];
    if input
        .get("symbols_file_path")
        .and_then(Item::as_str)
        .is_some()
        && input.get("symbols_file_path").and_then(Item::as_str)
            == input
                .get("relocatable_sections_path")
                .and_then(Item::as_str)
    {
        input
            .as_table_mut()
            .unwrap()
            .remove("relocatable_sections_path");
    }
    // Older builds interpreted "Function count" as a failed symbol.
    let stale_count = doc
        .get("patches")
        .and_then(|p| p.get("stubs"))
        .and_then(Item::as_array)
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("count")))
        && doc["input"]
            .get("symbols_file_path")
            .and_then(Item::as_str)
            .and_then(|s| fs::read_to_string(path.parent()?.join(s)).ok())
            .is_some_and(|text| !text.contains("count"));
    if let Some(arr) = doc
        .get_mut("patches")
        .and_then(|p| p.get_mut("stubs"))
        .and_then(Item::as_array_mut)
    {
        let mut seen = HashSet::new();
        arr.retain(|v| {
            v.as_str()
                .is_none_or(|s| (!stale_count || s != "count") && seen.insert(s.to_owned()))
        });
    }
    Ok(doc)
}

fn add_stub(doc: &mut DocumentMut, name: &str) -> bool {
    if !doc.contains_key("patches") {
        doc["patches"] = Item::Table(Table::new());
    }
    let Some(p) = doc["patches"].as_table_mut() else {
        return false;
    };
    if !p.contains_key("stubs") {
        p["stubs"] = value(Array::new());
    }
    let Some(a) = p["stubs"].as_array_mut() else {
        return false;
    };
    if a.iter().any(|v| v.as_str() == Some(name)) {
        return false;
    }
    a.push(name);
    true
}

fn publish(stage: &Path, dest: &Path, backup: &Path) -> std::io::Result<()> {
    let old = dest.exists();
    if old {
        fs::rename(dest, backup)?;
    }
    if let Err(e) = fs::rename(stage, dest) {
        if old {
            fs::rename(backup, dest)?;
        }
        return Err(e);
    }
    Ok(())
}

pub fn run(ctx: &JobCtx, tool: &Path, project: &Path) -> Result<String, String> {
    let io = |e: std::io::Error| e.to_string();
    let root = crate::plat::real(project).map_err(io)?;
    let config = root.join("config");
    let dest = root.join("generated/RecompiledFuncs_Studio");
    let mut doc = read_config(&config.join("recomp.toml"))?;
    let mut discovery = read_config(&config.join("recomp.discovery.toml"))
        .ok()
        .filter(|d| {
            let rom = |c: &DocumentMut| c["input"].get("rom_file_path")?.as_str().map(String::from);
            rom(d).is_some() && rom(d) == rom(&doc)
        });
    let mut source = "recomp.toml";
    for attempt in 1..=8 {
        if ctx.is_cancelled() {
            return Err("Cancelled".into());
        }
        let temp = tempfile::Builder::new()
            .prefix(".n64rs-")
            .tempdir_in(&root)
            .map_err(io)?;
        let stage = temp.path().join("output");
        fs::create_dir(&stage).map_err(io)?;
        doc["input"]["output_func_path"] = value(stage.to_string_lossy().as_ref());
        let cfg = tempfile::Builder::new()
            .suffix(".toml")
            .tempfile_in(&config)
            .map_err(io)?;
        fs::write(cfg.path(), doc.to_string()).map_err(io)?;
        ctx.ui(format!(
            "Running N64Recomp with {source} (attempt {attempt}/8)"
        ));
        let (code, out, err) =
            run_cmd_capture(tool, &[&cfg.path().to_string_lossy()], Some(&config), None)?;
        if ctx.is_cancelled() {
            return Err("Cancelled".into());
        }
        for line in err.lines().chain(out.lines()).take(100) {
            ctx.stdout(line);
        }
        if code == 0 {
            let count = fs::read_dir(&stage)
                .map_err(io)?
                .flatten()
                .filter(|f| {
                    let name = f.file_name();
                    let s = name.to_string_lossy();
                    s.ends_with(".c") && f.metadata().is_ok_and(|m| m.len() > 0)
                })
                .count();
            if count == 0
                || !stage.join("funcs.h").is_file()
                || !stage.join("recomp_overlays.inl").is_file()
            {
                return Err("N64Recomp produced incomplete output. Previous output kept.".into());
            }
            doc["input"]["output_func_path"] = value("../generated/RecompiledFuncs_Studio");
            fs::write(stage.join("recomp.used.toml"), doc.to_string()).map_err(io)?;
            let previous = temp.path().join("previous");
            if let Err(e) = publish(&stage, &dest, &previous) {
                if previous.exists() {
                    let kept = temp.keep();
                    return Err(format!(
                        "Publish failed ({e}). Recovery files kept in {}",
                        kept.display()
                    ));
                }
                return Err(e.to_string());
            }
            let stubs = doc
                .get("patches")
                .and_then(|p| p.get("stubs"))
                .and_then(Item::as_array)
                .map_or(0, Array::len);
            return Ok(format!(
                "Generated {count} C files using {source} with {stubs} stubbed functions."
            ));
        }
        let log = format!("{err}\n{out}");
        let reason = log
            .lines()
            .find(|l| l.contains("Error") || l.contains("Unhandled"))
            .or_else(|| log.lines().next())
            .unwrap_or("unknown error");
        if attempt < 8 {
            if let Some(other) = discovery.take() {
                ctx.ui(format!(
                    "{reason}. Trying the project's discovery configuration."
                ));
                doc = other;
                source = "recomp.discovery.toml";
                continue;
            }
            if let Some(name) = failed_function(&log) {
                if add_stub(&mut doc, &name) {
                    ctx.ui(format!("Warning: trying a temporary stub for {name}. Its game logic will be skipped."));
                    continue;
                }
            }
        }
        return Err(format!(
            "N64Recomp failed ({code}): {reason}. Previous output kept."
        ));
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostics() {
        assert_eq!(failed_function("Function count: 2750"), None);
        assert_eq!(
            failed_function(
                "Function count: 2750\nError in recompiling func_8002DE10, clearing output file"
            )
            .as_deref(),
            Some("func_8002DE10")
        );
    }
    #[test]
    fn retry_once() {
        let mut d = DocumentMut::new();
        assert!(add_stub(&mut d, "func_8002DE10"));
        assert!(!add_stub(&mut d, "func_8002DE10"));
    }
    #[test]
    fn legacy_config_is_cleaned_in_memory_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("recomp.toml");
        let config = r#"[input]
symbols_file_path="symbols"
relocatable_sections_path="symbols"
[patches]
stubs=["count","count","func_8002DE10","func_8002DE10"]
"#;
        fs::write(&file, config).unwrap();
        fs::write(dir.path().join("symbols"), "func_8002DE10").unwrap();
        let doc = read_config(&file).unwrap();
        assert_eq!(doc["patches"]["stubs"].as_array().unwrap().len(), 1);
        assert!(doc["input"].get("relocatable_sections_path").is_none());
        assert_eq!(fs::read_to_string(&file).unwrap(), config);
    }
    #[test]
    fn rollback() {
        let t = tempfile::tempdir().unwrap();
        let dest = t.path().join("old");
        fs::create_dir(&dest).unwrap();
        assert!(publish(&t.path().join("missing"), &dest, &t.path().join("backup")).is_err());
        assert!(dest.is_dir());
    }
}
