//! A file of code has at most 500 lines, a test file 800.

use std::path::Path;

const SKIP: [&str; 7] = [
    ".git",
    ".next",
    "demo-out",
    "dist",
    "node_modules",
    "out",
    "target",
];
const CODE: [&str; 6] = ["rs", "ts", "tsx", "js", "mjs", "sh"];

pub fn check(root: &Path) -> Result<(), String> {
    let mut long = Vec::new();
    walk(root, root, &mut long).map_err(|e| format!("length: {e}"))?;
    long.sort();
    long.is_empty().then_some(()).ok_or_else(|| long.join("\n"))
}

fn walk(root: &Path, dir: &Path, long: &mut Vec<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_dir() {
            if !SKIP.contains(&name.as_str()) {
                walk(root, &path, long)?;
            }
            continue;
        }
        let code = path
            .extension()
            .is_some_and(|e| CODE.iter().any(|c| e == *c));
        // Declarations are generated.
        if !code || name.ends_with(".d.ts") {
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let test = relative.components().any(|c| c.as_os_str() == "tests")
            || name == "tests.rs"
            || name.ends_with(".test.ts");
        let limit = if test { 800 } else { 500 };
        let lines = std::fs::read_to_string(&path)?.lines().count();
        if lines > limit {
            long.push(format!(
                "{}: {lines} lines, at most {limit}",
                relative.display()
            ));
        }
    }
    Ok(())
}
