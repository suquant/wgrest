//! The page as a table of gzipped files, for the binary. `crates/web/build.rs` includes this file,
//! so it uses nothing but `std` and the program `gzip`.
//!
//! The table is `FILES: &[(&str, &[u8])]`, path to gzip bytes, and `PUBLIC_JSON`, the page's own
//! list of the files a stranger may load.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PLACEHOLDER: &[u8] = b"<!doctype html><title>.</title><p>The page is not built.</p>\n";

/// `gzip -9 -n`: no name and no time in it, so two builds are equal.
pub fn gzip(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut child = Command::new("gzip")
        .args(["-9", "-n", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let bytes = bytes.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&bytes));
    let output = child.wait_with_output()?;
    writer.join().map_err(|_| io::ErrorKind::Other)??;
    if !output.status.success() {
        return Err(io::Error::other("gzip failed"));
    }
    Ok(output.stdout)
}

/// Every file below `dir`, sorted; none if it is not there.
pub fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut open = vec![dir.to_path_buf()];
    while let Some(next) = open.pop() {
        if !next.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(next)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                open.push(entry.path());
            } else {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Writes `assets.rs` and the gzipped files into `out`.
pub fn write(page: &Path, out: &Path) -> io::Result<()> {
    std::fs::create_dir_all(out)?;
    let mut pages = Vec::new();
    for path in files(page)? {
        let name = path.strip_prefix(page).map_err(io::Error::other)?;
        let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?.to_owned();
        pages.push((name, std::fs::read(path)?));
    }
    if pages.is_empty() {
        pages.push(("index.html".to_owned(), PLACEHOLDER.to_vec()));
    }
    let public = pages.iter().find(|(name, _)| name == "public.json");
    let public = public.map_or("[]".into(), |(_, bytes)| String::from_utf8_lossy(bytes));
    let mut table = format!("pub static PUBLIC_JSON: &str = {public:?};\n");
    table.push_str("pub static FILES: &[(&str, &[u8])] = &[\n");
    for (number, (name, bytes)) in pages.iter().enumerate() {
        let packed = out.join(format!("{number}.gz"));
        std::fs::write(&packed, gzip(bytes)?)?;
        table.push_str(&format!("    ({name:?}, include_bytes!({packed:?})),\n"));
    }
    table.push_str("];\n");
    std::fs::write(out.join("assets.rs"), table)
}
