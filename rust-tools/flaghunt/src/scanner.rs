use memmap2::MmapOptions;
use rayon::prelude::*;
use regex::bytes::Regex;
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use walkdir::WalkDir;

const CHUNK_OVERLAP: usize = 512;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MatchRecord {
    pub file: String,
    pub offset: usize,
    pub offset_hex: String,
    pub kind: String,
    pub matched: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub scan_regex: bool,
    pub scan_magic: bool,
    pub context_bytes: usize,
    pub chunk_size: usize,
    pub max_depth: Option<usize>,
}

#[derive(Debug, Default)]
pub struct ScanSummary {
    pub matches: Vec<MatchRecord>,
    pub bytes_scanned: u64,
    pub files_scanned: u64,
    pub errors: Vec<String>,
}

struct MagicSignature {
    name: &'static str,
    bytes: &'static [u8],
}

const MAGIC_SIGNATURES: &[MagicSignature] = &[
    MagicSignature {
        name: "PNG",
        bytes: b"\x89PNG\r\n\x1a\n",
    },
    MagicSignature {
        name: "ZIP",
        bytes: b"PK\x03\x04",
    },
    MagicSignature {
        name: "ELF",
        bytes: b"\x7fELF",
    },
    MagicSignature {
        name: "PDF",
        bytes: b"%PDF-",
    },
    MagicSignature {
        name: "GZIP",
        bytes: b"\x1f\x8b\x08",
    },
    MagicSignature {
        name: "JPEG",
        bytes: b"\xff\xd8\xff\xe0",
    },
    MagicSignature {
        name: "SQLite3",
        bytes: b"SQLite format 3\0",
    },
    MagicSignature {
        name: "7z",
        bytes: b"\x37\x7a\xbc\xaf\x27\x1c",
    },
];

pub fn format_printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push('.');
        }
    }
    out
}

pub fn format_hex_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{} B", bytes)
    }
}

pub fn format_match_line(rec: &MatchRecord) -> String {
    let tag = if rec.kind == "REGEX" {
        "[MATCH]".to_string()
    } else {
        format!("[{}]", rec.kind)
    };
    match &rec.context {
        Some(ctx) => format!(
            "{} {} @ {} -> {}  | ctx: \"{}\"",
            tag, rec.file, rec.offset_hex, rec.matched, ctx
        ),
        None => format!("{} {} @ {} -> {}", tag, rec.file, rec.offset_hex, rec.matched),
    }
}

fn scan_slice(
    data: &[u8],
    base_offset: usize,
    full_data: &[u8],
    display_path: &str,
    regex: Option<&Regex>,
    config: &ScanConfig,
) -> Vec<MatchRecord> {
    let mut found = Vec::new();

    if config.scan_regex {
        if let Some(re) = regex {
            for m in re.find_iter(data) {
                let abs_start = base_offset + m.start();
                let abs_end = base_offset + m.end();
                let context = if config.context_bytes > 0 {
                    let cs = abs_start.saturating_sub(config.context_bytes);
                    let ce = (abs_end + config.context_bytes).min(full_data.len());
                    Some(format_printable(&full_data[cs..ce]))
                } else {
                    None
                };
                found.push(MatchRecord {
                    file: display_path.to_string(),
                    offset: abs_start,
                    offset_hex: format!("0x{:08X}", abs_start),
                    kind: "REGEX".to_string(),
                    matched: format_printable(m.as_bytes()),
                    context,
                });
            }
        }
    }

    if config.scan_magic {
        for sig in MAGIC_SIGNATURES {
            let needle = sig.bytes;
            if data.len() < needle.len() {
                continue;
            }
            let mut pos = 0;
            while pos + needle.len() <= data.len() {
                if let Some(rel) = find_subslice(&data[pos..], needle) {
                    let local_idx = pos + rel;
                    let abs_start = base_offset + local_idx;
                    let preview_end = (abs_start + needle.len().max(12)).min(full_data.len());
                    let context = if config.context_bytes > 0 {
                        let cs = abs_start.saturating_sub(config.context_bytes);
                        let ce = (abs_start + needle.len() + config.context_bytes).min(full_data.len());
                        Some(format_printable(&full_data[cs..ce]))
                    } else {
                        None
                    };
                    found.push(MatchRecord {
                        file: display_path.to_string(),
                        offset: abs_start,
                        offset_hex: format!("0x{:08X}", abs_start),
                        kind: format!("MAGIC:{}", sig.name),
                        matched: format_hex_preview(&full_data[abs_start..preview_end]),
                        context,
                    });
                    pos = local_idx + needle.len();
                } else {
                    break;
                }
            }
        }
    }

    found
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn scan_bytes_parallel(
    data: &[u8],
    display_path: &str,
    regex: Option<&Regex>,
    config: &ScanConfig,
    parallel_chunks: bool,
) -> Vec<MatchRecord> {
    if !parallel_chunks || data.len() <= config.chunk_size || config.chunk_size == 0 {
        return scan_slice(data, 0, data, display_path, regex, config);
    }

    let step = config.chunk_size;
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < data.len() {
        let end = (start + step + CHUNK_OVERLAP).min(data.len());
        ranges.push((start, end));
        if start + step >= data.len() {
            break;
        }
        start += step;
    }

    let mut all: Vec<MatchRecord> = ranges
        .par_iter()
        .flat_map(|&(s, e)| scan_slice(&data[s..e], s, data, display_path, regex, config))
        .collect();

    all.sort_by(|a, b| a.offset.cmp(&b.offset).then_with(|| a.kind.cmp(&b.kind)));
    let mut seen = HashSet::new();
    all.retain(|rec| seen.insert((rec.offset, rec.kind.clone())));
    all
}

pub fn scan_single_file<F>(
    path: &Path,
    display_root: Option<&Path>,
    regex: Option<&Regex>,
    config: &ScanConfig,
    parallel_chunks: bool,
    on_match: &F,
) -> io::Result<(Vec<MatchRecord>, u64)>
where
    F: Fn(&MatchRecord) + Sync,
{
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Ok((Vec::new(), 0));
    }
    let len = meta.len();
    if len == 0 {
        return Ok((Vec::new(), 0));
    }

    let display_path = match display_root {
        Some(root) => path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string(),
        None => path.display().to_string(),
    };

    let file = File::open(path)?;
    // SAFETY: File is opened read-only and we only borrow the immutable slice during the scan.
    let mmap_res = unsafe { MmapOptions::new().map(&file) };
    let records = match mmap_res {
        Ok(mmap) => scan_bytes_parallel(&mmap[..], &display_path, regex, config, parallel_chunks),
        Err(_) => {
            let buf = fs::read(path)?;
            scan_bytes_parallel(&buf, &display_path, regex, config, parallel_chunks)
        }
    };

    for rec in &records {
        on_match(rec);
    }

    Ok((records, len))
}

pub fn scan_target<F>(
    target: &Path,
    regex: Option<&Regex>,
    config: &ScanConfig,
    on_match: F,
) -> io::Result<ScanSummary>
where
    F: Fn(&MatchRecord) + Sync,
{
    if !target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Path tidak ditemukan: {}", target.display()),
        ));
    }

    if target.is_file() {
        let (matches, bytes) = scan_single_file(target, None, regex, config, true, &on_match)?;
        return Ok(ScanSummary {
            matches,
            bytes_scanned: bytes,
            files_scanned: 1,
            errors: Vec::new(),
        });
    }

    let mut walker = WalkDir::new(target).follow_links(false);
    if let Some(depth) = config.max_depth {
        walker = walker.max_depth(depth);
    }

    let mut files: Vec<PathBuf> = Vec::new();
    let errors = Mutex::new(Vec::new());

    for entry in walker {
        match entry {
            Ok(e) if e.file_type().is_file() => files.push(e.into_path()),
            Ok(_) => {}
            Err(err) => {
                if let Ok(mut errs) = errors.lock() {
                    errs.push(err.to_string());
                }
            }
        }
    }

    let total_bytes = AtomicU64::new(0);
    let total_files = AtomicU64::new(0);

    let mut matches: Vec<MatchRecord> = files
        .par_iter()
        .flat_map(|path| match scan_single_file(path, Some(target), regex, config, false, &on_match) {
            Ok((recs, bytes)) => {
                total_bytes.fetch_add(bytes, Ordering::Relaxed);
                total_files.fetch_add(1, Ordering::Relaxed);
                recs
            }
            Err(err) => {
                if let Ok(mut errs) = errors.lock() {
                    errs.push(format!("{}: {}", path.display(), err));
                }
                Vec::new()
            }
        })
        .collect();

    matches.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.offset.cmp(&b.offset))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    Ok(ScanSummary {
        matches,
        bytes_scanned: total_bytes.load(Ordering::Relaxed),
        files_scanned: total_files.load(Ordering::Relaxed),
        errors: errors.into_inner().unwrap_or_default(),
    })
}

#[derive(Serialize)]
struct JsonExport<'a> {
    total_matches: usize,
    files_scanned: u64,
    bytes_scanned: u64,
    elapsed_secs: f64,
    matches: &'a [MatchRecord],
}

pub fn export_results(path: &Path, summary: &ScanSummary, elapsed_secs: f64) -> io::Result<()> {
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if is_json {
        let payload = JsonExport {
            total_matches: summary.matches.len(),
            files_scanned: summary.files_scanned,
            bytes_scanned: summary.bytes_scanned,
            elapsed_secs,
            matches: &summary.matches,
        };
        let json_str = serde_json::to_string_pretty(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(path, json_str)?;
    } else {
        let mut out = File::create(path)?;
        for rec in &summary.matches {
            writeln!(out, "{}", format_match_line(rec))?;
        }
        writeln!(
            out,
            "Selesai dalam {:.2} detik ({} dipindai, {} file, {} temuan).",
            elapsed_secs,
            format_bytes(summary.bytes_scanned),
            summary.files_scanned,
            summary.matches.len()
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("flaghunt_{}_{}", name, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_single_file_mmap_and_offset() {
        let dir = temp_dir("single");
        let file_path = dir.join("memory.raw");
        let mut buf = vec![0u8; 4096];
        let flag = b"CTF{m3m0ry_m4pp3d_f4st}";
        buf[0x420..0x420 + flag.len()].copy_from_slice(flag);
        fs::write(&file_path, &buf).unwrap();

        let re = Regex::new(r"CTF\{[^}\r\n]{1,100}\}").unwrap();
        let cfg = ScanConfig {
            scan_regex: true,
            scan_magic: false,
            context_bytes: 0,
            chunk_size: 4 * 1024 * 1024,
            max_depth: None,
        };
        let summary = scan_target(&file_path, Some(&re), &cfg, |_| {}).unwrap();
        assert_eq!(summary.matches.len(), 1);
        assert_eq!(summary.matches[0].offset, 0x420);
        assert_eq!(summary.matches[0].offset_hex, "0x00000420");
        assert_eq!(summary.matches[0].matched, "CTF{m3m0ry_m4pp3d_f4st}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_chunk_boundary_straddle_no_duplicate() {
        let dir = temp_dir("chunk");
        let file_path = dir.join("chunked.bin");
        let chunk_size = 1024;
        let mut buf = vec![0x41u8; chunk_size * 3];
        let flag = b"CTF{str4ddl3_b0und4ry_ok}";
        // Place flag right across the 1024-byte chunk boundary
        let offset = chunk_size - 6;
        buf[offset..offset + flag.len()].copy_from_slice(flag);
        fs::write(&file_path, &buf).unwrap();

        let re = Regex::new(r"CTF\{[^}\r\n]{1,100}\}").unwrap();
        let cfg = ScanConfig {
            scan_regex: true,
            scan_magic: false,
            context_bytes: 0,
            chunk_size,
            max_depth: None,
        };
        let summary = scan_target(&file_path, Some(&re), &cfg, |_| {}).unwrap();
        assert_eq!(summary.matches.len(), 1);
        assert_eq!(summary.matches[0].offset, offset);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn test_directory_walk_magic_empty_and_export() {
        let dir = temp_dir("dirwalk");
        let sub = dir.join("nested");
        fs::create_dir_all(&sub).unwrap();

        // Empty file should not panic
        fs::write(dir.join("empty.bin"), b"").unwrap();
        // File with embedded PNG header + flag
        let mut payload = vec![0x00u8; 64];
        payload[10..18].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        payload.extend_from_slice(b"noise CTF{h1dd3n_1n_pl41n_s1ght} tail");
        fs::write(sub.join("log_42.bin"), &payload).unwrap();

        let re = Regex::new(r"CTF\{[^}\r\n]{1,100}\}").unwrap();
        let cfg = ScanConfig {
            scan_regex: true,
            scan_magic: true,
            context_bytes: 4,
            chunk_size: 4 * 1024 * 1024,
            max_depth: None,
        };
        let summary = scan_target(&dir, Some(&re), &cfg, |_| {}).unwrap();
        assert_eq!(summary.files_scanned, 2);
        assert!(summary.matches.iter().any(|m| m.kind == "REGEX" && m.matched == "CTF{h1dd3n_1n_pl41n_s1ght}"));
        assert!(summary.matches.iter().any(|m| m.kind == "MAGIC:PNG" && m.offset == 10));

        let json_out = dir.join("out.json");
        let txt_out = dir.join("out.txt");
        export_results(&json_out, &summary, 0.01).unwrap();
        export_results(&txt_out, &summary, 0.01).unwrap();
        assert!(fs::read_to_string(&json_out).unwrap().contains("CTF{h1dd3n_1n_pl41n_s1ght}"));
        assert!(fs::read_to_string(&txt_out).unwrap().contains("[MATCH]"));
        let _ = fs::remove_dir_all(dir);
    }
}
