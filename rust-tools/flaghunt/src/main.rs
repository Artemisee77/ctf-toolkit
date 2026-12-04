mod scanner;

use clap::Parser;
use regex::bytes::Regex;
use scanner::{export_results, format_bytes, format_match_line, scan_target, ScanConfig};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;
use std::sync::Mutex;
use std::time::Instant;

/// Fast multithreaded CTF Flag Hunter & Forensics Scanner (memmap2 + regex::bytes + rayon)
#[derive(Parser, Debug)]
#[command(name = "flaghunt", version, about)]
struct Cli {
    /// Path file tunggal atau direktori target yang akan dipindai
    target: PathBuf,

    /// Pola regex untuk mencari flag pada raw bytes
    #[arg(short = 'p', long = "pattern", default_value = r"CTF\{[^}\r\n]{1,200}\}")]
    pattern: String,

    /// Aktifkan deteksi magic bytes tersembunyi (PNG, ZIP, ELF, PDF, GZIP, JPEG, SQLite, 7z)
    #[arg(short = 'm', long = "magic")]
    magic: bool,

    /// Hanya pindai magic bytes tanpa pencocokan regex flag
    #[arg(long = "magic-only")]
    magic_only: bool,

    /// Jumlah byte konteks di sekitar hasil temuan
    #[arg(short = 'c', long = "context", default_value_t = 0)]
    context: usize,

    /// Ekspor hasil temuan ke file (.txt atau .json)
    #[arg(short = 'o', long = "output")]
    output: Option<PathBuf>,

    /// Ukuran blok paralel (MB) saat memindai satu file besar
    #[arg(long = "chunk-mb", default_value_t = 4)]
    chunk_mb: usize,

    /// Batas kedalaman penelusuran direktori secara rekursif
    #[arg(long = "max-depth")]
    max_depth: Option<usize>,

    /// Mode senyap (tidak mencetak setiap baris temuan ke stdout)
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,
}

fn main() {
    let cli = Cli::parse();
    let started = Instant::now();

    let scan_regex = !cli.magic_only;
    let scan_magic = cli.magic || cli.magic_only;

    let regex = if scan_regex {
        match Regex::new(&cli.pattern) {
            Ok(re) => Some(re),
            Err(err) => {
                eprintln!("[ERROR] Pola regex tidak valid: {}", err);
                process::exit(2);
            }
        }
    } else {
        None
    };

    let config = ScanConfig {
        scan_regex,
        scan_magic,
        context_bytes: cli.context,
        chunk_size: cli.chunk_mb.max(1) * 1024 * 1024,
        max_depth: cli.max_depth,
    };

    let stdout_lock = Mutex::new(io::stdout());
    let quiet = cli.quiet;

    let summary = match scan_target(&cli.target, regex.as_ref(), &config, |rec| {
        if !quiet {
            if let Ok(mut out) = stdout_lock.lock() {
                let _ = writeln!(out, "{}", format_match_line(rec));
            }
        }
    }) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("[ERROR] Gagal memindai target: {}", err);
            process::exit(1);
        }
    };

    let elapsed = started.elapsed().as_secs_f64();

    if !summary.errors.is_empty() {
        for err in &summary.errors {
            eprintln!("[WARN] {}", err);
        }
    }

    if let Some(out_path) = &cli.output {
        if let Err(err) = export_results(out_path, &summary, elapsed) {
            eprintln!("[ERROR] Gagal mengekspor hasil ke {}: {}", out_path.display(), err);
            process::exit(1);
        }
        println!("[EXPORT] Hasil tersimpan di {}", out_path.display());
    }

    println!(
        "Selesai dalam {:.2} detik ({} dipindai, {} file, {} temuan).",
        elapsed,
        format_bytes(summary.bytes_scanned),
        summary.files_scanned,
        summary.matches.len()
    );
}
