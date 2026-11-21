//! Explicit local-file-only audit of original HX50V Sony MAIN unidrv1.ko.
//! No camera, USB, module, firmware execution, PM or write operations.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use pmca_core::hx50v_m2::{MAIN_UNIDRV_BYTES, inspect_original};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os();
    let _binary = args.next();
    let path = args.next().ok_or("usage: hx50v_m2_inspect <saved-main-unidrv1.ko>")?;
    if args.next().is_some() {
        return Err("exactly one saved local source file is required".into());
    }
    let path = Path::new(&path);
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() != MAIN_UNIDRV_BYTES as u64 {
        return Err("not a regular exact-length original file".into());
    }
    let mut bytes = vec![0; MAIN_UNIDRV_BYTES];
    File::open(path)?.read_exact(&mut bytes)?;
    let report = inspect_original(&bytes)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("M2 original evidence rejected: {error}");
        std::process::exit(2);
    }
}
