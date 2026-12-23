use std::env;
use std::fs;
use sha2::{Sha256, Digest};
use goblin::elf::Elf;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args().nth(1).unwrap_or_else(|| "/usr/bin/ls".to_string());
    let data = fs::read(&path)?;

    // --- layer 1: identity ---
    let mut h = Sha256::new();
    h.update(&data);
    let sha256 = hex::encode(h.finalize());

    // --- layer 2: structure — ELF header, via goblin ---
    let elf = Elf::parse(&data)?;
    let class = if elf.is_64 { "ELF64" } else { "ELF32" };
    let elf_type = match elf.header.e_type {
        goblin::elf::header::ET_EXEC => "EXEC",
        goblin::elf::header::ET_DYN  => "DYN",
        goblin::elf::header::ET_REL  => "REL",
        goblin::elf::header::ET_CORE => "CORE",
        _ => "OTHER",
    };
    let section_count = elf.section_headers.len();

    // --- layer 4: entropy_profile ---
    let mut hist = [0u64; 256];
    for &b in &data { hist[b as usize] += 1; }
    let n = data.len() as f64;
    let (mut entropy, mut byte_mean) = (0.0f64, 0.0f64);
    for (i, &c) in hist.iter().enumerate() {
        if c > 0 {
            let p = c as f64 / n;
            entropy -= p * p.log2();
            byte_mean += (i as f64) * p;
        }
    }

    let out = json!({
        "identity":  { "path": path, "size": data.len(), "sha256": sha256 },
        "structure": { "is_elf": true, "elf_class": class, "elf_type": elf_type,
                       "section_count": section_count },
        "entropy_profile": { "global": entropy, "byte_mean": byte_mean, "available": true }
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
