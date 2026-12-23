use std::env;
use std::fs;
use sha2::{Sha256, Digest};
use goblin::elf::Elf;
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args().nth(1).unwrap_or_else(|| "/usr/bin/ls".to_string());
    let data = fs::read(&path)?;

    // layer 1: identity
    let mut h = Sha256::new(); h.update(&data);
    let sha256 = hex::encode(h.finalize());

    // layer 4: entropy_profile
    let mut hist = [0u64; 256];
    for &b in &data { hist[b as usize] += 1; }
    let n = data.len() as f64;
    let (mut entropy, mut byte_mean) = (0.0f64, 0.0f64);
    for (i, &c) in hist.iter().enumerate() {
        if c > 0 { let p = c as f64 / n; entropy -= p * p.log2(); byte_mean += (i as f64) * p; }
    }

    // layer 2: structure (ELF parse)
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
    let interp = elf.interpreter.unwrap_or("");
    let interp_base = interp.rsplit('/').next().unwrap_or(interp);
    let mut libraries: Vec<String> = elf.libraries.iter()
        .filter(|s| **s != interp && **s != interp_base)
        .map(|s| s.to_string())
        .collect();
    libraries.sort();

    // layer 3: semantics — DT_NEEDED libraries (interpreter filtered), toolchain
    // goblin's elf.libraries is the DT_NEEDED list. ld-linux-x86-64.so.2 is a
    // genuine NEEDED entry here — readelf -d confirms 6, not 5. The LuaJIT
    // reference (Zig feature extractor) omits it — L-016.
    let interp = elf.interpreter.unwrap_or("");
    let mut libraries: Vec<String> = elf.libraries.iter()
        .filter(|s| **s != interp)
        .map(|s| s.to_string())
        .collect();
    libraries.sort();

    let text = String::from_utf8_lossy(&data);
    let toolchain = json!({
        "has_gcc":  text.contains("GCC:"),
        "has_rust": text.contains("rustc"),
        "has_zig":  text.contains("zig"),
        "has_go":   text.contains("go1.") || text.contains("Go build ID"),
    });

    let out = json!({
        "identity":  { "path": path, "size": data.len(), "sha256": sha256 },
        "structure": {
            "is_elf": true,
            "elf_class": class,
            "elf_type": elf_type,
            "section_count": section_count,
            "interpreter": interp
        },
        "entropy_profile": { "global": entropy, "byte_mean": byte_mean, "available": true },
        "semantics": { "libraries": libraries, "strings": toolchain }
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
