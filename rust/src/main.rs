//! mcv-verify: the trusted verifier of mcv, in Rust.
mod contract;
mod domain;
mod elf;
mod json;
mod semantics;
mod sse_table;
mod verifier;
mod x86;

use std::process::exit;

fn dis_all(path: &str) -> Result<(), String> {
    // every function, part by part: what the decoder sees (for comparison with the Python one)
    let funcs = elf::load_elf(path)?;
    for (name, f) in &funcs {
        println!("{} {:x} {}", name, f.addr, f.parts.len());
        for (base, code) in &f.parts {
            let mut off = 0usize;
            while off < code.len() {
                match x86::decode(code, off, *base + off as u64) {
                    Ok(i) => {
                        println!("{:x}: {} | {} {}", i.addr, x86::fmt(&i), i.w, i.cc.map_or(-1, |c| c as i32));
                        off += i.size;
                    }
                    Err(e) => {
                        println!("{:x}: <{}>", *base + off as u64, e);
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn dec_lines() -> Result<(), String> {
    // one instruction per line of hex on stdin, decoded at address 0x1000: what it is, or why not
    use std::io::{BufRead, Write};
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let bytes: Vec<u8> = (0..line.len() / 2).map(|k| u8::from_str_radix(&line[2 * k..2 * k + 2], 16).unwrap()).collect();
        let r = match x86::decode(&bytes, 0, 0x1000) {
            Ok(i) => format!("{} | {} {} {}", x86::fmt(&i), i.size, i.w, i.cc.map_or(-1, |c| c as i32)),
            Err(e) => format!("<{}>", e),
        };
        writeln!(out, "{}", r).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn json_lines() -> Result<(), String> {
    // one document per line of hex on stdin: what the JSON reader makes of it, or <error>
    use std::io::{BufRead, Write};
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let bytes: Vec<u8> = (0..line.len() / 2).map(|k| u8::from_str_radix(&line[2 * k..2 * k + 2], 16).unwrap()).collect();
        let r = match String::from_utf8(bytes).map_err(|e| e.to_string()).and_then(|t| json::parse(&t)) {
            Ok(j) => j.repr().replace('\n', "\\n").replace('\r', "\\r"),
            Err(_) => "<error>".to_string(),
        };
        writeln!(out, "{}", r).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Where each function of the specification is in the program: its address -> its place.
fn callees<'a>(contracts: &'a contract::Contracts<'a>, funcs: &std::collections::BTreeMap<String, elf::Function>, elf_path: &str) -> Result<contract::Callees<'a>, String> {
    let names: Vec<&str> = (0..contracts.len()).map(|k| contracts.name(k)).collect();
    let missing: Vec<&str> = names.iter().copied().filter(|n| !funcs.contains_key(*n)).collect();
    if !missing.is_empty() {
        return Err(format!("no such function in {}: {}", elf_path, missing.join(", ")));
    }
    let by_addr = names.iter().enumerate().map(|(k, n)| (funcs[*n].addr, k)).collect();
    Ok(contract::Callees { contracts, by_addr })
}

/// The verdicts of the functions whose place in the specification is `part` modulo `parts`:
/// (place, name, instructions checked or the reason for rejection). Each worker loads the program
/// itself and builds the contracts it needs: the specification and the certificate, as read, are
/// shared between threads.
fn check_part(elf_path: &str, spec: &json::Json, cert: &json::Json, part: usize, parts: usize) -> Result<Vec<(usize, String, Result<usize, String>)>, String> {
    use std::collections::HashMap;
    let contracts = contract::Contracts::load(spec)?;
    let funcs = elf::load_elf(elf_path)?;
    let callees = callees(&contracts, &funcs, elf_path)?;
    let empty = Vec::new();
    let certs: HashMap<&str, &json::Json> = cert.get("functions").and_then(|f| f.obj()).unwrap_or(&empty).iter().map(|e| (e.0.as_str(), &e.1)).collect();
    let mut out = Vec::new();
    for k in (part..contracts.len()).step_by(parts) {
        let (name, c) = (contracts.name(k), contracts.get(k)?);
        let fc = certs.get(name).copied();
        // (anything unforeseen inside the check, an integer too large among them, is a rejection)
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verifier::verify_function(&funcs[name], &c, &callees, fc)));
        out.push((k, name.to_string(), r.unwrap_or_else(|_| Err("malformed certificate (internal error)".to_string()))));
    }
    // (the process ends when the verdicts are printed: taking all this apart first would only cost time)
    std::mem::forget(callees);
    std::mem::forget(contracts);
    std::mem::forget(funcs);
    Ok(out)
}

/// Check every function of the specification, on `jobs` threads. Prints one line for each, in the
/// order of the specification: name, OK and the number of instructions checked, or REJECT and the
/// reason. Ok(true) if all are verified.
fn verify(elf_path: &str, spec: &str, cert_path: &str, jobs: usize) -> Result<bool, String> {
    let text = std::fs::read_to_string(cert_path).map_err(|e| format!("{}: {}", cert_path, e))?;
    let cert = json::parse(&text)?;
    let spec_text = std::fs::read_to_string(spec).map_err(|e| format!("{}: {}", spec, e))?;
    let spec = &json::parse(&spec_text)?;
    let mut all: Vec<(usize, String, Result<usize, String>)> = Vec::new();
    if jobs <= 1 {
        all = check_part(elf_path, spec, &cert, 0, 1)?;
    } else {
        let parts: Vec<Result<Vec<_>, String>> = std::thread::scope(|sc| {
            let cert = &cert;
            let hs: Vec<_> = (0..jobs)
                .map(|k| {
                    std::thread::Builder::new()
                        .stack_size(64 << 20)
                        .spawn_scoped(sc, move || check_part(elf_path, spec, cert, k, jobs))
                        .expect("a thread")
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err("internal error".to_string()))).collect()
        });
        for p in parts {
            all.extend(p?);
        }
        all.sort_by_key(|e| e.0);
    }
    let mut ok = 0usize;
    for (_, name, r) in &all {
        match r {
            Ok(n) => {
                ok += 1;
                println!("{}\tOK\t{}", name, n)
            }
            Err(why) => println!("{}\tREJECT\t{}", name, why),
        }
    }
    println!("{} of {} functions verified", ok, all.len());
    Ok(ok == all.len())
}

/// Verify every function `rounds` times and report the time of the checks alone.
fn bench(elf_path: &str, spec: &str, cert_path: &str, rounds: usize) -> Result<(), String> {
    let spec = json::parse(&std::fs::read_to_string(spec).map_err(|e| e.to_string())?)?;
    let contracts = contract::Contracts::load(&spec)?;
    let funcs = elf::load_elf(elf_path)?;
    let cert = json::parse(&std::fs::read_to_string(cert_path).map_err(|e| e.to_string())?)?;
    let callees = callees(&contracts, &funcs, elf_path)?;
    let t = std::time::Instant::now();
    let (mut insns, mut ok) = (0usize, 0usize);
    for _ in 0..rounds {
        for k in 0..contracts.len() {
            let (name, c) = (contracts.name(k), contracts.get(k)?);
            let fc = cert.get("functions").and_then(|f| f.get(name));
            if let Ok(n) = verifier::verify_function(&funcs[name], &c, &callees, fc) {
                insns += n;
                ok += 1;
            }
        }
    }
    let dt = t.elapsed().as_secs_f64();
    println!("{} instructions in {} verified functions, {:.6} s, {:.0} instructions per second", insns, ok, dt, insns as f64 / dt);
    Ok(())
}

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    // verify -j N: the number of threads (otherwise one for each core, fewer for a small certificate)
    let mut jobs: Option<usize> = None;
    if args.len() > 3 && args[1] == "verify" && args[2] == "-j" {
        jobs = args[3].parse().ok().filter(|n| *n >= 1);
        if jobs.is_none() {
            eprintln!("-j needs a number of threads");
            exit(2);
        }
        args.drain(2..4);
    }
    let r = match args.get(1).map(|s| s.as_str()) {
        Some("dis-all") if args.len() == 3 => dis_all(&args[2]),
        Some("dec") => dec_lines(),
        Some("json") => json_lines(),
        Some("bench") if args.len() == 6 => bench(&args[2], &args[3], &args[4], args[5].parse().unwrap_or(1)),
        Some("verify") if args.len() == 5 => {
            if std::env::var("MCV_DEBUG").is_err() {
                std::panic::set_hook(Box::new(|_| {}));
            }
            let jobs = jobs.unwrap_or_else(|| {
                let cores = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
                let size = std::fs::metadata(&args[4]).map_or(0, |m| m.len() as usize);
                cores.min(1 + size / 100_000) // (a thread loads the files itself: not worth it for a few functions)
            });
            match verify(&args[2], &args[3], &args[4], jobs) {
                Ok(true) => exit(0),
                Ok(false) => exit(1),
                Err(e) => Err(e),
            }
        }
        _ => Err("usage: mcv-verify verify [-j THREADS] ELF SPEC CERTIFICATE | bench ELF SPEC CERTIFICATE ROUNDS | dis-all ELF | dec | json".to_string()),
    };
    if let Err(e) = r {
        eprintln!("{}", e);
        exit(2);
    }
}
