//! Offline signer and parameter generator for the FreeHop registry contract.
//!
//! Usage:
//!   freehop-registry-cli keygen --key .secrets/registry.seed --params published/registry.parameters
//!   freehop-registry-cli params --key .secrets/registry.seed --out published/registry.parameters
//!   freehop-registry-cli sign --key .secrets/registry.seed --version 1 --sites registry/sites.json --out published/state.json

use freehop_registry_contract::{Site, params_from_seed, sign_state};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  freehop-registry-cli keygen --key SEED --params PARAMS\n  freehop-registry-cli params --key SEED --out PARAMS\n  freehop-registry-cli sign --key SEED --version N --sites SITES.json --out STATE.json"
    );
    ExitCode::from(2)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn load_seed(path: &str) -> Result<[u8; 32], String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("decode seed: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("seed must be 32 bytes, got {}", v.len()))
}

fn write_private(path: &str, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = PathBuf::from(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    fs::write(path, bytes).map_err(|e| format!("write {path}: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {path}: {e}"))?;
    Ok(())
}

fn keygen(args: &[String]) -> Result<(), String> {
    let key_path = flag(args, "--key").ok_or("missing --key")?;
    let params_path = flag(args, "--params").ok_or("missing --params")?;
    let mut seed = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom: {e}"))?;
    let params = params_from_seed(&seed)?;
    write_private(&key_path, hex::encode(seed).as_bytes())?;
    write_private(&params_path, &params)?;
    println!("wrote seed to {key_path} (0600, keep it secret and backed up)");
    println!("wrote {} byte parameters to {params_path}", params.len());
    println!("params hex: {}", hex::encode(params));
    Ok(())
}

fn params(args: &[String]) -> Result<(), String> {
    let key_path = flag(args, "--key").ok_or("missing --key")?;
    let out = flag(args, "--out").ok_or("missing --out")?;
    let seed = load_seed(&key_path)?;
    let params = params_from_seed(&seed)?;
    write_private(&out, &params)?;
    println!("wrote {} byte parameters to {out}", params.len());
    Ok(())
}

fn sign(args: &[String]) -> Result<(), String> {
    let key_path = flag(args, "--key").ok_or("missing --key")?;
    let sites_path = flag(args, "--sites").ok_or("missing --sites")?;
    let out = flag(args, "--out").ok_or("missing --out")?;
    let version: u64 = flag(args, "--version")
        .ok_or("missing --version")?
        .parse()
        .map_err(|_| "--version must be a positive integer")?;
    let seed = load_seed(&key_path)?;
    let sites: Vec<Site> = serde_json::from_slice(
        &fs::read(&sites_path).map_err(|e| format!("read {sites_path}: {e}"))?,
    )
    .map_err(|e| format!("parse {sites_path}: {e}"))?;
    let (doc, bytes, params) = sign_state(&seed, version, sites)?;
    write_private(&out, &bytes)?;
    println!(
        "signed version {} with {} sites ({} bytes) -> {out}",
        doc.body.version,
        doc.body.sites.len(),
        bytes.len()
    );
    println!("params hex: {}", hex::encode(params));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    let rest = &args[1..];
    let result = match cmd.as_str() {
        "keygen" => keygen(rest),
        "params" => params(rest),
        "sign" => sign(rest),
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
