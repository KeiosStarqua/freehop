//! Offline signer and parameter generator for the FreeHop registry contract.
//!
//! Usage:
//!   freehop-registry-cli keygen --key .secrets/registry.seed --params published/registry.parameters
//!   freehop-registry-cli params --key .secrets/registry.seed --out published/registry.parameters
//!   freehop-registry-cli sign --key .secrets/registry.seed --version 1 --sites registry/sites.json --out published/state.json
//!   freehop-registry-cli pointer-key --key .secrets/registry.seed --app-id freehop.registry-contract
//!   freehop-registry-cli pointer-sign --key .secrets/registry.seed --app-id APP --version N --wasm PATH
//!   freehop-registry-cli pointer-verify --author-vk HEX --app-id APP --state HEX --wasm PATH --version N
//!   freehop-registry-cli pointer-verify --record pointer-records.toml

mod pointer;

use freehop_registry_contract::{Site, params_from_seed, sign_state};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  freehop-registry-cli keygen --key SEED --params PARAMS\n  freehop-registry-cli params --key SEED --out PARAMS\n  freehop-registry-cli sign --key SEED --version N --sites SITES.json --out STATE.json\n  freehop-registry-cli pointer-key --key SEED --app-id APP\n  freehop-registry-cli pointer-sign --key SEED --app-id APP --version N --wasm PATH\n  freehop-registry-cli pointer-verify --author-vk HEX --app-id APP --state HEX --wasm PATH --version N [--expect-key KEY]\n  freehop-registry-cli pointer-verify --record pointer-records.toml"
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

fn pointer_key(args: &[String]) -> Result<(), String> {
    let key_path = flag(args, "--key").ok_or("missing --key")?;
    let app_id = flag(args, "--app-id").ok_or("missing --app-id")?;
    let seed = load_seed(&key_path)?;
    let signing = pointer::derive_pointer_signing_key(&seed);
    let vk = signing.verifying_key();
    let params = pointer::pointer_params(&vk, &app_id)?;
    let pointer_key = pointer::pointer_contract_key(pointer::POINTER_CODE_HASH, &params)?;
    println!("author_verifying_key={}", hex::encode(vk.to_bytes()));
    println!("app_id={app_id}");
    println!("params={}", hex::encode(params));
    println!("pointer_key={pointer_key}");
    println!("pointer_code_hash={}", pointer::POINTER_CODE_HASH);
    Ok(())
}

fn pointer_sign(args: &[String]) -> Result<(), String> {
    let key_path = flag(args, "--key").ok_or("missing --key")?;
    let app_id = flag(args, "--app-id").ok_or("missing --app-id")?;
    let wasm_path = flag(args, "--wasm").ok_or("missing --wasm")?;
    let version: u32 = flag(args, "--version")
        .ok_or("missing --version")?
        .parse()
        .map_err(|_| "--version must be a u32")?;
    let seed = load_seed(&key_path)?;
    let wasm = fs::read(&wasm_path).map_err(|e| format!("read {wasm_path}: {e}"))?;
    let code_hash = pointer::wasm_code_hash(&wasm);
    let signing = pointer::derive_pointer_signing_key(&seed);
    let signed = pointer::sign_pointer_state(&signing, &app_id, version, &code_hash)?;
    println!("author_verifying_key={}", hex::encode(signed.author_vk));
    println!("app_id={}", signed.app_id);
    println!("pointer_key={}", signed.pointer_key);
    println!("version={}", signed.version);
    println!("code_hash={}", hex::encode(signed.code_hash));
    println!("state={}", hex::encode(signed.state));
    Ok(())
}

fn pointer_verify(args: &[String]) -> Result<(), String> {
    if let Some(record_path) = flag(args, "--record") {
        let lines = pointer::verify_records_file(&record_path)?;
        for line in lines {
            println!("{line}");
        }
        return Ok(());
    }
    let author_hex = flag(args, "--author-vk").ok_or("missing --author-vk (or --record)")?;
    let app_id = flag(args, "--app-id").ok_or("missing --app-id")?;
    let state_hex = flag(args, "--state").ok_or("missing --state")?;
    let wasm_path = flag(args, "--wasm").ok_or("missing --wasm")?;
    let version: u32 = flag(args, "--version")
        .ok_or("missing --version")?
        .parse()
        .map_err(|_| "--version must be a u32")?;
    let author_vk = pointer::parse_verifying_key_hex(&author_hex, "author_vk")?;
    let state = pointer::decode_hex_exact::<{ pointer::POINTER_STATE_LEN }>(&state_hex, "state")?;
    let wasm = fs::read(&wasm_path).map_err(|e| format!("read {wasm_path}: {e}"))?;
    let code_hash = pointer::wasm_code_hash(&wasm);
    let expect_key = flag(args, "--expect-key");
    let (parsed, pointer_key) = pointer::verify_pointer_fields(
        &author_vk,
        &app_id,
        &state,
        Some(version),
        Some(&code_hash),
        expect_key.as_deref(),
    )?;
    println!(
        "verified app_id={} version={} code_hash={} pointer_key={}",
        app_id,
        parsed.version,
        hex::encode(parsed.code_hash),
        pointer_key
    );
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
        "pointer-key" => pointer_key(rest),
        "pointer-sign" => pointer_sign(rest),
        "pointer-verify" => pointer_verify(rest),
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
