//! paste-cli: works on files only, never on the network.
//!
//!   paste-cli open-archive <file.paste> <out.zip>      passphrase from PASTE_PASSPHRASE or the first line of stdin
//!   paste-cli seal-link <in> <out.env> [--password]    prints the URL fragment key; the optional link password is read
//!                                                      from PASTE_LINK_PASSWORD
//!   paste-cli open-link <in.env> <out> <key>           key as printed by seal-link; PASTE_LINK_PASSWORD when needed
use std::io::{BufRead, Write};
use std::process::ExitCode;

use paste_core::{archive, envelope};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url(b: &[u8]) -> String {
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

fn unb64url(s: &str) -> Option<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for ch in s.bytes() {
        acc = acc << 6 | B64.iter().position(|&x| x == ch)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

fn passphrase() -> Result<String, String> {
    if let Ok(p) = std::env::var("PASTE_PASSPHRASE") {
        return Ok(p);
    }
    eprint!("passphrase: ");
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn run(args: &[String]) -> Result<(), String> {
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    let write = |p: &str, b: &[u8]| std::fs::write(p, b).map_err(|e| format!("{p}: {e}"));
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["open-archive", input, output] => {
            let plain = archive::open(passphrase()?.as_bytes(), &read(input)?)
                .map_err(|e| format!("cannot open archive: {e}"))?;
            write(output, &plain)
        }
        ["seal-link", input, output] => {
            let pw = std::env::var("PASTE_LINK_PASSWORD").ok();
            let meta = format!(r#"{{"v":1,"kind":"file","name":{:?}}}"#, std::path::Path::new(input).file_name().and_then(|n| n.to_str()).unwrap_or("file"));
            let (env, key) = envelope::seal_link(meta.as_bytes(), &read(input)?, pw.as_deref().map(str::as_bytes))
                .map_err(|e| e.to_string())?;
            write(output, &env)?;
            println!("{}", b64url(&*key));
            Ok(())
        }
        ["open-link", input, output, key] => {
            let key: [u8; 32] = unb64url(key).and_then(|k| k.try_into().ok()).ok_or("the key is not a 43 character base64url string")?;
            let pw = std::env::var("PASTE_LINK_PASSWORD").ok();
            let (_, payload) = envelope::open_link(&key, pw.as_deref().map(str::as_bytes), &read(input)?)
                .map_err(|e| format!("cannot open link object: {e}"))?;
            write(output, &payload)
        }
        _ => Err("usage: paste-cli open-archive <in.paste> <out.zip> | seal-link <in> <out.env> | open-link <in.env> <out> <key>".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {e}");
            ExitCode::FAILURE
        }
    }
}
