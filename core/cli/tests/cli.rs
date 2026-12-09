use std::{path::PathBuf, process::Command};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_paste-cli"))
}
fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("paste-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

#[test]
fn archive_from_the_native_core_opens_with_the_cli() {
    let plain: Vec<u8> = (0..70_000usize).map(|i| (i * 31 + 7) as u8).collect();
    let a = paste_core::archive::seal(b"XXXXX-YYYYY-ZZZZZ-77777", &plain).unwrap();
    let (src, out) = (tmp("a.paste"), tmp("a.zip"));
    std::fs::write(&src, a).unwrap();
    let ok = bin()
        .args(["open-archive", src.to_str().unwrap(), out.to_str().unwrap()])
        .env("PASTE_PASSPHRASE", "XXXXX-YYYYY-ZZZZZ-77777")
        .status()
        .unwrap();
    assert!(ok.success());
    assert_eq!(std::fs::read(&out).unwrap(), plain);
    let bad = bin()
        .args(["open-archive", src.to_str().unwrap(), out.to_str().unwrap()])
        .env("PASTE_PASSPHRASE", "wrong")
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("cannot open archive"));
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("XXXXX"));
}

#[test]
fn link_round_trip_with_and_without_password() {
    for pw in [None, Some("correct horse battery")] {
        let (src, env, back) = (tmp("l.txt"), tmp("l.env"), tmp("l.out"));
        std::fs::write(&src, "hello link").unwrap();
        let mut seal = bin();
        seal.args(["seal-link", src.to_str().unwrap(), env.to_str().unwrap()]);
        if let Some(p) = pw {
            seal.env("PASTE_LINK_PASSWORD", p);
        }
        let out = seal.output().unwrap();
        assert!(out.status.success());
        let key = String::from_utf8(out.stdout).unwrap().trim().to_string();
        assert_eq!(key.len(), 43);
        let mut open = bin();
        open.args([
            "open-link",
            env.to_str().unwrap(),
            back.to_str().unwrap(),
            &key,
        ]);
        if let Some(p) = pw {
            open.env("PASTE_LINK_PASSWORD", p);
        }
        assert!(open.status().unwrap().success());
        assert_eq!(std::fs::read_to_string(&back).unwrap(), "hello link");
        // a missing password for a protected object is refused, a damaged key too
        if pw.is_some() {
            assert!(
                !bin()
                    .args([
                        "open-link",
                        env.to_str().unwrap(),
                        back.to_str().unwrap(),
                        &key
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let wrong = format!("A{}", &key[1..]);
        assert!(
            !bin()
                .args([
                    "open-link",
                    env.to_str().unwrap(),
                    back.to_str().unwrap(),
                    &wrong
                ])
                .status()
                .unwrap()
                .success()
        );
    }
}

#[test]
fn bad_usage_and_bad_key_are_errors_without_panics() {
    assert!(!bin().output().unwrap().status.success());
    let o = bin()
        .args(["open-link", "x", "y", "short!"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("base64url"));
    assert!(
        !bin()
            .args(["open-archive", "/nonexistent/in", "/tmp/out"])
            .env("PASTE_PASSPHRASE", "x")
            .status()
            .unwrap()
            .success()
    );
}
