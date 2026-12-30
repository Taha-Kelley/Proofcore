//! Tests for the Tauri command layer, driven through the real IPC handler.
//! Network access is never required: explorers and calendars point at closed loopback ports,
//! and the RFC 3161 test runs a throw-away `openssl ts` authority on localhost.

use proofcore_gui_lib::{configure, AppState, CmdError, Settings};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

const PASS: &str = "a long test passphrase";
const NEW_PASS: &str = "another long passphrase";

fn offline_settings() -> Settings {
    Settings {
        explorers: vec!["http://127.0.0.1:9".into(), "http://127.0.0.1:10".into()],
        calendars: vec!["http://127.0.0.1:9".into()],
        tsa_url: String::new(),
    }
}

fn mock_app(state: AppState) -> tauri::App<MockRuntime> {
    configure(mock_builder().manage(state))
        .build(mock_context(noop_assets()))
        .expect("mock app")
}

fn mock_webview(app: &tauri::App<MockRuntime>) -> WebviewWindow<MockRuntime> {
    WebviewWindowBuilder::new(app, "main", Default::default())
        .build()
        .expect("mock webview")
}

fn invoke(
    webview: &WebviewWindow<MockRuntime>,
    cmd: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, CmdError> {
    let result = get_ipc_response(
        webview,
        InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: "http://tauri.localhost".parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    );
    match result {
        Ok(body) => Ok(body.deserialize::<serde_json::Value>().expect("JSON response")),
        Err(value) => Err(serde_json::from_value::<CmdError>(value).expect("CmdError payload")),
    }
}

fn invoke_ok(webview: &WebviewWindow<MockRuntime>, cmd: &str, args: serde_json::Value) -> serde_json::Value {
    invoke(webview, cmd, args).unwrap_or_else(|e| panic!("{cmd} failed: {e:?}"))
}

fn make_project(dir: &Path) -> PathBuf {
    let folder = dir.join("proj");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("hello.txt"), b"hello world\n").unwrap();
    fs::write(folder.join("Übersicht – résumé.txt"), "Héllo wörld ✓".as_bytes()).unwrap();
    folder
}

fn rewrite_zip(bytes: &[u8], edit: impl Fn(&str, &[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes.to_vec())).expect("valid zip");
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let name = file.name().unwrap().to_string();
        let mut data = Vec::new();
        file.read_to_end(&mut data).unwrap();
        let data = edit(&name, &data).unwrap_or(data);
        out.start_file(name, options).unwrap();
        out.write_all(&data).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn flip_first_byte(data: &[u8]) -> Vec<u8> {
    let mut d = data.to_vec();
    if d.is_empty() {
        d.push(1);
    } else {
        d[0] ^= 0x01;
    }
    d
}

fn verify_request(
    bundle: &str,
    fingerprint: Option<&str>,
    header_source: &str,
    tsa_roots: Vec<String>,
    extract_to: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "request": {
            "bundle": bundle,
            "fingerprint": fingerprint,
            "headerSource": header_source,
            "headersFile": null,
            "tsaRoots": tsa_roots,
            "revocations": [],
            "extractTo": extract_to,
        }
    })
}

fn outcome(value: serde_json::Value) -> serde_json::Value {
    value
}

// ---------------------------------------------------------------------------

#[test]
fn register_export_and_verify_through_ipc() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::new(tmp.path().join("appdata"));
    state.save_settings(&offline_settings()).unwrap();
    let app = mock_app(state.clone());
    let webview = mock_webview(&app);

    // Fresh device: no vault, locked.
    let status = invoke_ok(&webview, "get_status", serde_json::json!({}));
    assert_eq!(status["has_vault"], false);
    assert_eq!(status["unlocked"], false);
    assert_eq!(status["platform"], std::env::consts::OS);

    // A short passphrase is refused before anything is written.
    let err = invoke(&webview, "create_vault", serde_json::json!({ "passphrase": "short" })).unwrap_err();
    assert_eq!(err.code, "input");
    assert!(err.message.contains("10 characters"), "{}", err.message);
    assert!(!state.has_vault());

    let created = invoke_ok(&webview, "create_vault", serde_json::json!({ "passphrase": PASS }));
    let words = created["words"].as_str().unwrap().to_string();
    let fingerprint = created["fingerprint"].as_str().unwrap().to_string();
    assert_eq!(words.split(' ').count(), 24);
    assert_eq!(fingerprint.len(), 64);
    assert!(created["qr_svg"].as_str().unwrap().contains("<svg"));
    // The words must never be written to disk.
    let needle = &words.as_bytes()[..7];
    for entry in walk(&tmp.path().join("appdata")) {
        let data = fs::read(&entry).unwrap();
        assert!(!data.windows(7).any(|w| w == needle), "words leaked into {entry:?}");
    }

    let status = invoke_ok(&webview, "get_status", serde_json::json!({}));
    assert_eq!(status["unlocked"], true);
    assert_eq!(status["fingerprint"], fingerprint);

    // Register a folder (the anchor submission to the closed loopback calendar fails fast).
    let folder = make_project(tmp.path());
    let folder_str = folder.to_string_lossy().to_string();
    let registered = invoke_ok(
        &webview,
        "register",
        serde_json::json!({
            "project": "demo",
            "message": "first delivery ✓",
            "files": [],
            "folders": [folder_str],
        }),
    );
    let head = registered["head"].as_str().unwrap().to_string();
    assert_eq!(head.len(), 64);
    assert_eq!(registered["file_count"], 2);
    assert_eq!(registered["submitted"], 0);
    assert!(!registered["anchor_errors"].as_array().unwrap().is_empty());

    // The project list reports the version as local only.
    let projects = invoke_ok(&webview, "list_projects", serde_json::json!({}));
    let projects = projects.as_array().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0]["name"], "demo");
    let versions = projects[0]["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0]["head"], head);
    assert_eq!(versions[0]["evidence"], "local");
    assert_eq!(versions[0]["message"], "first delivery ✓");
    assert_eq!(versions[0]["file_count"], 2);

    // Version detail lists the files (paths include the folder root, names stay intact).
    let detail = invoke_ok(&webview, "version_detail", serde_json::json!({ "head": head }));
    let paths: BTreeSet<String> = detail["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    let expected: BTreeSet<String> = ["proj/hello.txt", "proj/Übersicht – résumé.txt"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(paths, expected);
    assert_eq!(detail["proofs"].as_array().unwrap().len(), 0);
    assert_eq!(detail["version"]["evidence"], "local");

    // Full export.
    let bundle_path = tmp.path().join("bundle.zip");
    let bundle_str = bundle_path.to_string_lossy().to_string();
    let exported = invoke_ok(
        &webview,
        "export_bundle",
        serde_json::json!({ "head": head, "only": null, "location": bundle_str }),
    );
    assert!(exported["bytes"].as_u64().unwrap() > 0);
    assert_eq!(exported["file_count"], 2);
    assert_eq!(exported["partial"], false);
    assert!(bundle_path.is_file());

    // Verify with the right fingerprint but no timestamp proof: never VALID.
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(&bundle_str, Some(&fingerprint), "none", vec![], None),
    ));
    assert_eq!(res["report"]["verdict"], "UNVERIFIABLE");
    assert_eq!(res["report"]["identity"].as_str(), Some(fingerprint.as_str()));
    assert_eq!(res["report"]["files"].as_array().unwrap().len(), 2);
    assert_eq!(res["report"]["total_files"], 2);
    assert!(res["report"]["problems"].as_array().unwrap().is_empty(), "{:?}", res["report"]["problems"].as_array().unwrap());
    assert!(res["report"]["proven_time"].is_null());
    assert!(res["extracted_to"].is_null());

    // Without a fingerprint the result is always UNVERIFIABLE, with an explanatory note.
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(&bundle_str, None, "none", vec![], None),
    ));
    assert_eq!(res["report"]["verdict"], "UNVERIFIABLE");
    assert_eq!(res["report"]["identity"].as_str(), Some(fingerprint.as_str()));
    assert!(
        res["report"]["notes"].as_array().unwrap().iter().any(|n| n.as_str().is_some_and(|t| t.contains("no expected identity fingerprint given"))),
        "{:?}",
        res["report"]["notes"].as_array().unwrap()
    );

    // A wrong fingerprint is INVALID.
    let wrong = "0".repeat(64);
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(&bundle_str, Some(&wrong), "none", vec![], None),
    ));
    assert_eq!(res["report"]["verdict"], "INVALID");
    assert!(res["report"]["problems"].as_array().unwrap().iter().any(|p| p.as_str().is_some_and(|t| t.contains("fingerprint does not match"))));

    // A malformed fingerprint is rejected with a clear input error.
    let err = invoke(
        &webview,
        "verify_bundle",
        verify_request(&bundle_str, Some("not-hex"), "none", vec![], None),
    )
    .unwrap_err();
    assert_eq!(err.code, "input");

    // Tampered file content inside the bundle is INVALID, never VALID.
    let original = fs::read(&bundle_path).unwrap();
    let tampered = rewrite_zip(&original, |name, data| {
        if name == "files/0" { Some(flip_first_byte(data)) } else { None }
    });
    assert_ne!(tampered, original);
    let tampered_path = tmp.path().join("tampered.zip");
    fs::write(&tampered_path, &tampered).unwrap();
    let tampered_str = tampered_path.to_string_lossy().to_string();
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(&tampered_str, Some(&fingerprint), "none", vec![], None),
    ));
    assert_eq!(res["report"]["verdict"], "INVALID");
    assert!(
        res["report"]["problems"].as_array().unwrap().iter().any(|p| p.as_str().is_some_and(|t| t.contains("content was changed"))),
        "{:?}",
        res["report"]["problems"].as_array().unwrap()
    );

    // Tampering with the signed index is also INVALID.
    let bad_index = rewrite_zip(&original, |name, data| {
        if name == "bundle.cbor" {
            let mut d = data.to_vec();
            let mid = d.len() / 2;
            d[mid] ^= 0x01;
            Some(d)
        } else {
            None
        }
    });
    let bad_index_path = tmp.path().join("bad-index.zip");
    fs::write(&bad_index_path, &bad_index).unwrap();
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(
            &bad_index_path.to_string_lossy(),
            Some(&fingerprint),
            "none",
            vec![],
            None,
        ),
    ));
    assert_eq!(res["report"]["verdict"], "INVALID");

    // Partial export discloses only the chosen file.
    let partial_path = tmp.path().join("partial.zip");
    let partial_str = partial_path.to_string_lossy().to_string();
    let partial = invoke_ok(
        &webview,
        "export_bundle",
        serde_json::json!({ "head": head, "only": ["proj/hello.txt"], "location": partial_str }),
    );
    assert_eq!(partial["file_count"], 1);
    assert_eq!(partial["partial"], true);
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(&partial_str, Some(&fingerprint), "none", vec![], None),
    ));
    assert_eq!(res["report"]["verdict"], "UNVERIFIABLE");
    assert_eq!(res["report"]["files"].as_array().unwrap().len(), 1);
    assert_eq!(res["report"]["total_files"], 2);
    assert!(res["report"]["notes"].as_array().unwrap().iter().any(|n| n.as_str().is_some_and(|t| t.contains("partial disclosure: 1 of 2 files"))));

    // Exporting an empty selection is refused.
    let err = invoke(
        &webview,
        "export_bundle",
        serde_json::json!({ "head": head, "only": [], "location": partial_str }),
    )
    .unwrap_err();
    assert_eq!(err.code, "input");

    // Settings: fewer than two explorers are refused, two valid ones are saved.
    let err = invoke(
        &webview,
        "update_settings",
        serde_json::json!({
            "explorers": ["https://blockstream.info/api"],
            "calendars": ["https://a.pool.opentimestamps.org"],
            "tsaUrl": "",
        }),
    )
    .unwrap_err();
    assert_eq!(err.code, "input");
    assert!(err.message.contains("At least two block explorers"), "{}", err.message);

    let err = invoke(
        &webview,
        "update_settings",
        serde_json::json!({
            "explorers": ["http://example.com", "https://mempool.space/api"],
            "calendars": ["https://a.pool.opentimestamps.org"],
            "tsaUrl": "",
        }),
    )
    .unwrap_err();
    assert_eq!(err.code, "input");

    let saved = invoke_ok(
        &webview,
        "update_settings",
        serde_json::json!({
            "explorers": ["https://blockstream.info/api", "https://mempool.space/api"],
            "calendars": ["https://a.pool.opentimestamps.org"],
            "tsaUrl": "",
        }),
    );
    assert_eq!(saved["explorers"].as_array().unwrap().len(), 2);

    // Lock and unlock.
    assert_eq!(invoke_ok(&webview, "lock", serde_json::json!({})), true);
    let status = invoke_ok(&webview, "get_status", serde_json::json!({}));
    assert_eq!(status["unlocked"], false);
    assert_eq!(status["fingerprint"], serde_json::Value::Null);
    let err = invoke(&webview, "list_projects", serde_json::json!({})).unwrap_err();
    assert_eq!(err.code, "locked");

    let err = invoke(&webview, "unlock", serde_json::json!({ "passphrase": "wrong passphrase!!" })).unwrap_err();
    assert_eq!(err.code, "unlock");
    let unlocked = invoke_ok(&webview, "unlock", serde_json::json!({ "passphrase": PASS }));
    assert_eq!(unlocked["fingerprint"], fingerprint);
    let projects = invoke_ok(&webview, "list_projects", serde_json::json!({}));
    assert_eq!(projects.as_array().unwrap().len(), 1);

    // Creating a second identity over an existing vault is refused.
    let err = invoke(&webview, "create_vault", serde_json::json!({ "passphrase": PASS })).unwrap_err();
    assert_eq!(err.code, "exists");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else if path.file_name().and_then(|n| n.to_str()) != Some("lock") {
                out.push(path);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// RFC 3161: a throw-away authority on localhost, reached through the real command
// ---------------------------------------------------------------------------

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl must run");
    assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

struct Authority {
    dir: PathBuf,
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Authority {
    fn start(dir: PathBuf) -> Self {
        fs::create_dir_all(&dir).unwrap();
        let d = dir.as_path();
        let key: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];
        let ca = [
            &["req", "-x509"][..],
            key,
            &["-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30", "-subj", "/CN=Test Root"],
        ]
        .concat();
        openssl(d, &ca);
        let csr = [&["req"][..], key, &["-nodes", "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=Test TSA"]].concat();
        openssl(d, &csr);
        fs::write(
            d.join("ext"),
            "extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n",
        )
        .unwrap();
        openssl(
            d,
            &[
                "x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "tsa.pem",
                "-days", "30", "-extfile", "ext",
            ],
        );
        fs::write(d.join("serial"), "01\n").unwrap();
        fs::write(
            d.join("ts.cnf"),
            "[tsa]\ndefault_tsa=t\n[t]\nserial=serial\nsigner_cert=tsa.pem\nsigner_key=tsa.key\ncerts=ca.pem\nsigner_digest=sha256\ndefault_policy=1.2.3.4\ndigests=sha256\nes_cert_id_alg=sha256\n",
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread_dir = dir.clone();
        let thread = std::thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = serve(&mut stream, &thread_dir);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { dir, port, stop, thread: Some(thread) }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn ca_pem(&self) -> PathBuf {
        self.dir.join("ca.pem")
    }
}

impl Drop for Authority {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(stream: &mut TcpStream, dir: &Path) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let lower = headers.to_lowercase();
    let length: usize = lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
        .unwrap_or(0);
    if lower.contains("expect: 100-continue") {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    fs::write(dir.join("q.tsq"), &body[..body.len().min(length)])?;
    openssl(dir, &["ts", "-reply", "-config", "ts.cnf", "-queryfile", "q.tsq", "-out", "r.tsr"]);
    let reply = fs::read(dir.join("r.tsr"))?;
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&reply)?;
    stream.flush()?;
    Ok(())
}

#[test]
fn rfc3161_timestamp_makes_a_bundle_valid_only_with_the_trusted_root() {
    if !openssl_available() {
        eprintln!("skipping RFC 3161 command test: openssl is not available");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let authority = Authority::start(tmp.path().join("tsa"));

    let state = AppState::new(tmp.path().join("appdata"));
    state.save_settings(&offline_settings()).unwrap();
    let app = mock_app(state.clone());
    let webview = mock_webview(&app);

    let created = invoke_ok(&webview, "create_vault", serde_json::json!({ "passphrase": PASS }));
    let fingerprint = created["fingerprint"].as_str().unwrap().to_string();

    let folder = make_project(tmp.path());
    let registered = invoke_ok(
        &webview,
        "register",
        serde_json::json!({
            "project": "tsa-demo",
            "message": "timestamped",
            "files": [],
            "folders": [folder.to_string_lossy()],
        }),
    );
    let head = registered["head"].as_str().unwrap().to_string();

    // Adding the RFC 3161 timestamp goes through the real HTTP command path.
    invoke_ok(
        &webview,
        "add_timestamp",
        serde_json::json!({ "head": head, "url": authority.url() }),
    );

    let detail = invoke_ok(&webview, "version_detail", serde_json::json!({ "head": head }));
    assert_eq!(detail["version"]["evidence"], "anchored");
    let proofs = detail["proofs"].as_array().unwrap();
    assert!(proofs.iter().any(|p| p["anchor"] == "rfc3161" && p["status"] == "timestamp"), "{proofs:?}");

    let bundle_path = tmp.path().join("tsa-bundle.zip");
    let bundle_str = bundle_path.to_string_lossy().to_string();
    invoke_ok(
        &webview,
        "export_bundle",
        serde_json::json!({ "head": head, "only": null, "location": bundle_str }),
    );

    // Without the trusted root the token cannot be judged: UNVERIFIABLE, not VALID.
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(&bundle_str, Some(&fingerprint), "none", vec![], None),
    ));
    assert_eq!(res["report"]["verdict"], "UNVERIFIABLE");
    assert!(res["report"]["notes"].as_array().unwrap().iter().any(|n| n.as_str().is_some_and(|t| t.contains("no trusted authority certificate"))), "{:?}", res["report"]["notes"].as_array().unwrap());

    // With the root, a fingerprint and a new extraction folder: VALID.
    let extract_dir = tmp.path().join("extracted");
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(
            &bundle_str,
            Some(&fingerprint),
            "none",
            vec![authority.ca_pem().to_string_lossy().to_string()],
            Some(&extract_dir.to_string_lossy()),
        ),
    ));
    assert_eq!(res["report"]["verdict"], "VALID", "{:?} {:?}", res["report"]["problems"].as_array().unwrap(), res["report"]["notes"].as_array().unwrap());
    assert!(res["report"]["problems"].as_array().unwrap().is_empty());
    assert!(res["report"]["proven_time"].is_number());
    assert_eq!(res["report"]["time_source"].as_str(), Some("RFC 3161 timestamp authority"));
    assert_eq!(res["extracted_to"].as_str(), Some(extract_dir.to_string_lossy().as_ref()));
    assert_eq!(fs::read(extract_dir.join("proj/hello.txt")).unwrap(), b"hello world\n");
    assert_eq!(
        fs::read_to_string(extract_dir.join("proj/Übersicht – résumé.txt")).unwrap(),
        "Héllo wörld ✓"
    );

    // The same bundle without the fingerprint is UNVERIFIABLE even though the token is valid.
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(
            &bundle_str,
            None,
            "none",
            vec![authority.ca_pem().to_string_lossy().to_string()],
            None,
        ),
    ));
    assert_eq!(res["report"]["verdict"], "UNVERIFIABLE");
    assert!(res["report"]["proven_time"].is_number());

    // Tampering with a file keeps the bundle INVALID even with the right root and fingerprint.
    let original = fs::read(&bundle_path).unwrap();
    let tampered = rewrite_zip(&original, |name, data| {
        if name == "files/0" { Some(flip_first_byte(data)) } else { None }
    });
    let tampered_path = tmp.path().join("tsa-tampered.zip");
    fs::write(&tampered_path, &tampered).unwrap();
    let res = outcome(invoke_ok(
        &webview,
        "verify_bundle",
        verify_request(
            &tampered_path.to_string_lossy(),
            Some(&fingerprint),
            "none",
            vec![authority.ca_pem().to_string_lossy().to_string()],
            None,
        ),
    ));
    assert_eq!(res["report"]["verdict"], "INVALID");
    assert!(res["report"]["proven_time"].is_null());

    // Extracting into a folder that already exists is refused and never overwrites it.
    let err = invoke(
        &webview,
        "verify_bundle",
        verify_request(
            &bundle_str,
            Some(&fingerprint),
            "none",
            vec![authority.ca_pem().to_string_lossy().to_string()],
            Some(&extract_dir.to_string_lossy()),
        ),
    )
    .unwrap_err();
    assert_eq!(err.code, "input");
    assert!(err.message.contains("does not exist"), "{}", err.message);
    assert_eq!(fs::read(extract_dir.join("proj/hello.txt")).unwrap(), b"hello world\n");

    // A timestamp for an unknown version id is rejected.
    let err = invoke(
        &webview,
        "add_timestamp",
        serde_json::json!({ "head": "00".repeat(32), "url": authority.url() }),
    )
    .unwrap_err();
    assert_eq!(err.code, "not_found");
}

// ---------------------------------------------------------------------------
// Backup, restore, idle lock, devices
// ---------------------------------------------------------------------------

#[test]
fn backup_restore_idle_lock_and_devices() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::new(tmp.path().join("app-a"));
    state.save_settings(&offline_settings()).unwrap();
    let created = state.create_vault(PASS).unwrap();
    let words = created.words.clone();
    let fingerprint = created.fingerprint.clone();

    let folder = make_project(tmp.path());
    let registered = state
        .register("demo", "backup test", vec![], vec![folder.to_string_lossy().to_string()])
        .unwrap();
    let head = registered.head.clone();

    // Backup to a file, then restore into a second state (fresh device) with new passphrase.
    let backup_path = tmp.path().join("backup.bin");
    let saved = state.export_backup(&backup_path.to_string_lossy()).unwrap();
    assert!(saved.bytes > 0);
    assert!(saved.warnings.is_empty(), "{:?}", saved.warnings);
    assert!(state.check_vault(true).unwrap().is_empty());
    let backup_bytes = fs::read(&backup_path).unwrap();
    assert!(backup_bytes.starts_with(b"PSBK1"));
    assert!(!backup_bytes.windows(6).any(|w| w == b"hello "), "backup must be encrypted");

    let state_b = AppState::new(tmp.path().join("app-b"));
    let wrong_words = "abandon ".repeat(23) + "art";
    let err = state_b
        .restore_backup(&backup_path.to_string_lossy(), &wrong_words, NEW_PASS, false)
        .unwrap_err();
    assert_eq!(err.code, "words", "{err:?}");
    assert!(!state_b.has_vault());

    let restored = state_b
        .restore_backup(&backup_path.to_string_lossy(), &words, NEW_PASS, false)
        .unwrap();
    assert_eq!(restored.fingerprint, fingerprint);
    assert_ne!(restored.device_id, created.device_id, "restore enrols a fresh device key");
    let projects = state_b.list_projects().unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].versions[0].head, head);
    assert_eq!(projects[0].versions[0].evidence, "local");

    // The restored vault can export and the bundle verifies with the same fingerprint.
    let bundle_b = tmp.path().join("bundle-b.zip");
    state_b.export_bundle(&head, None, &bundle_b.to_string_lossy()).unwrap();
    let verified = state_b
        .verify_bundle(proofcore_gui_lib::VerifyRequest {
            bundle: bundle_b.to_string_lossy().to_string(),
            fingerprint: Some(fingerprint.clone()),
            header_source: "none".into(),
            headers_file: None,
            tsa_roots: vec![],
            revocations: vec![],
            extract_to: None,
        })
        .unwrap();
    assert_eq!(verified.report.verdict, proofcore::verify::Verdict::Unverifiable);
    assert_eq!(verified.report.identity.as_deref(), Some(fingerprint.as_str()));

    // Idle lock: after IDLE_LOCK_SECS without activity the vault is dropped.
    let now = proofcore::vault::now();
    state_b.touch_at(now.saturating_sub(proofcore_gui_lib::IDLE_LOCK_SECS + 1));
    assert!(state_b.lock_if_idle(now));
    assert!(!state_b.is_unlocked());
    assert_eq!(state_b.list_projects().unwrap_err().code, "locked");

    // Fresh activity prevents locking.
    state_b.unlock(NEW_PASS).unwrap();
    state_b.touch_at(now);
    assert!(!state_b.lock_if_idle(now + 60));
    assert!(state_b.is_unlocked());

    // Devices: two certified devices in state A after restoring? The restored vault has a new
    // device key; its device list shows the current device.
    let devices_b = state_b.list_devices().unwrap();
    assert!(devices_b.iter().any(|d| d.current && d.id == restored.device_id));
    let devices_a = state.list_devices().unwrap();
    assert_eq!(devices_a.len(), 1);
    assert!(devices_a[0].current);
    assert!(!devices_a[0].revoked);

    // Revoking the current device requires the 24 words and writes a revocation file.
    let rev_path = tmp.path().join("revocation.cbor");
    let err = state.revoke_device(&wrong_words, &devices_a[0].id, &rev_path.to_string_lossy()).unwrap_err();
    assert_eq!(err.code, "words");
    let rev = state
        .revoke_device(&words, &devices_a[0].id, &rev_path.to_string_lossy())
        .unwrap();
    assert!(rev.bytes > 0);
    let devices_after = state.list_devices().unwrap();
    assert!(devices_after[0].revoked);
    // The revocation file can be saved again later.
    let rev_path_2 = tmp.path().join("revocation-2.cbor");
    state
        .save_revocation_file(&devices_a[0].id, &rev_path_2.to_string_lossy())
        .unwrap();
    assert_eq!(fs::read(&rev_path).unwrap(), fs::read(&rev_path_2).unwrap());

    // Restoring over an existing vault is refused unless explicitly allowed.
    let state_c = AppState::new(tmp.path().join("app-c"));
    state_c.save_settings(&offline_settings()).unwrap();
    state_c.create_vault(PASS).unwrap();
    // Restore is only offered while the vault is locked.
    assert_eq!(
        state_c.restore_backup(&backup_path.to_string_lossy(), &words, NEW_PASS, false).unwrap_err().code,
        "input"
    );
    state_c.lock();
    let err = state_c
        .restore_backup(&backup_path.to_string_lossy(), &words, NEW_PASS, false)
        .unwrap_err();
    assert_eq!(err.code, "exists");
    let replaced = state_c
        .restore_backup(&backup_path.to_string_lossy(), &words, NEW_PASS, true)
        .unwrap();
    assert_eq!(replaced.fingerprint, fingerprint);
    let kept_aside = fs::read_dir(tmp.path().join("app-c"))
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("vault.previous-"));
    assert!(kept_aside, "the previous vault folder must be kept aside, not deleted");
}


#[test]
fn check_vault_reports_damage_backup_warns_and_unfinished_restore_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let state = AppState::new(tmp.path().join("app-a"));
    state.save_settings(&offline_settings()).unwrap();
    let created = state.create_vault(PASS).unwrap();
    let folder = make_project(tmp.path());
    state
        .register("demo", "health test", vec![], vec![folder.to_string_lossy().to_string()])
        .unwrap();
    assert!(state.check_vault(false).unwrap().is_empty());
    assert!(state.check_vault(true).unwrap().is_empty());

    let backup_path = tmp.path().join("backup.bin");
    let saved = state.export_backup(&backup_path.to_string_lossy()).unwrap();
    assert!(saved.warnings.is_empty());

    // Remove one stored blob: both the health check and the next backup must report it.
    let blob_dir = state.vault_dir().join("blobs");
    let blob = fs::read_dir(&blob_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::remove_file(&blob).unwrap();
    assert!(!state.check_vault(true).unwrap().is_empty());
    let broken_path = tmp.path().join("incomplete.bin");
    let incomplete = state.export_backup(&broken_path.to_string_lossy()).unwrap();
    assert!(!incomplete.warnings.is_empty());
    assert!(incomplete.warnings.iter().any(|w| w.contains("damaged or missing")));

    // A restore interrupted after creating its draft can be retried without "replace existing".
    let state_b = AppState::new(tmp.path().join("app-b"));
    state_b.save_settings(&offline_settings()).unwrap();
    fs::create_dir_all(state_b.vault_dir()).unwrap();
    fs::write(state_b.vault_dir().join("unfinished"), b"").unwrap();
    let restored = state_b
        .restore_backup(&backup_path.to_string_lossy(), &created.words, NEW_PASS, false)
        .unwrap();
    assert_eq!(restored.fingerprint, created.fingerprint);
    assert!(state_b.check_vault(true).unwrap().is_empty());
}
