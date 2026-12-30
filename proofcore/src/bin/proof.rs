//! Deliberately small command-line front end. Secrets are read from the terminal or the
//! environment, never from arguments.
use clap::{Parser, Subcommand};
use proofcore::anchors::bitcoin::{Explorers, HeaderSource, TrustedHeaders, DEFAULT_EXPLORERS};
use proofcore::anchors::{ots, tsa, UreqHttp};
use proofcore::vault::{now, Input, Vault, MIN_PASSPHRASE};
use proofcore::verify::{verify, Policy, Verdict};
use proofcore::{backup, Error, Result};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "proof", about = "Prove that files existed, unchanged, since a date")]
struct Cli {
    #[arg(long, env = "PROOF_VAULT", default_value = "vault")]
    vault: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new identity
    Init,
    /// Fingerprint, device id, network state
    Info,
    /// Register files or folders as a new version of a project
    Register {
        #[arg(long)]
        project: String,
        #[arg(short, long, default_value = "")]
        message: String,
        paths: Vec<PathBuf>,
    },
    /// Show projects and versions as JSON
    List,
    /// Check the Bitcoin network and update the registration state
    Network {
        #[arg(long)]
        explorer: Vec<String>,
    },
    /// Send pending digests to the OpenTimestamps calendars
    Anchor {
        #[arg(long)]
        calendar: Vec<String>,
        /// Also resubmit what was already submitted
        #[arg(long)]
        again: bool,
    },
    /// List this identity's devices
    Devices,
    /// Collect Bitcoin confirmations (run some hours after `anchor`)
    Upgrade {
        /// Also trust this exact calendar address
        #[arg(long)]
        calendar: Vec<String>,
        #[arg(long)]
        explorer: Vec<String>,
    },
    /// Add an RFC 3161 timestamp
    Tsa {
        id: String,
        #[arg(long)]
        url: String,
    },
    /// Write a proof bundle
    Export {
        head: String,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        only: Vec<String>,
    },
    /// Check a bundle (needs no vault)
    Verify {
        bundle: PathBuf,
        /// The owner's fingerprint, as given to you earlier
        #[arg(long)]
        fingerprint: Option<String>,
        /// Block headers you obtained yourself
        #[arg(long)]
        headers: Option<PathBuf>,
        /// Ask public block explorers instead
        #[arg(long)]
        online: bool,
        /// Explorer to ask with --online (give at least two)
        #[arg(long)]
        explorer: Vec<String>,
        #[arg(long)]
        tsa_root: Vec<PathBuf>,
        #[arg(long)]
        revocation: Vec<PathBuf>,
        /// Write the verified files to this new folder
        #[arg(long)]
        extract: Option<PathBuf>,
        #[arg(long)]
        min_difficulty: Option<f64>,
    },
    /// Co-sign another person's version id
    Witness {
        head: String,
        #[arg(short, long)]
        out: PathBuf,
    },
    AddWitness {
        file: PathBuf,
    },
    /// Revoke a device (needs the recovery words)
    Revoke {
        cert_id: String,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Write revocation files with the timestamps they have by now
    Revocations {
        #[arg(short, long)]
        out_dir: PathBuf,
    },
    /// Commit to current evidence so it can be timestamped again
    Renew {
        head: String,
    },
    Backup {
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Restore a backup into --vault (needs the recovery words)
    Restore {
        file: PathBuf,
    },
}

fn secret(var: &str, prompt: &str) -> Result<String> {
    match std::env::var(var) {
        Ok(v) => Ok(v),
        Err(_) => Ok(rpassword::prompt_password(format!("{prompt}: "))?),
    }
}
fn passphrase() -> Result<String> {
    secret("PROOF_PASSPHRASE", &format!("Passphrase (min {MIN_PASSPHRASE})"))
}
/// A new passphrase typed by hand is asked twice: a typo would lock the vault.
fn new_passphrase() -> Result<String> {
    let first = passphrase()?;
    if std::env::var_os("PROOF_PASSPHRASE").is_none() && rpassword::prompt_password("Repeat passphrase: ")? != first {
        return Err(Error::Input("passphrases differ".into()));
    }
    Ok(first)
}
fn words() -> Result<String> {
    secret("PROOF_WORDS", "24 recovery words")
}

/// Collect regular files. Symbolic links are refused rather than silently skipped.
fn collect(path: &Path, name: String, out: &mut Vec<Input>) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_file() {
        out.push(Input::file(name, path.to_owned()));
    } else if meta.is_dir() {
        for e in std::fs::read_dir(path)? {
            let e = e?;
            let child = e.file_name().into_string().map_err(|_| Error::Input("file name is not UTF-8".into()))?;
            collect(&e.path(), format!("{name}/{child}"), out)?;
        }
    } else {
        return Err(Error::Input(format!("{} is a link or special file", path.display())));
    }
    Ok(())
}

fn explorers(urls: Vec<String>) -> Explorers {
    let urls = if urls.is_empty() { DEFAULT_EXPLORERS.map(String::from).to_vec() } else { urls };
    Explorers { http: Box::new(UreqHttp::default()), urls }
}

fn new_file(path: &Path) -> Result<BufWriter<File>> {
    Ok(BufWriter::new(File::options().write(true).create_new(true).open(path)?))
}

fn run(cli: Cli) -> Result<u8> {
    let http = UreqHttp::default();
    match cli.cmd {
        Cmd::Verify { bundle, fingerprint, headers, online, explorer, tsa_root, revocation, extract, min_difficulty } => {
            let source: Option<Box<dyn HeaderSource>> = match headers {
                Some(p) => Some(Box::new(TrustedHeaders::parse(&std::fs::read_to_string(p)?)?)),
                None if online => Some(Box::new(explorers(explorer))),
                None => None,
            };
            let mut policy = Policy { headers: source.as_deref(), ..Policy::default() };
            if let Some(f) = fingerprint {
                let f = hex::decode(f.replace([' ', ':', '-'], "")).map_err(|_| Error::Input("fingerprint".into()))?;
                policy.fingerprint = Some(f.try_into().map_err(|_| Error::Input("fingerprint length".into()))?);
            }
            for p in tsa_root {
                policy.tsa_roots.extend(tsa::load_roots(&std::fs::read(p)?)?);
            }
            for p in revocation {
                policy.revocations.push(std::fs::read(p)?);
            }
            if let Some(d) = min_difficulty {
                policy.min_difficulty = d;
            }
            let report = verify(BufReader::new(File::open(bundle)?), &policy, extract.as_deref());
            println!("{}", serde_json::to_string_pretty(&report).map_err(|_| Error::Format("json".into()))?);
            return Ok(match report.verdict {
                Verdict::Valid => 0,
                Verdict::Invalid => 1,
                Verdict::Pending => 3,
                Verdict::Unverifiable => 4,
            });
        }
        Cmd::Init => {
            let (v, w) = Vault::create(&cli.vault, &new_passphrase()?)?;
            println!("Write these 24 words on paper. They are shown only now:\n\n{}\n", w.as_str());
            println!("Give this fingerprint to whoever will verify your work:\n{}", v.fingerprint());
        }
        Cmd::Restore { file } => {
            let v = backup::restore(BufReader::new(File::open(file)?), &words()?, &cli.vault, &new_passphrase()?)?;
            println!("restored; identity {}", v.fingerprint());
        }
        cmd => {
            let mut v = Vault::open(&cli.vault, &passphrase()?)?;
            match cmd {
                Cmd::Info => println!(
                    "fingerprint: {}\ndevice:      {}\nnetwork:     {:?}",
                    v.fingerprint(),
                    v.device_cert_id()?,
                    v.network_state()
                ),
                Cmd::Register { project, message, paths } => {
                    let mut inputs = Vec::new();
                    for p in &paths {
                        let name = std::fs::canonicalize(p)?
                            .file_name()
                            .and_then(|n| n.to_str())
                            .ok_or_else(|| Error::Input("file name".into()))?
                            .to_owned();
                        collect(p, name, &mut inputs)?;
                    }
                    println!("{}", v.register(&project, inputs, &message)?);
                }
                Cmd::Devices => println!(
                    "{}",
                    serde_json::to_string_pretty(&v.devices()?).map_err(|_| Error::Format("json".into()))?
                ),
                Cmd::List => println!(
                    "{}",
                    serde_json::to_string_pretty(&v.projects()?).map_err(|_| Error::Format("json".into()))?
                ),
                Cmd::Network { explorer } => {
                    let times = explorers(explorer).newest_block_times();
                    println!("{} sources answered; state: {:?}", times.len(), v.update_network(&times, now())?);
                }
                Cmd::Anchor { calendar, again } => {
                    let calendars =
                        if calendar.is_empty() { ots::DEFAULT_CALENDARS.map(String::from).to_vec() } else { calendar };
                    for r in v.anchor(&http, &calendars, again)? {
                        println!("{} {}", r.id, r.error.unwrap_or_else(|| "submitted".into()));
                    }
                }
                Cmd::Upgrade { calendar, explorer } => {
                    let n = v.upgrade(&http, Some(&explorers(explorer)), &calendar)?;
                    println!("{n} proofs gained new data");
                }
                Cmd::Tsa { id, url } => v.add_tsa(&http, &url, &id)?,
                Cmd::Export { head, out, only } => {
                    let mut w = new_file(&out)?;
                    v.export(&head, (!only.is_empty()).then_some(&only), &mut w)?;
                    w.flush()?;
                    eprintln!("note: the bundle contains your files unencrypted");
                }
                Cmd::Witness { head, out } => new_file(&out)?.write_all(&v.witness(&head)?)?,
                Cmd::AddWitness { file } => println!("witness {}", v.add_witness(&std::fs::read(file)?)?),
                Cmd::Revoke { cert_id, out } => new_file(&out)?.write_all(&v.revoke(&words()?, &cert_id)?)?,
                Cmd::Revocations { out_dir } => {
                    std::fs::create_dir_all(&out_dir)?;
                    for (i, f) in v.revocation_files()?.iter().enumerate() {
                        std::fs::write(out_dir.join(format!("revocation-{i}.cbor")), f)?;
                    }
                }
                Cmd::Renew { head } => println!("{}", v.renew(&head)?),
                Cmd::Backup { out } => {
                    let mut w = new_file(&out)?;
                    backup::create(&v, &mut w)?;
                    w.flush()?;
                }
                Cmd::Init | Cmd::Restore { .. } | Cmd::Verify { .. } => unreachable!("handled above"),
            }
        }
    }
    Ok(0)
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code.into(),
        Err(e) => {
            eprintln!("error: {e}");
            2.into()
        }
    }
}
