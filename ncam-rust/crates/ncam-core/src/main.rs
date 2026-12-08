//! `ncamd` - NCam's Newcamd server, rewritten in Rust.
//!
//! Usage:
//! ```text
//! ncamd [config]            # default: ncam.conf / /var/etc/ncam.conf
//! ncamd --check [config]    # parse the config and exit
//! ncamd --version
//! ```
//!
//! The daemon implements the server side of the Newcamd 5.24/5.25 protocol
//! (login, card data, ECM, EMM, keepalive) and a constant-code-word reader.
//! It is the Rust counterpart of NCam's `newcamd` module and `constcw` reader;
//! the DES, MD5 and framing layers are bit-compatible with the C code.

use std::sync::{Arc, Mutex};

mod config;
mod constcw;
mod server;

use config::Config;
use constcw::ConstCw;

fn usage() -> ! {
    eprintln!(
        "ncamd {} - NCam Newcamd server in Rust\n\
         usage: ncamd [options] [config]\n\
         \n\
         options:\n\
           -c, --config <file>  configuration file (default: ncam.conf)\n\
           -k, --check          parse the configuration and exit\n\
           -h, --help           show this help\n\
           -V, --version        show the version\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut path: Option<String> = None;
    let mut check = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => usage(),
            "-V" | "--version" => {
                println!("ncamd {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "-k" | "--check" => {
                check = true;
                i += 1;
            }
            "-c" | "--config" => {
                i += 1;
                path = args.get(i).cloned();
                if path.is_none() {
                    eprintln!("ncamd: --config needs a file name");
                    std::process::exit(2);
                }
                i += 1;
            }
            other if other.starts_with('-') => {
                eprintln!("ncamd: unknown option '{other}'");
                usage();
            }
            other => {
                path = Some(other.to_string());
                i += 1;
            }
        }
    }

    let path = path.unwrap_or_else(|| "ncam.conf".to_string());
    let cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ncamd: cannot load '{path}': {e}");
            std::process::exit(1);
        }
    };

    println!("ncamd {} using {path}", env!("CARGO_PKG_VERSION"));
    println!(
        "  accounts: {}  readers: {}  newcamd ports: {}",
        cfg.accounts.len(),
        cfg.readers.len(),
        cfg.newcamd.len()
    );

    if check {
        for port in &cfg.newcamd {
            println!(
                "  [newcamd] port {} key {}",
                port.port,
                port.key
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join("")
            );
        }
        return;
    }

    let constcw = load_constcw(&cfg);
    if constcw.is_empty() {
        println!("  constcw: no constant CW entries loaded");
    } else {
        println!("  constcw: {} entries", constcw.len());
    }

    let shared = Arc::new(Mutex::new(server::Shared {
        cfg: cfg.clone(),
        constcw,
    }));

    if cfg.newcamd.is_empty() {
        eprintln!("ncamd: no [newcamd] port configured, nothing to serve");
        std::process::exit(1);
    }

    // The C module can listen on several ports at once (`PORTLIST`); spawn one
    // thread per configured port and keep the main thread alive.
    let mut handles = Vec::new();
    for port in cfg.newcamd.clone() {
        let shared = Arc::clone(&shared);
        handles.push(std::thread::spawn(move || {
            if let Err(e) = server::serve(shared, port.port) {
                eprintln!("ncamd: port {}: {e}", port.port);
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}

/// Load the `constcw` reader device, if one is configured.
fn load_constcw(cfg: &Config) -> ConstCw {
    for reader in &cfg.readers {
        if reader.protocol == "constcw" && !reader.device.is_empty() {
            match ConstCw::from_file(&reader.device) {
                Ok(ccw) => return ccw,
                Err(e) => eprintln!("ncamd: constcw '{}': {e}", reader.device),
            }
        }
    }
    ConstCw::default()
}
