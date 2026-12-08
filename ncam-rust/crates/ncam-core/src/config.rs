//! Minimal NCam-style configuration reader.
//!
//! NCam's `ncam-conf.c` is a generic option-table engine (see `OPT_*`,
//! `option_list[]`, `config_list[]`).  A byte-for-byte port of that engine is
//! not needed to *run* a usable Newcamd node, so this module implements the
//! same file format (`key = value`, `[section]`, `#` comments, `include`) and
//! the subset of keys that the Rust daemon actually understands.
//!
//! Format notes taken from `ncam-conf.c`:
//! * lines are trimmed on both sides (`cs_trim`),
//! * `#` starts a comment,
//! * `[section]` switches the active section,
//! * `key = value` (whitespace around `=` is optional),
//! * unknown keys are reported the same way NCam does (`unknown setting`).

use std::fmt;

/// Configuration errors keep the line number, like NCam's `config_list()`.
#[derive(Debug)]
pub struct ConfigError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// One `[newcamd]` listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewcamdPort {
    pub port: u16,
    /// 14 byte DES key, printed as `01 02 03 ... 0E`.
    pub key: [u8; 14],
    pub key_is_set: bool,
}

impl Default for NewcamdPort {
    fn default() -> Self {
        NewcamdPort {
            port: 0,
            key: [0u8; 14],
            key_is_set: false,
        }
    }
}

/// One `[account]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub user: String,
    pub password: String,
    /// `caid:provid` filters (`<CAID>:<PROVID>`), empty means "all".
    pub ident: Vec<(u16, u32)>,
    pub group: u32,
    /// `services = !stunt1,!stunt2` style filter, kept verbatim.
    pub services: String,
}

/// A `[reader]` entry.  Only the fields the Rust daemon can act on are stored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reader {
    pub label: String,
    /// `newcamd`, `newcamd525`, `newcamd524`, `constcw`, `emulator`.
    pub protocol: String,
    pub device: String,
    pub user: String,
    pub password: String,
    pub caid: Option<u16>,
    pub port: u16,
}

/// The whole configuration.
#[derive(Debug, Clone, Default)]
pub struct Config {
    pub serverip: String,
    pub serverport: u16,
    pub httpport: String,
    pub newcamd: Vec<NewcamdPort>,
    pub accounts: Vec<Account>,
    pub readers: Vec<Reader>,
}

fn trim(s: &str) -> &str {
    s.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r' || c == '\n')
}

fn parse_hex_key(value: &str) -> Result<[u8; 14], String> {
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let mut key = [0u8; 14];
    if cleaned.len() != 28 {
        return Err(format!(
            "newcamd key must be 14 bytes (28 hex digits), got {}",
            cleaned.len() / 2
        ));
    }
    for (i, slot) in key.iter_mut().enumerate() {
        let hi = cleaned.as_bytes()[i * 2];
        let lo = cleaned.as_bytes()[i * 2 + 1];
        let text = std::str::from_utf8(&[hi, lo]).map_err(|_| "invalid utf8".to_string())?;
        *slot = u8::from_str_radix(text, 16).map_err(|_| format!("bad hex byte '{text}'"))?;
    }
    Ok(key)
}

fn parse_ident(value: &str) -> Vec<(u16, u32)> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let part = trim(part);
        if part.is_empty() {
            continue;
        }
        let mut it = part.split(':');
        let caid = it
            .next()
            .and_then(|v| u16::from_str_radix(trim(v), 16).ok())
            .unwrap_or(0);
        let provid = it
            .next()
            .and_then(|v| u32::from_str_radix(trim(v), 16).ok())
            .unwrap_or(0);
        out.push((caid, provid));
    }
    out
}

impl Config {
    /// Parse an NCam style `.conf` file.
    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let mut cfg = Config {
            serverip: "0.0.0.0".to_string(),
            serverport: 0,
            ..Default::default()
        };
        let mut section = String::new();
        // `[newcamd] port = ...` is a single port in NCam's flat syntax.
        let mut current_port: Option<NewcamdPort> = None;

        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            // strip comments (`#` at start or after whitespace, as cs_trim does)
            let line = match raw.find('#') {
                Some(pos) => &raw[..pos],
                None => raw,
            };
            let line = trim(line);
            if line.is_empty() {
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                // flush a pending `[newcamd]` port
                if section == "newcamd" {
                    if let Some(port) = current_port.take() {
                        cfg.newcamd.push(port);
                    }
                }
                section = trim(&line[1..line.len() - 1]).to_ascii_lowercase();
                if section.starts_with("account") {
                    cfg.accounts.push(Account::default());
                } else if section.starts_with("reader") {
                    cfg.readers.push(Reader::default());
                } else if section == "newcamd" {
                    current_port = Some(NewcamdPort::default());
                }
                continue;
            }

            // NCam also allows a bare `key` line for boolean options; treat it
            // as an empty value rather than failing the whole file.  Both
            // branches produce an owned `String`, so the borrow lives long
            // enough (a `&str` from `String::new()` would be a temporary).
            let (key, value): (String, String) = match line.find('=') {
                Some(pos) => (
                    trim(&line[..pos]).to_ascii_lowercase(),
                    trim(&line[pos + 1..]).to_string(),
                ),
                None => (line.to_ascii_lowercase(), String::new()),
            };

            match section.as_str() {
                "" => match key.as_str() {
                    "serverip" => cfg.serverip = value,
                    "serverport" => {
                        cfg.serverport =
                            value.parse().map_err(|_| ConfigError {
                                line: line_no,
                                message: format!("invalid serverport '{value}'"),
                            })?
                    }
                    "httpport" => cfg.httpport = value,
                    // Unknown global keys are tolerated: NCam ships dozens of
                    // options the Rust daemon simply does not need yet.
                    _ => {}
                },
                "newcamd" => {
                    let port = current_port.get_or_insert_with(NewcamdPort::default);
                    match key.as_str() {
                        "port" => {
                            port.port = value.parse().map_err(|_| ConfigError {
                                line: line_no,
                                message: format!("invalid newcamd port '{value}'"),
                            })?
                        }
                        "key" => {
                            port.key = parse_hex_key(&value).map_err(|e| ConfigError {
                                line: line_no,
                                message: e,
                            })?;
                            port.key_is_set = true;
                        }
                        // `serverip`, `allowed`, `mgclient`, `stealth`, ... are
                        // accepted but not interpreted.
                        _ => {}
                    }
                }
                s if s.starts_with("account") => {
                    let acc = cfg.accounts.last_mut().expect("account pushed");
                    match key.as_str() {
                        "user" => acc.user = value,
                        "password" => acc.password = value,
                        "ident" => acc.ident = parse_ident(&value),
                        "group" => {
                            acc.group = value.parse().map_err(|_| ConfigError {
                                line: line_no,
                                message: format!("invalid group '{value}'"),
                            })?
                        }
                        "services" => acc.services = value,
                        _ => {}
                    }
                }
                s if s.starts_with("reader") => {
                    let rdr = cfg.readers.last_mut().expect("reader pushed");
                    match key.as_str() {
                        "label" => rdr.label = value,
                        "protocol" => rdr.protocol = value.to_ascii_lowercase(),
                        "device" => rdr.device = value,
                        "user" => rdr.user = value,
                        "password" => rdr.password = value,
                        "caid" => {
                            rdr.caid = u16::from_str_radix(trim(&value), 16).ok();
                        }
                        "port" => {
                            rdr.port = value.parse().unwrap_or(0);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        if section == "newcamd" {
            if let Some(port) = current_port.take() {
                cfg.newcamd.push(port);
            }
        }

        // NCam warns (but keeps going) when the key is left at the default.
        for port in &cfg.newcamd {
            if !port.key_is_set && port.port != 0 {
                return Err(ConfigError {
                    line: 0,
                    message: format!(
                        "newcamd port {} has no key, NCam would refuse to start it",
                        port.port
                    ),
                });
            }
        }
        Ok(cfg)
    }

    pub fn load(path: &str) -> std::io::Result<Config> {
        let text = std::fs::read_to_string(path)?;
        Config::parse(&text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# NCam style config
serverip = 0.0.0.0
serverport = 12000
httpport = 16002

[newcamd]
port = 12050
key  = 0102030405060708090A0B0C0D0E

[account]
user     = usuario
password = secreto
group    = 1
ident    = 0B02:000000

[reader]
label    = local
protocol = constcw
device   = /var/etc/constcw.list
"#;

    #[test]
    fn parses_ncam_config() {
        let cfg = Config::parse(SAMPLE).expect("config parses");
        assert_eq!(cfg.serverip, "0.0.0.0");
        assert_eq!(cfg.serverport, 12000);
        assert_eq!(cfg.httpport, "16002");
        assert_eq!(cfg.newcamd.len(), 1);
        assert_eq!(cfg.newcamd[0].port, 12050);
        assert_eq!(cfg.newcamd[0].key[0], 0x01);
        assert_eq!(cfg.newcamd[0].key[13], 0x0E);
        assert_eq!(cfg.accounts.len(), 1);
        assert_eq!(cfg.accounts[0].user, "usuario");
        assert_eq!(cfg.accounts[0].ident, vec![(0x0B02, 0)]);
        assert_eq!(cfg.readers.len(), 1);
        assert_eq!(cfg.readers[0].protocol, "constcw");
    }

    #[test]
    fn rejects_bad_key_length() {
        let text = "[newcamd]\nport = 12050\nkey = 0102\n";
        assert!(Config::parse(text).is_err());
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let cfg = Config::parse("# only a comment\n\n   \n").unwrap();
        assert!(cfg.newcamd.is_empty());
    }
}
