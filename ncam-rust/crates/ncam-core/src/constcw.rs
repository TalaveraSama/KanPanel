//! Constant-code-word reader, ported from `module-constcw.c`.
//!
//! The C module parses a text file with one line per service:
//!
//! ```text
//! # comment
//! CAID:PROVID:SID:PMTPID:ECMPID:VPID:CW0 CW1 ... CW15
//! CAID:PROVID:SID:PMTPID:ECMPID::CW0 CW1 ... CW15
//! ```
//!
//! `constcw_analyse_file()` first tries the 21 field layout (empty VPID) and
//! falls back to the 22 field one, then matches with the "0 means wildcard"
//! rules from the C code.

/// One parsed line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstCwEntry {
    pub caid: u16,
    pub provid: u32,
    pub sid: u16,
    pub pmtpid: u16,
    pub ecmpid: u16,
    pub vpid: u32,
    pub cw: [u8; 16],
}

/// The lookup key used by `constcw_analyse_file()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EcmRequest {
    pub caid: u16,
    pub prid: u32,
    pub srvid: u16,
    pub pmtpid: u16,
    pub vpid: u32,
    pub pid: u16,
}

fn parse_hex<T: TryFrom<u64>>(s: &str) -> Option<T> {
    let v = u64::from_str_radix(s, 16).ok()?;
    T::try_from(v).ok()
}

/// Parse one non-comment line.  Returns `None` for lines that do not match
/// either of NCam's two `sscanf` layouts.
pub fn parse_line(line: &str) -> Option<ConstCwEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let (head, tail) = line.split_once(':')?;
    // The two layouts differ in one field: `...:ECMPID::` vs `...:ECMPID:VPID:`.
    // Split from the right so the 16 CW bytes are taken last.
    let mut fields: Vec<&str> = head.split(':').collect();
    let mut rest = tail;

    // Collect colon separated fields until the first one that contains spaces
    // (the CW list) - that mirrors the fixed width `%4x:%6x:%4x:%4x:%4x`.
    while let Some((next, remainder)) = rest.split_once(':') {
        fields.push(next);
        rest = remainder;
        if fields.len() > 6 {
            break;
        }
    }

    let cw_text = rest.trim();
    let mut cw = [0u8; 16];
    let mut count = 0;
    for token in cw_text.split_whitespace() {
        if count >= 16 {
            return None;
        }
        cw[count] = u8::from_str_radix(token, 16).ok()?;
        count += 1;
    }
    if count != 16 {
        return None;
    }

    // 6 fields -> CAID:PROVID:SID:PMTPID:ECMPID:VPID:CWs
    // 6 fields with an empty last one -> `...:ECMPID::CWs` (VPID absent, 0)
    // 5 fields -> `...:ECMPID:CWs` (also VPID 0)
    //
    // NCam distinguishes these with two `sscanf` layouts (`%4x:%6x:%4x:%4x:
    // %4x::%2x...` and `%4x:%6x:%4x:%4x:%4x:%4x:%2x...`); an empty field is
    // how the first one represents a missing VPID, so it must map to 0 rather
    // than fail the hex parse.
    let vpid_field = fields.get(5).copied().unwrap_or("").trim();
    let vpid = if vpid_field.is_empty() {
        0
    } else {
        parse_hex::<u32>(vpid_field)?
    };

    let (caid, provid, sid, pmtpid, ecmpid) = match fields.len() {
        5 | 6 => (
            parse_hex::<u16>(fields[0])?,
            parse_hex::<u32>(fields[1])?,
            parse_hex::<u16>(fields[2])?,
            parse_hex::<u16>(fields[3])?,
            parse_hex::<u16>(fields[4])?,
        ),
        _ => return None,
    };

    Some(ConstCwEntry {
        caid,
        provid,
        sid,
        pmtpid,
        ecmpid,
        vpid,
        cw,
    })
}

impl ConstCwEntry {
    /// The match expression from `constcw_analyse_file()`, including the
    /// "0 means wildcard" semantics on both sides.
    pub fn matches(&self, req: &EcmRequest) -> bool {
        self.caid == req.caid
            && self.sid == req.srvid
            && (self.provid == 0 || self.provid == req.prid)
            && (self.pmtpid == 0 || req.pmtpid == 0 || self.pmtpid == req.pmtpid)
            && (self.vpid == 0 || req.vpid == 0 || self.vpid == req.vpid)
            && (self.ecmpid == 0 || req.pid == 0 || self.ecmpid == req.pid)
    }
}

/// In-memory replacement for the `constcw.list` file.
#[derive(Debug, Clone, Default)]
pub struct ConstCw {
    entries: Vec<ConstCwEntry>,
}

impl ConstCw {
    pub fn parse(text: &str) -> ConstCw {
        ConstCw {
            entries: text.lines().filter_map(parse_line).collect(),
        }
    }

    pub fn from_file(path: &str) -> std::io::Result<ConstCw> {
        Ok(ConstCw::parse(&std::fs::read_to_string(path)?))
    }

    /// Returns the first matching CW, exactly like the C loop (which closes
    /// the file and returns at the first hit).
    pub fn lookup(&self, req: &EcmRequest) -> Option<&[u8; 16]> {
        self.entries
            .iter()
            .find(|e| e.matches(req))
            .map(|e| &e.cw)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "\
# CAID:PROVID:SID:PMTPID:ECMPID:VPID:CW...
0B02:000000:0001:0100:0101:0000:00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
0B02:000001:0002:0100:0102::11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F 20
1830:000000:0003:0100:0103:0000:AA BB CC DD EE FF 00 11 22 33 44 55 66 77 88 99
";

    #[test]
    fn parses_both_layouts() {
        let ccw = ConstCw::parse(FILE);
        assert_eq!(ccw.len(), 3);
        let text: Vec<_> = FILE.lines().filter_map(parse_line).collect();
        assert_eq!(text[0].vpid, 0);
        assert_eq!(text[1].vpid, 0, "empty field layout keeps vpid 0");
        assert_eq!(text[0].cw[0], 0x00);
        assert_eq!(text[0].cw[15], 0x0F);
        assert_eq!(text[2].cw[0], 0xAA);
    }

    #[test]
    fn lookup_honours_wildcards() {
        let ccw = ConstCw::parse(FILE);
        let hit = ccw
            .lookup(&EcmRequest {
                caid: 0x0B02,
                prid: 0,
                srvid: 1,
                pmtpid: 0,
                vpid: 0,
                pid: 0,
            })
            .expect("entry with wildcard pid/pmtpid/vpid");
        assert_eq!(hit[1], 0x01);

        let miss = ccw.lookup(&EcmRequest {
            caid: 0x0B02,
            prid: 0,
            srvid: 9,
            pmtpid: 0,
            vpid: 0,
            pid: 0,
        });
        assert!(miss.is_none());
    }

    #[test]
    fn wrong_byte_count_is_rejected() {
        assert!(parse_line("0B02:000000:0001:0100:0101:0000:00 01 02").is_none());
    }
}
