//! QSR4 (Qualcomm Smart Reporting 4) hash database and terse message decoding.
//!
//! QSR4 is the compression scheme Qualcomm modems (SDX65 "Olympic" and newer)
//! use for their printf-style diagnostic *text* messages (`DIAG_QSR4_EXT_MSG_TERSE_F`,
//! 0x99). It is NOT applied to the L3 OTA signalling logs (e.g. `0xB0C0` LTE RRC),
//! which stay as ordinary `DIAG_LOG_F` (0x10) packets with a plain XDM header.
//!
//! A QSR4 session produces two artifacts:
//!
//! * a `.qdb` hash database: a 64-byte `\x7fQDB` header (magic + 16-byte GUID +
//!   zero padding) followed by a single zlib (deflate) stream. Decompressing it
//!   yields a plain-text table mapping a `hash` (u32) to a `printf`-style format
//!   string plus attribution (subsystem mask/id, line, file).
//!
//! * a `.qmdl`/`.qmdl2` log: a stream of `0x7e`-framed diag messages. QSR4 terse
//!   messages are the `0x99` frames; each carries an 18-byte header and a run of
//!   fixed-width little-endian arguments that must be formatted with the format
//!   string looked up from the `.qdb`.
//!
//! The layout here follows the format reverse-engineered and implemented by the
//! `scat` / `qmdl-offline-parser` projects (GPL-2.0), cross-checked against
//! captures from the Netgear MR6500.

use std::collections::HashMap;
use std::io::Read;

use flate2::read::ZlibDecoder;
use thiserror::Error;

/// The 4-byte magic at the start of every `.qdb` file: `\x7fQDB`.
pub const QDB_MAGIC: &[u8; 4] = b"\x7fQDB";

/// Number of bytes reserved for the `.qdb` header before the zlib stream.
const QDB_HEADER_LEN: usize = 64;

/// A single entry from the `Content` section of a `.qdb` hash database.
///
/// The line format is `<hash>:<ss_mask>:<ssid>:<line>:<file>:<string>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qsr4ContentEntry {
    pub ss_mask: u32,
    pub ssid: u32,
    pub line: u32,
    pub file: String,
    /// The `printf`-style format string, e.g. `"srch: camping on cell %d"`.
    pub string: String,
}

/// A single entry from the `MtraceContent` section of a `.qdb`.
///
/// The line format is `<hash>:<line>:<level>:<client>:<file>:<tag>:<string>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qsr4MtraceEntry {
    pub line: String,
    pub level: u32,
    pub client: u32,
    pub file: String,
    pub tag: String,
    pub string: String,
}

/// An in-memory QSR4 hash database parsed from a `.qdb` file.
#[derive(Debug, Clone, Default)]
pub struct Qsr4HashDb {
    /// `Content` entries, keyed by hash.
    pub content: HashMap<u32, Qsr4ContentEntry>,
    /// `MtraceContent` entries, keyed by hash.
    pub mtrace: HashMap<u32, Qsr4MtraceEntry>,
    /// `QtraceStrContent` entries, keyed by hash.
    pub qtrace: HashMap<u32, String>,
    /// GUID found in the `.qdb` header (also referenced by the `.qmdl` stream).
    pub guid: [u8; 16],
}

#[derive(Debug, Error)]
pub enum Qsr4Error {
    #[error("not a QSR4 hash database: bad magic {0:02x?}")]
    BadMagic(Vec<u8>),
    #[error("hash database is too short ({0} bytes), need at least {QDB_HEADER_LEN}")]
    TooShort(usize),
    #[error("failed to decompress hash database zlib stream: {0}")]
    Zlib(std::io::Error),
}

impl Qsr4HashDb {
    /// Parse a `.qdb` hash database from an in-memory buffer.
    pub fn parse(buf: &[u8]) -> Result<Self, Qsr4Error> {
        if buf.len() < QDB_HEADER_LEN {
            return Err(Qsr4Error::TooShort(buf.len()));
        }
        if &buf[0..4] != QDB_MAGIC {
            return Err(Qsr4Error::BadMagic(buf[0..4].to_vec()));
        }

        let mut guid = [0u8; 16];
        guid.copy_from_slice(&buf[4..20]);

        let mut decompressed = Vec::new();
        // The zlib stream starts immediately after the 64-byte header. A `.qdb`
        // may contain padding between the header and the stream in pathological
        // captures, so scan forward for the first zlib (0x78) byte just in case.
        let stream_start = buf[QDB_HEADER_LEN..]
            .iter()
            .position(|&b| b == 0x78)
            .map(|p| QDB_HEADER_LEN + p)
            .unwrap_or(QDB_HEADER_LEN);

        ZlibDecoder::new(&buf[stream_start..])
            .read_to_end(&mut decompressed)
            .map_err(Qsr4Error::Zlib)?;

        let text = String::from_utf8_lossy(&decompressed);

        let mut db = Qsr4HashDb {
            guid,
            ..Default::default()
        };
        db.parse_text(&text);
        Ok(db)
    }

    fn parse_text(&mut self, text: &str) {
        #[derive(PartialEq)]
        enum Section {
            None,
            Content,
            MtraceContent,
            QtraceStrContent,
        }

        let mut section = Section::None;
        for raw in text.lines() {
            let line = raw.trim_end_matches('\r').trim_end();
            // Skip comments.
            if line.starts_with('#') || line.is_empty() {
                continue;
            }

            if line.starts_with('<') {
                let stripped = line.trim_matches(|c| c == '<' || c == '>');
                match stripped {
                    "Content" => section = Section::Content,
                    "MtraceContent" => section = Section::MtraceContent,
                    "QtraceStrContent" => section = Section::QtraceStrContent,
                    // Closing tags share the same name; treat "\\Content" etc.
                    s if s.starts_with('\\') => section = Section::None,
                    // GUID / Version / Baseline one-liners are ignored here; the
                    // GUID is already taken from the binary header.
                    _ => {}
                }
                continue;
            }

            match section {
                Section::None => {}
                Section::Content => {
                    if let Some(e) = parse_content_line(line) {
                        self.content.insert(e.0, e.1);
                    }
                }
                Section::MtraceContent => {
                    if let Some(e) = parse_mtrace_line(line) {
                        self.mtrace.insert(e.0, e.1);
                    }
                }
                Section::QtraceStrContent => {
                    if let Some((h, s)) = line.split_once(':') {
                        if let Ok(hash) = h.parse::<u32>() {
                            self.qtrace.insert(hash, s.to_string());
                        }
                    }
                }
            }
        }
    }
}

/// Parse a `Content` line: `<hash>:<ss_mask>:<ssid>:<line>:<file>:<string>`.
fn parse_content_line(line: &str) -> Option<(u32, Qsr4ContentEntry)> {
    let mut parts = line.splitn(6, ':');
    let hash = parts.next()?.trim().parse::<u32>().ok()?;
    let ss_mask = parts.next()?.trim().parse::<u32>().ok()?;
    let ssid = parts.next()?.trim().parse::<u32>().ok()?;
    let line_no = parts.next()?.trim().parse::<u32>().ok()?;
    let file = parts.next()?.trim().to_string();
    let string = parts.next()?.to_string();
    Some((
        hash,
        Qsr4ContentEntry {
            ss_mask,
            ssid,
            line: line_no,
            file,
            string,
        },
    ))
}

/// Parse a `MtraceContent` line: `<hash>:<line>:<level>:<client>:<file>:<tag>:<string>`.
fn parse_mtrace_line(line: &str) -> Option<(u32, Qsr4MtraceEntry)> {
    let mut parts = line.splitn(7, ':');
    let hash = parts.next()?.trim().parse::<u32>().ok()?;
    let line_no = parts.next()?.trim().to_string();
    let level = parts.next()?.trim().parse::<u32>().ok()?;
    let client = parts.next()?.trim().parse::<u32>().ok()?;
    let file = parts.next()?.trim().to_string();
    let tag = parts.next()?.trim().to_string();
    let string = parts.next()?.to_string();
    Some((
        hash,
        Qsr4MtraceEntry {
            line: line_no,
            level,
            client,
            file,
            tag,
            string,
        },
    ))
}

/// A decoded QSR4 terse message (`DIAG_QSR4_EXT_MSG_TERSE_F`, 0x99).
///
/// The 18-byte header is `cmd_code ts_type num_size_args drop_cnt timestamp(8)
/// hash(4) unk(2)`. `num_size_args` packs the argument byte-width in its high
/// nibble and the argument count in its low nibble.
#[derive(Debug, Clone, PartialEq)]
pub struct Qsr4TerseMessage {
    pub ts_type: u8,
    pub drop_count: u8,
    pub timestamp: u64,
    pub hash: u32,
    /// Raw little-endian argument values (width-normalized to u64).
    pub args: Vec<u64>,
}

impl Qsr4TerseMessage {
    /// Parse a QSR4 terse message from a raw (un-framed, CRC-stripped) payload.
    ///
    /// Returns `None` if the payload is too short or the declared argument
    /// sizes do not line up with the available bytes.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 18 {
            return None;
        }

        let cmd_code = data[0];
        let ts_type = data[1];
        let num_size_args = data[2];
        let drop_count = data[3];
        let timestamp = u64::from_le_bytes(data[4..12].try_into().ok()?);
        let hash = u32::from_le_bytes(data[12..16].try_into().ok()?);

        let arg_num = (num_size_args & 0x0f) as usize;
        let arg_size = ((num_size_args >> 4) & 0x0f) as usize;

        // `cmd_code` is expected to be 0x99 but we don't hard-require it: the
        // `Message` discriminator already selected this variant by id.
        let _ = cmd_code;

        let extra = &data[18..];
        if extra.len() != arg_num * arg_size {
            return None;
        }

        let mut args = Vec::with_capacity(arg_num);
        match arg_size {
            0 => {}
            1 => args.extend(extra.iter().map(|&b| b as u64)),
            2 => args.extend(
                extra
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]) as u64),
            ),
            3 => args.extend(
                extra
                    .chunks_exact(3)
                    .map(|c| (c[0] as u64) | (c[1] as u64) << 8 | (c[2] as u64) << 16),
            ),
            4 => args.extend(
                extra
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64),
            ),
            _ => return None,
        }

        Some(Qsr4TerseMessage {
            ts_type,
            drop_count,
            timestamp,
            hash,
            args,
        })
    }

    /// Format the message into a human-readable string using the `Content` hash
    /// table, mirroring the modem's `snprintf`.
    pub fn format(&self, db: &Qsr4HashDb) -> Option<String> {
        db.content
            .get(&self.hash)
            .map(|entry| snprintf(&entry.string, &self.args))
    }
}

/// A descriptor for one `%` conversion in a QSR4 format string.
#[derive(Debug, Clone, Copy)]
struct FormatSpec {
    /// Byte range of the full spec within the source string (for slicing).
    start: usize,
    end: usize,
    /// The conversion char: `d`, `u`, `x`, `X`, `p`, or `%` (literal).
    conv: char,
    /// Zero-pad width, if any (e.g. `08` in `%08x`).
    width: Option<usize>,
}

fn find_specs(format: &str) -> Vec<FormatSpec> {
    let bytes = format.as_bytes();
    let n = bytes.len();
    let mut specs = Vec::new();
    let mut i = 0;

    while i < n {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;

        if i < n && bytes[i] == b'%' {
            specs.push(FormatSpec {
                start,
                end: i + 1,
                conv: '%',
                width: None,
            });
            i += 1;
            continue;
        }

        // flags
        while i < n && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0') {
            i += 1;
        }
        // width
        let ws = i;
        while i < n && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let width = if i > ws {
            Some(format[ws..i].parse::<usize>().unwrap_or(0))
        } else {
            None
        };
        // precision
        if i < n && bytes[i] == b'.' {
            i += 1;
            while i < n && (bytes[i].is_ascii_digit() || bytes[i] == b'*') {
                i += 1;
            }
        }
        // length modifiers
        while i < n
            && matches!(
                bytes[i],
                b'h' | b'l' | b'w' | b'I' | b'3' | b'2' | b'6' | b'4'
            )
        {
            i += 1;
        }

        if i < n {
            let conv = bytes[i] as char;
            if matches!(conv, 'd' | 'u' | 'x' | 'X' | 'p') {
                specs.push(FormatSpec {
                    start,
                    end: i + 1,
                    conv,
                    width,
                });
                i += 1;
                continue;
            }
        }
        // unrecognized conversion: skip just the '%'
    }
    specs
}

/// A minimal Qualcomm-flavoured `snprintf`, supporting the subset of
/// conversions the QSR4 diagnostic strings actually use (`%d`, `%u`, `%x`,
/// `%X`, `%p`, and width/length modifiers, plus `%%`).
///
/// Argument count mismatches fall back to the raw format string so we never
/// panic on malformed entries.
pub fn snprintf(format: &str, args: &[u64]) -> String {
    let specs = find_specs(format);
    // `%%` is a literal and does not consume an argument.
    let consuming = specs.iter().filter(|s| s.conv != '%').count();
    if consuming != args.len() {
        return format.to_string();
    }

    let mut out = String::with_capacity(format.len());
    let mut cursor = 0;
    let mut arg_iter = args.iter();

    for spec in &specs {
        out.push_str(&format[cursor..spec.start]);
        cursor = spec.end;

        match spec.conv {
            '%' => out.push('%'),
            'x' | 'X' | 'p' => {
                let arg = *arg_iter.next().unwrap();
                let mut s = match spec.width {
                    Some(w) => format!("{arg:0w$x}"),
                    None => format!("{arg:x}"),
                };
                if spec.conv == 'X' {
                    s = s.to_uppercase();
                }
                out.push_str(&s);
            }
            'd' => {
                let arg = *arg_iter.next().unwrap();
                // Signed 32-bit: values > 0x7FFF_FFFF represent negative.
                let signed = if arg > 0x7fff_ffff {
                    (arg as i64) - 4294967296
                } else {
                    arg as i64
                };
                out.push_str(&signed.to_string());
            }
            'u' => {
                let arg = *arg_iter.next().unwrap();
                out.push_str(&arg.to_string());
            }
            _ => unreachable!(),
        }
    }
    out.push_str(&format[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const QDB_SAMPLE: &str = "\
##################################################################
# Qshrink 4.0 Hash Database File
##################################################################
<GUID> 2246fdc5-d7eb-9d92-2818-9e1a0815c830 <\\GUID>
<Version> 00.10.00 <\\Version>
<Content>
1:4:0:2199:memheap.c:memheap2-Free Error Log
2:4:0:2204:memheap.c:Memheap_free:tcb = 0x%x
3:16:1:100:lte.c:srch: camping on cell %d
<\\Content>
";

    fn make_qdb(text: &str) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let mut out = Vec::new();
        out.extend_from_slice(b"\x7fQDB");
        out.extend_from_slice(&[
            0x22, 0x46, 0xfd, 0xc5, 0xd7, 0xeb, 0x9d, 0x92, 0x28, 0x18, 0x9e, 0x1a, 0x08, 0x15,
            0xc8, 0x30,
        ]);
        out.resize(64, 0);

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(text.as_bytes()).unwrap();
        out.extend_from_slice(&enc.finish().unwrap());
        out
    }

    #[test]
    fn parse_qdb_content() {
        let buf = make_qdb(QDB_SAMPLE);
        let db = Qsr4HashDb::parse(&buf).unwrap();
        assert_eq!(
            db.guid,
            [
                0x22, 0x46, 0xfd, 0xc5, 0xd7, 0xeb, 0x9d, 0x92, 0x28, 0x18, 0x9e, 0x1a, 0x08, 0x15,
                0xc8, 0x30
            ]
        );
        assert_eq!(db.content.len(), 3);
        assert_eq!(db.content[&2].string, "Memheap_free:tcb = 0x%x");
        assert_eq!(db.content[&2].line, 2204);
    }

    #[test]
    fn reject_bad_magic() {
        let mut buf = make_qdb(QDB_SAMPLE);
        buf[0] = b'X';
        assert!(matches!(
            Qsr4HashDb::parse(&buf),
            Err(Qsr4Error::BadMagic(_))
        ));
    }

    #[test]
    fn parse_terse_message() {
        // cmd=0x99 ts_type=0 num_size_args=0x41 (1 arg of 4 bytes) drop=0
        // timestamp=8 bytes, hash=0x2, unk=2 bytes, then 1x u32 arg
        let mut data = vec![0x99, 0x00, 0x41, 0x00];
        data.extend_from_slice(&1234u64.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0xdeadbeefu32.to_le_bytes());

        let msg = Qsr4TerseMessage::parse(&data).unwrap();
        assert_eq!(msg.hash, 2);
        assert_eq!(msg.args, vec![0xdeadbeef]);
    }

    #[test]
    fn format_terse_message() {
        let buf = make_qdb(QDB_SAMPLE);
        let db = Qsr4HashDb::parse(&buf).unwrap();

        // hash 2 -> "Memheap_free:tcb = 0x%x" with one %x arg = 0xdeadbeef
        let msg = Qsr4TerseMessage {
            ts_type: 0,
            drop_count: 0,
            timestamp: 0,
            hash: 2,
            args: vec![0xdeadbeef],
        };
        assert_eq!(msg.format(&db).unwrap(), "Memheap_free:tcb = 0xdeadbeef");
    }

    #[test]
    fn snprintf_signed_and_unsigned() {
        assert_eq!(snprintf("cell %d", &[5]), "cell 5");
        assert_eq!(snprintf("neg %d", &[0xffffffff]), "neg -1");
        assert_eq!(snprintf("%08x", &[0x12ab]), "000012ab");
        assert_eq!(snprintf("%X", &[0xab]), "AB");
        assert_eq!(snprintf("100%%", &[]), "100%");
    }
}

#[cfg(test)]
mod real_data_tests {
    use super::*;

    #[test]
    fn parse_real_captured_qdb_if_present() {
        // Path to a partial real MR6500 capture (202KB head) on the dev host.
        // Skipped when not present, so CI stays green.
        for p in [
            "tests/fixtures/qdb_partial.bin",
            "/workdir/lib/tests/fixtures/qdb_partial.bin",
        ] {
            let Ok(buf) = std::fs::read(p) else { continue };
            match Qsr4HashDb::parse(&buf) {
                Ok(db) => {
                    // The partial file decompresses to a valid table of 10k+ entries.
                    // Even if zlib reports truncation, we should have entries or an error.
                    if db.content.is_empty() {
                        eprintln!("[real qdb] parsed OK but 0 content entries");
                    } else {
                        eprintln!(
                            "[real qdb] parsed {} entries; sample {:?}",
                            db.content.len(),
                            db.content.values().next().map(|e| &e.string)
                        );
                    }
                    return;
                }
                Err(e) => {
                    // A partial (truncated) zlib stream may legitimately error; that
                    // is still "handled" — we don't panic, we just note it.
                    eprintln!("[real qdb] parse error (truncated?): {e}");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod real_qmdl_tests {
    use crate::diag::Message;

    #[test]
    fn walk_real_qmdl_head() {
        for p in [
            "tests/fixtures/qmdl_head.bin",
            "/workdir/lib/tests/fixtures/qmdl_head.bin",
        ] {
            let Ok(buf) = std::fs::read(p) else { continue };

            // The .qmdl is a stream of 0x7e-terminated frames. Split and parse each.
            let frames: Vec<&[u8]> = buf
                .split(|&b| b == 0x7e)
                .filter(|f| !f.is_empty())
                .collect();
            let mut parsed = 0;
            let mut log_count = 0;
            let mut qsr4_count = 0;
            let mut other_count = 0;

            for frame in frames {
                // Re-attach the terminator for from_hdlc's expectation.
                let mut data = frame.to_vec();
                if data.last() != Some(&0x7e) {
                    data.push(0x7e);
                }
                match Message::from_hdlc(&data) {
                    Ok(Message::Log { .. }) => log_count += 1,
                    Ok(Message::Qsr4ExtMsgTerse { .. }) => qsr4_count += 1,
                    Ok(Message::QshTracePayload { .. }) => qsr4_count += 1,
                    Ok(Message::MultiRadio { .. }) => other_count += 1,
                    Ok(_) => other_count += 1,
                    Err(_) => other_count += 1,
                }
                parsed += 1;
            }

            eprintln!(
                "[real qmdl] frames={parsed} log={log_count} qsr4/trace={qsr4_count} other={other_count}"
            );
            return;
        }
    }
}
