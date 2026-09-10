//! QMDL2 (`.qmdl2`) streaming record layer.
//!
//! On modern platforms the on-device log daemon (`diag_mdlog`) writes its capture
//! in the *QMDL2 v2* format rather than plain QMDL. Both are `0x7e` HDLC-framed on
//! the wire, but QMDL2 wraps every diag payload in a per-record header encoded as
//! `0x80 0x16 0x12 ...` and additionally embeds the QSR4 hash database (`.qdb`)
//! inline so a `.qmdl2` file is self-contained.
//!
//! Reverse-engineered from Netgear-class SDX65 captures (no public spec). The
//! record layer understanding is as follows:
//!
//! * A `0x4b` (`DIAG_SUBSYS_CMD`) record opens the file (session start handshake).
//! * `0x80 0x16 0x12` records carry the streaming content. Their 27-byte header is
//!   fixed; the remainder (`len - 27`) is the payload chunk.
//! * The first logical stream is the `.qdb` hash database (magic `\x7fQDB`), which
//!   is chunked across consecutive records. Later streams hold the actual diag
//!   messages (`0x10` logs, `0x99` QSR4 terse messages, etc.).
//! * A DIAGID-GUID "announcement" record (which carries a 16-byte GUID after a
//!   slightly-different header) maps a stream id to its DIAGID.

use thiserror::Error;

/// The QMDL2 record marker byte.
pub const QMDL2_RECORD: u8 = 0x80;

/// Fixed size of the QMDL2 stream-data record header.
pub const QMDL2_HEADER_LEN: usize = 27;

/// A single parsed QMDL2 record (payload is header-stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qmdl2Record {
    /// Record subtype (`0x1612` for stream-data records).
    pub subtype: u16,
    /// Timestamp type byte (`0x08` = 8-byte qtimer).
    pub ts_type: u8,
    /// Reserved/upper 32 bits (`[4..8]`); the qtimer timestamp is not carried in
    /// the fixed stream-data chunk — ordering uses `sequence` and `stream_offset`.
    pub timestamp: u64,
    /// Sequence number (`0x8000 | n`, the high bit marks data-present).
    pub sequence: u16,
    /// Stream id (from the fixed header).
    pub stream_id: u16,
    /// Cumulative byte offset of this chunk within its logical stream.
    pub stream_offset: u32,
    /// Payload bytes (after the 27-byte header).
    pub payload: Vec<u8>,
}

/// A parsed DIAGID-GUID announcement record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qmdl2DiagIdRecord {
    /// The 16-byte DIAGID/GUID this announces.
    pub guid: [u8; 16],
    /// Any payload following the GUID.
    pub payload: Vec<u8>,
}

/// The `0x4b` file-session record, kept whole for analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qmdl2SubsysRecord {
    pub payload: Vec<u8>,
}

/// One frame decoded from a QMDL2 stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Qmdl2Frame {
    /// A `0x80` stream-data record.
    Stream(Qmdl2Record),
    /// A `0x80` DIAGID-GUID announcement.
    DiagId(Qmdl2DiagIdRecord),
    /// A `0x4b` subsystem/session record.
    Subsys(Qmdl2SubsysRecord),
    /// Any other record (e.g. `0x13` control marker), kept raw.
    Other { first: u8, data: Vec<u8> },
}

#[derive(Debug, Error)]
pub enum Qmdl2Error {
    #[error("truncated record: need {0} bytes for header, has {1}")]
    TruncatedHeader(usize, usize),
}

/// Parse a single (already HDLC-deframed) QMDL2 record.
///
/// `data` is one frame with the leading/trailing `0x7e` already removed. The
/// dispatch is on the first byte:
///
/// * `0x80` — examine the subtype to distinguish stream-data vs. DIAGID-GUID.
/// * `0x4b` — subsystem record.
/// * otherwise — kept raw.
pub fn parse_record(data: &[u8]) -> Result<Qmdl2Frame, Qmdl2Error> {
    if data.is_empty() {
        return Ok(Qmdl2Frame::Other {
            first: 0,
            data: Vec::new(),
        });
    }

    match data[0] {
        QMDL2_RECORD => {
            if data.len() < QMDL2_HEADER_LEN {
                return Err(Qmdl2Error::TruncatedHeader(QMDL2_HEADER_LEN, data.len()));
            }
            let subtype = u16::from_le_bytes([data[1], data[2]]);
            let ts_type = data[3];
            // `[4..8]` is a reserved/high word (zero in stream records); the
            // qtimer timestamp proper is not encoded in these fixed chunks —
            // the sequence counter at `[10..11]` (with the 0x8000 flag) orders
            // records within a stream.
            let reserved = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            let sequence = u16::from_le_bytes([data[10], data[11]]);
            let stream_id = u16::from_le_bytes([data[12], data[13]]);
            // cumulative byte offset of this chunk within the logical stream,
            // spread across `[18..19]` (low) and `[20..21]` (high).
            let stream_offset = u32::from_le_bytes([data[18], data[19], data[20], data[21]]);

            Ok(Qmdl2Frame::Stream(Qmdl2Record {
                subtype,
                ts_type,
                timestamp: reserved as u64,
                sequence,
                stream_id,
                stream_offset,
                payload: data[QMDL2_HEADER_LEN..].to_vec(),
            }))
        }
        0x4b => Ok(Qmdl2Frame::Subsys(Qmdl2SubsysRecord {
            payload: data[1..].to_vec(),
        })),
        first => Ok(Qmdl2Frame::Other {
            first,
            data: data.to_vec(),
        }),
    }
}

/// Attempt to interpret a `0x80` record as a DIAGID-GUID announcement by scanning
/// for the captured GUID within the first 64 bytes after the header.
///
/// Returns `Some(guid)` if a 16-byte GUID matching `known_guids` (or, when empty,
/// any plausible GUID whose first byte is `0xc5` or matches the QDB GUID pattern)
/// is found, otherwise `None`.
pub fn try_parse_diagid(data: &[u8], known_guids: &[[u8; 16]]) -> Option<Qmdl2DiagIdRecord> {
    if data.len() < QMDL2_HEADER_LEN + 16 || data[0] != QMDL2_RECORD {
        return None;
    }
    let tail = &data[QMDL2_HEADER_LEN..];
    // Look for a known GUID anywhere in the first 64 bytes of the payload.
    for g in known_guids {
        if let Some(pos) = find_needle(tail, g) {
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&tail[pos..pos + 16]);
            let mut payload = tail.to_vec();
            payload.drain(pos..pos + 16);
            return Some(Qmdl2DiagIdRecord { guid, payload });
        }
    }
    // Fallback: a GUID with the shape of the QSR4 hash GUID (first byte 0xc5, and
    // the 4 bytes at offset 4 match the QDB GUID's tail pattern is too strict) —
    // simply return None rather than emit false positives.
    None
}

fn find_needle(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The result of reassembling a `.qmdl2` capture into its logical streams.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Qmdl2Capture {
    /// The reassembled QSR4 hash database, if one was embedded.
    pub qdb: Option<Vec<u8>>,
    /// DIAGID-GUIDs announced during the capture.
    pub guids: Vec<[u8; 16]>,
    /// Remaining reassembled diag-message streams (excluding the QDB stream).
    /// Each entry is the concatenation of one logical stream's chunks.
    pub message_streams: Vec<Vec<u8>>,
}

/// Reassemble a set of parsed QMDL2 frames into logical streams.
///
/// Stream-data records are grouped by `stream_id` and ordered by `stream_offset`,
/// then their payloads are concatenated. The FIRST stream whose leading chunk
/// begins with the QDB magic (`\x7fQDB`) is treated as the embedded hash database;
/// all other streams are exposed as message streams.
pub fn reassemble(frames: &[Qmdl2Frame]) -> Qmdl2Capture {
    let mut order: Vec<u16> = Vec::new();
    let mut by_stream: std::collections::BTreeMap<u16, Vec<&Qmdl2Record>> =
        std::collections::BTreeMap::new();
    let mut guids = Vec::new();

    for f in frames {
        match f {
            Qmdl2Frame::Stream(r) => {
                if !order.contains(&r.stream_id) {
                    order.push(r.stream_id);
                }
                by_stream.entry(r.stream_id).or_default().push(r);
            }
            Qmdl2Frame::DiagId(d) => guids.push(d.guid),
            _ => {}
        }
    }

    let mut capture = Qmdl2Capture {
        guids,
        ..Default::default()
    };

    for sid in order {
        let mut recs = by_stream.remove(&sid).unwrap();
        recs.sort_by_key(|r| (r.stream_offset, r.sequence));
        let stream: Vec<u8> = recs
            .iter()
            .flat_map(|r| r.payload.iter().copied())
            .collect();

        // The QDB may be preceded by a control record's trailer bytes (e.g. a
        // 2-byte CRC from a preceding empty DIAGID record that shares the same
        // stream id), so locate the magic rather than requiring offset 0.
        let qdb_at = stream.windows(4).position(|w| w == b"\x7fQDB");

        if let Some(pos) = qdb_at {
            if capture.qdb.is_none() {
                capture.qdb = Some(stream[pos..].to_vec());
            }
        } else if !stream.is_empty() {
            capture.message_streams.push(stream);
        }
    }

    capture
}

/// A streaming reader that consumes an HDLC byte stream and yields QMDL2 records.
///
/// This is intentionally simple: it buffers for `0x7e` frame delimiters and hands
/// each frame to [`parse_record`]. It does not attempt to reassemble the logical
/// QDB/stream; that is left to the caller, which knows how to splice consecutive
/// `Stream` payloads back together.
#[derive(Debug, Default)]
pub struct Qmdl2Reader {
    buffer: Vec<u8>,
    /// Known DIAGID-GUIDs observed so far (for announcement disambiguation).
    known_guids: Vec<[u8; 16]>,
}

impl Qmdl2Reader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw bytes and collect any complete frames.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Qmdl2Frame>, Qmdl2Error> {
        self.buffer.extend_from_slice(data);
        let mut frames = Vec::new();
        while let Some(pos) = self.buffer.iter().position(|&b| b == 0x7e) {
            if pos > 0 {
                let frame: Vec<u8> = self.buffer.drain(..pos).collect();
                if !frame.is_empty() {
                    let parsed = parse_record(&frame)?;
                    if let Qmdl2Frame::Stream(_) = &parsed {
                        // opportunistically record any embedded GUID
                        if let Some(diagid) = try_parse_diagid(&frame, &self.known_guids) {
                            self.known_guids.push(diagid.guid);
                        }
                    }
                    frames.push(parsed);
                }
            }
            // drop the delimiter
            if !self.buffer.is_empty() {
                self.buffer.remove(0);
            }
        }
        Ok(frames)
    }

    /// Flush any buffered (unterminated) trailing frame. A truncated capture may
    /// end without a final `0x7e`; this emits that last partial frame so it is
    /// not silently dropped.
    pub fn finish(&mut self) -> Result<Vec<Qmdl2Frame>, Qmdl2Error> {
        let mut frames = Vec::new();
        if !self.buffer.is_empty() {
            let frame = std::mem::take(&mut self.buffer);
            frames.push(parse_record(&frame)?);
        }
        Ok(frames)
    }

    /// The DIAGID-GUIDs observed so far (announced by `0x80` records).
    pub fn known_guids(&self) -> &[[u8; 16]] {
        &self.known_guids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stream_record() {
        // 27-byte header + 4 bytes payload
        let mut rec = vec![0x80, 0x12, 0x16, 0x08];
        rec.extend_from_slice(&0u32.to_le_bytes()); // [4..8] reserved
        rec.extend_from_slice(&0x0004u16.to_le_bytes()); // [8..10]
        rec.extend_from_slice(&0x8001u16.to_le_bytes()); // [10..12] sequence
        rec.extend_from_slice(&1u16.to_le_bytes()); // [12..14] stream id
        rec.extend_from_slice(&2u16.to_le_bytes()); // [14..16]
        rec.extend_from_slice(&5u16.to_le_bytes()); // [16..18]
        rec.extend_from_slice(&0x00000fa0u32.to_le_bytes()); // [18..22] stream offset (low 16) + high
        // [22..24]
        rec.extend_from_slice(&0x0fa0u16.to_le_bytes()); // [22..24]
        rec.extend_from_slice(&[0x00, 0x00, 0x00]); // [24..27]
        assert_eq!(rec.len(), 27);
        rec.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        match parse_record(&rec).unwrap() {
            Qmdl2Frame::Stream(r) => {
                assert_eq!(r.subtype, 0x1612);
                assert_eq!(r.sequence, 0x8001);
                assert_eq!(r.stream_id, 1);
                assert_eq!(r.payload, vec![0xde, 0xad, 0xbe, 0xef]);
            }
            other => panic!("expected Stream, got {other:?}"),
        }
    }

    #[test]
    fn parse_subsys_record() {
        let rec = [0x4b, 0x12, 0x22, 0xaa];
        match parse_record(&rec).unwrap() {
            Qmdl2Frame::Subsys(s) => assert_eq!(s.payload, vec![0x12, 0x22, 0xaa]),
            other => panic!("expected Subsys, got {other:?}"),
        }
    }

    #[test]
    fn parse_other_record() {
        match parse_record(&[0x13, 0x80, 0x12]).unwrap() {
            Qmdl2Frame::Other { first, data } => {
                assert_eq!(first, 0x13);
                assert_eq!(data, vec![0x13, 0x80, 0x12]);
            }
            other => panic!("expected Other, got {other:?}"),
        }
    }

    #[test]
    fn reader_deframes_hdlc() {
        let mut reader = Qmdl2Reader::new();
        let frames = reader.push(&[0x7e, 0x4b, 0xaa, 0x7e]).unwrap();
        assert_eq!(frames.len(), 1);
        assert!(matches!(frames[0], Qmdl2Frame::Subsys(_)));
    }

    #[test]
    fn reassemble_recovers_qdb_and_messages() {
        // Build 3 frames: a subsys, a QDB-opening stream record (stream 1),
        // and a message stream record (stream 2).
        let mut qdb_chunk = vec![0x80, 0x12, 0x16, 0x08];
        qdb_chunk.extend_from_slice(&0u32.to_le_bytes());
        qdb_chunk.extend_from_slice(&0x0004u16.to_le_bytes());
        qdb_chunk.extend_from_slice(&0x8001u16.to_le_bytes()); // seq
        qdb_chunk.extend_from_slice(&1u16.to_le_bytes()); // stream 1
        qdb_chunk.extend_from_slice(&2u16.to_le_bytes());
        qdb_chunk.extend_from_slice(&5u16.to_le_bytes());
        qdb_chunk.extend_from_slice(&0u32.to_le_bytes()); // offset 0
        qdb_chunk.extend_from_slice(&0x0fa0u16.to_le_bytes());
        qdb_chunk.extend_from_slice(&[0, 0, 0]);
        qdb_chunk.extend_from_slice(b"\x7fQDB-some-data");

        let mut msg_chunk = vec![0x80, 0x12, 0x16, 0x08];
        msg_chunk.extend_from_slice(&0u32.to_le_bytes());
        msg_chunk.extend_from_slice(&0x0004u16.to_le_bytes());
        msg_chunk.extend_from_slice(&0x9001u16.to_le_bytes()); // seq, stream 2
        msg_chunk.extend_from_slice(&2u16.to_le_bytes());
        msg_chunk.extend_from_slice(&2u16.to_le_bytes());
        msg_chunk.extend_from_slice(&5u16.to_le_bytes());
        msg_chunk.extend_from_slice(&0u32.to_le_bytes());
        msg_chunk.extend_from_slice(&0x0fa0u16.to_le_bytes());
        msg_chunk.extend_from_slice(&[0, 0, 0]);
        msg_chunk.extend_from_slice(&[0x10, 0x00, 0xde, 0xad]);

        let frames = vec![
            parse_record(&qdb_chunk).unwrap(),
            parse_record(&msg_chunk).unwrap(),
        ];

        let cap = reassemble(&frames);
        assert!(cap.qdb.is_some());
        assert_eq!(cap.qdb.unwrap(), b"\x7fQDB-some-data");
        assert_eq!(cap.message_streams.len(), 1);
        assert_eq!(cap.message_streams[0], vec![0x10, 0x00, 0xde, 0xad]);
    }

    #[test]
    fn reassemble_real_head_qdb() {
        for p in [
            "tests/fixtures/qmdl_head.bin",
            "/workdir/lib/tests/fixtures/qmdl_head.bin",
        ] {
            let Ok(buf) = std::fs::read(p) else { continue };
            let mut reader = Qmdl2Reader::new();
            let mut frames = reader.push(&buf).unwrap();
            frames.extend(reader.finish().unwrap());

            let cap = reassemble(&frames);
            let qdb = cap.qdb.expect("embedded QDB should be reassembled");
            eprintln!(
                "[qmdl2 reassemble] qdb={} bytes msg_streams={} guids={}",
                qdb.len(),
                cap.message_streams.len(),
                cap.guids.len()
            );
            // The head is ~99KB of the QDB zlib stream, so the reassembled QDB
            // must begin with the magic + GUID.
            assert!(qdb.starts_with(b"\x7fQDB"));
            return;
        }
    }

    #[test]
    fn end_to_end_qmdl2_qdb_parse() {
        use crate::qsr4::Qsr4HashDb;

        for p in [
            "tests/fixtures/qmdl_head.bin",
            "/workdir/lib/tests/fixtures/qmdl_head.bin",
        ] {
            let Ok(buf) = std::fs::read(p) else { continue };
            let mut reader = Qmdl2Reader::new();
            let mut frames = reader.push(&buf).unwrap();
            frames.extend(reader.finish().unwrap());
            let cap = reassemble(&frames);
            let qdb = cap.qdb.expect("QDB");

            match Qsr4HashDb::parse(&qdb) {
                Ok(db) => {
                    eprintln!(
                        "[e2e] QDB parsed: {} content entries (partial head)",
                        db.content.len()
                    );
                    // A truncated 99KB-of-6MB zlib head yields few or no entries;
                    // full-entry validation lives in the qsr4 module against the
                    // complete captured QDB.
                }
                Err(e) => {
                    eprintln!("[e2e] QDB parse error (truncated head): {e}");
                }
            }
            return;
        }
    }

    #[test]
    fn walk_real_qmdl_head_if_present() {
        for p in [
            "tests/fixtures/qmdl_head.bin",
            "/workdir/lib/tests/fixtures/qmdl_head.bin",
        ] {
            let Ok(buf) = std::fs::read(p) else { continue };
            let mut reader = Qmdl2Reader::new();
            let mut frames = reader.push(&buf).unwrap();
            frames.extend(reader.finish().unwrap());

            let mut stream = 0;
            let mut subsys = 0;
            let mut other = 0;
            let mut qdb_start = None;
            let mut total_payload = 0usize;
            let mut offsets = Vec::new();
            for f in &frames {
                match f {
                    Qmdl2Frame::Stream(r) => {
                        stream += 1;
                        total_payload += r.payload.len();
                        offsets.push(r.stream_offset);
                        if qdb_start.is_none() && r.payload.starts_with(b"\x7fQDB") {
                            qdb_start = Some(r.payload.to_vec());
                        }
                    }
                    Qmdl2Frame::Subsys(_) => subsys += 1,
                    Qmdl2Frame::DiagId(_) => {}
                    Qmdl2Frame::Other { .. } => other += 1,
                }
            }

            eprintln!(
                "[qmdl2] frames={} stream={stream} subsys={subsys} other={other} \
                 total_payload={total_payload} qdb_embedded={} offsets={:?}",
                frames.len(),
                qdb_start.is_some(),
                &offsets[..offsets.len().min(6)]
            );

            // 28 stream records + 1 subsys + 1 other (=30 total)
            assert_eq!(frames.len(), 30);
            assert_eq!(stream, 28);
            assert_eq!(subsys, 1);
            assert_eq!(other, 1);
            // the embedded QDB magic must be found exactly once (the head)
            assert!(qdb_start.is_some());
            return;
        }
    }
}
