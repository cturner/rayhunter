use deku::prelude::*;

/// LTE LL1 Serving Cell Timing log (diag log 0xB114).
///
/// The SDX65 / MR6500 emits this log in a byte-aligned format with a
/// `version` byte of 0xA1 (161) — NOT the version-1 bit-packed layout the
/// SCAT-derived parser historically assumed. A small fraction of records carry
/// a 0/1/2-byte prefix (`0x01` or `0x12 0x01`) before the 0xA1 version marker;
/// the 48-byte per-subframe records always follow the 16-byte header, so the
/// prefix simply displaces the version marker and the total header is
/// 16 + prefix_len bytes.
///
/// Reversed from 17,748 live records in `full_capture.qmdl`:
///
/// ```text
/// [optional prefix: 0x01 | 0x12 0x01][u8 0xA1][u8 num_records]
/// [14-byte context header]
/// [num_records x 48-byte per-subframe records]
/// ```
///
/// Each 48-byte record (offsets relative to the record start):
/// ```text
///  0.. 2  u16  frame/subframe counter (increments by 4 per subframe)
///  2..12  reserved/padding
/// 12..16  u32  timestamp
/// 16..20  u32  frame timing (varies per subframe)
/// 20..24  i32  DL frame timing offset, in Ts units (typically -1600..-1800)
/// 24..26  u16  timing-related value (e.g. ~19000; larger for longer captures)
/// 26..48  reserved/padding (20 bytes)
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ServingCellTiming {
    /// Raw body bytes (`hdr_len` bytes after the version marker scan below).
    raw: Vec<u8>,
    /// Byte offset of the 0xA1 version marker (0, 1, or 2 — prefix bytes).
    pub version_offset: usize,
    /// Number of 48-byte per-subframe records.
    pub num_records: u8,
    /// Raw 14-byte context header (after version + num_records).
    pub context: [u8; 14],
    /// Per-subframe timing records.
    pub records: Vec<TimingRecord>,
}

/// One 48-byte per-subframe timing record.
#[derive(Debug, Clone, PartialEq)]
pub struct TimingRecord {
    /// Frame/subframe counter; increments by 4 per subframe.
    pub counter: u16,
    /// Monotonic timestamp field.
    pub timestamp: u32,
    /// Frame timing field (varies per subframe).
    pub frame_timing: u32,
    /// DL frame timing offset in Ts units (signed; typically negative).
    pub dl_frame_timing_offset: i32,
    /// Timing-related u16 (candidate timing advance; see module docs).
    pub timing16: u16,
    /// Remaining 22 bytes (varying `extra` u32 + reserved).
    pub reserved: [u8; 22],
}

impl ServingCellTiming {
    /// Parse the byte-aligned SDX65 0xB114 body. `raw` is the entire log body
    /// (after deku has sliced out `hdr_len` bytes for this `LogBody` variant).
    pub fn parse(raw: &[u8]) -> Result<Self, DekuError> {
        // Locate the 0xA1 version marker within the first few bytes, tolerating
        // the 0/1/2-byte prefix (0x01 / 0x12 0x01).
        let a1pos = raw
            .iter()
            .take(4)
            .position(|&b| b == 0xA1)
            .ok_or_else(|| DekuError::Parse("0xB114: no 0xA1 version marker".into()))?;
        if a1pos + 2 > raw.len() {
            return Err(DekuError::Parse("0xB114: truncated header".into()));
        }
        let num_records = raw[a1pos + 1] as usize;

        // Records follow a 16-byte header, displaced by the prefix (a1pos).
        let rec_start = 16 + a1pos;
        let rec_bytes = num_records * 48;
        // The vendor `inner_length` can under-count the body by the prefix
        // length, leaving the final record's trailing padding byte truncated.
        // Tolerate a shortfall up to the prefix length (a1pos).
        let shortfall = (rec_start + rec_bytes).saturating_sub(raw.len());
        if shortfall > a1pos {
            return Err(DekuError::Parse(
                format!(
                    "0xB114: truncated records (need {}+{}, have {}, shortfall {})",
                    rec_start,
                    rec_bytes,
                    raw.len(),
                    shortfall
                )
                .into(),
            ));
        }

        let ctx_start = a1pos + 2;
        let mut context = [0u8; 14];
        context.copy_from_slice(&raw[ctx_start..ctx_start + 14]);

        let mut records = Vec::with_capacity(num_records);
        for k in 0..num_records {
            let off = rec_start + k * 48;
            // Copy the 48-byte record, zero-padding if the last record is
            // truncated by the under-counted inner_length.
            let mut r = [0u8; 48];
            let avail = raw.len().saturating_sub(off).min(48);
            r[..avail].copy_from_slice(&raw[off..off + avail]);
            let mut reserved = [0u8; 22];
            reserved.copy_from_slice(&r[26..48]);
            records.push(TimingRecord {
                counter: u16::from_le_bytes([r[0], r[1]]),
                timestamp: u32::from_le_bytes([r[12], r[13], r[14], r[15]]),
                frame_timing: u32::from_le_bytes([r[16], r[17], r[18], r[19]]),
                dl_frame_timing_offset: i32::from_le_bytes([r[20], r[21], r[22], r[23]]),
                timing16: u16::from_le_bytes([r[24], r[25]]),
                reserved,
            });
        }

        Ok(ServingCellTiming {
            raw: raw.to_vec(),
            version_offset: a1pos,
            num_records: num_records as u8,
            context,
            records,
        })
    }
}

impl<'a> DekuReader<'a, (u16, u16)> for ServingCellTiming {
    fn from_reader_with_ctx<R: std::io::Read + std::io::Seek>(
        reader: &mut deku::reader::Reader<R>,
        (_log_type, hdr_len): (u16, u16),
    ) -> Result<Self, DekuError> {
        // `hdr_len` is the LogBody byte length (inner_length - 12), so read
        // exactly that many bytes and parse them.
        let mut raw = vec![0u8; hdr_len as usize];
        reader.read_bytes(hdr_len as usize, &mut raw, deku::ctx::Order::default())?;
        let parsed = ServingCellTiming::parse(&raw)?;
        Ok(parsed)
    }
}

impl DekuWriter<(u16, u16)> for ServingCellTiming {
    fn to_writer<W: std::io::Write + std::io::Seek>(
        &self,
        writer: &mut deku::writer::Writer<W>,
        _: (u16, u16),
    ) -> Result<(), DekuError> {
        writer.write_bytes(&self.raw)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    // A clean (no-prefix) version-0xA1 record: num_records=2, body_len=112.
    const CLEAN: &[u8] = &[
        0xa1, 0x02, 0x2c, 0x00, 0x3f, 0x3a, 0xdf, 0x38, 0x3f, 0xca, 0x05, 0x2e, 0xdf, 0x40, 0x06,
        0x2e, 0xdf, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0xce, 0x79,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x40, 0xba, 0xfa, 0xff, 0xff, 0x6c, 0x3d, 0x00, 0x00, 0x75,
        0x0e, 0x00, 0x40, 0xc6, 0x61, 0x66, 0x66, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x22, 0x11, 0x2d, 0x20, 0x8d, 0x20, 0xfa, 0xff, 0x03, 0x00, 0x00,
        0x00, 0xf1, 0x48, 0xe7, 0x00, 0x00, 0x80, 0x07, 0x40, 0x9d, 0xfd, 0xff, 0xff, 0x4b, 0x53,
        0x00, 0x00, 0x3c, 0x1a, 0x00, 0xe0, 0xce, 0x60, 0x66, 0x66, 0x80, 0x80, 0x80, 0x80, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    // A 1-byte-prefixed (0x01) version-0xA1 record: num_records=5.
    const PREFIXED: &[u8] = &[
        0x01, 0xa1, 0x05, 0x20, 0x00, 0x71, 0x1a, 0x71, 0x19, 0x71, 0x62, 0x1c, 0x05, 0x71, 0xd9,
        0x1c, 0x05, 0xe0, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x5c,
        0x65, 0x85, 0x00, 0xf8, 0xff, 0xff, 0x3f, 0x92, 0xf9, 0xff, 0xff, 0xe8, 0x4a, 0x00, 0x00,
        0xa2, 0x11, 0x00, 0x40, 0xc2, 0x60, 0x66, 0x66, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xe1, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x5c, 0xb0, 0x85, 0x00, 0xf8, 0x3f, 0x0b, 0x40, 0x92, 0xf9, 0xff, 0xff,
        0xe8, 0x4a, 0x00, 0x00, 0xa2, 0x11, 0x00, 0x40, 0xc2, 0x60, 0x66, 0x66, 0x80, 0x80, 0x80,
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe1, 0x05, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x5c, 0xfb, 0x85, 0x00, 0xf8, 0x3f, 0x0b, 0x40,
        0x92, 0xf9, 0xff, 0xff, 0xe8, 0x4a, 0x00, 0x00, 0xa2, 0x11, 0x00, 0x40, 0xc2, 0x60, 0x66,
        0x66, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe1, 0x09,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x5c, 0x46, 0x86, 0x00,
        0xf8, 0x3f, 0x0b, 0x40, 0x92, 0xf9, 0xff, 0xff, 0xe8, 0x4a, 0x00, 0x00, 0xa2, 0x11, 0x00,
        0x40, 0xc2, 0x60, 0x66, 0x66, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0xe1, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        0x5c, 0x91, 0x86, 0x00, 0xf8, 0x3f, 0x0b, 0x40, 0x92, 0xf9, 0xff, 0xff, 0xe8, 0x4a, 0x00,
        0x00, 0xa2, 0x11, 0x00, 0x40, 0xc2, 0x60, 0x66, 0x66, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn parse_clean_v0xa1() {
        let s = ServingCellTiming::parse(CLEAN).unwrap();
        assert_eq!(s.version_offset, 0);
        assert_eq!(s.num_records, 2);
        assert_eq!(s.records.len(), 2);
        assert_eq!(s.records[0].counter, 0x16df);
        assert_eq!(s.records[0].timestamp, 0x1479ce);
        assert_eq!(s.records[0].dl_frame_timing_offset, -1350);
        assert_eq!(s.records[0].timing16, 0x3d6c);
    }

    #[test]
    fn parse_prefixed_v0xa1() {
        let s = ServingCellTiming::parse(PREFIXED).unwrap();
        assert_eq!(s.version_offset, 1);
        assert_eq!(s.num_records, 5);
        assert_eq!(s.records.len(), 5);
        assert_eq!(s.records[0].counter, 0x25e0);
        assert_eq!(s.records[0].dl_frame_timing_offset, -1646);
        assert_eq!(s.records[0].timing16, 0x4ae8);
    }

    #[test]
    fn rejects_truncated() {
        assert!(ServingCellTiming::parse(&CLEAN[..10]).is_err());
        // No 0xA1 marker.
        assert!(ServingCellTiming::parse(&[0x00, 0x00, 0x00]).is_err());
    }
}
