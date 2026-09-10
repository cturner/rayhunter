//! DCI (Diagnostic Command Interface) client transport for the Netgear MR6500
//! (Qualcomm SDX65).
//!
//! Unlike classic `/dev/diag` chardev or the raw QRTR datagram path, the SDX65
//! delivers the live modem log stream through `diag-router`'s abstract AF_UNIX
//! `SOCK_SEQPACKET` socket (the literal null-padded name `"diag"`). A client
//! must register as a DCI stream owner and vote for the real-time data plane,
//! then program the per-client log mask with a `diag_log_stream_config` (0x40)
//! command whose log codes are u16.
//!
//! Proven live sequence (22 x 0xB0C0 hits / 15s on the MR6500):
//!   1. connect(AF_UNIX, SOCK_SEQPACKET, abstract "diag")
//!   2. DCI_REG (23): `[23][0][DIAG_CON_MPSS=2][0][u16 0]` -> client_id (1)
//!   3. DCI_STREAM_INIT (24): `[24][client_id]`
//!   4. vote_real_time (33): `[33][1][0]`
//!   5. diag_log_stream_config (0x40): `[0x40][0xFFFFFFFF][client_id][1][1][u16 code]`
//!   6. read() the SEQPACKET stream; each data record is:
//!        `[u32 0x40][u32 0][u32 payload_len][u32 0xFFFFFFFD remote_token]
//!         [u32 0x198][u32 1][u32 0xFFFFFFFF]`
//!        followed by `[u16 log_len][u16 log_code]` then the log body
//!        `[u64 timestamp][u8 ext_header_version][packet]`.

use log::{info, warn};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

const AF_UNIX: i32 = libc::AF_UNIX;
// SOCK_SEQPACKET = 5 on Linux.
const DCI_REG: u32 = 23; // DIAG_IOCTL_DCI_REG
const DCI_STREAM_INIT: u32 = 24; // DIAG_IOCTL_DCI_STREAM_INIT
const VOTE_REAL_TIME: u32 = 33;
const DCI_CMD: u32 = 0x40; // diag_log_stream_config / DCI command

/// A connected DCI client over the diag-router `SOCK_SEQPACKET` socket.
pub struct DiagSocket {
    stream: UnixStream,
    pub client_id: u32,
}

// `UnixStream` is `try_clone`-able, so DCI sockets can be shared across blocking
// read/write threads without `Arc`.
impl Clone for DiagSocket {
    fn clone(&self) -> Self {
        DiagSocket {
            stream: self
                .stream
                .try_clone()
                .expect("failed to clone diag UnixStream"),
            client_id: self.client_id,
        }
    }
}

fn put32(buf: &mut [u8], v: u32) {
    buf[0] = v as u8;
    buf[1] = (v >> 8) as u8;
    buf[2] = (v >> 16) as u8;
    buf[3] = (v >> 24) as u8;
}

fn get32(buf: &[u8]) -> u32 {
    u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
}

impl DiagSocket {
    /// Connect to the diag-router `"diag"` abstract socket.
    pub fn connect() -> io::Result<UnixStream> {
        // The diag-router binds an ABSTRACT AF_UNIX socket whose name is the
        // 108 null-padded (effectively empty) name — /proc/net/unix shows it as
        // all-null, SOCK_SEQPACKET. `diag_mdlog` connects with `sun_path` = 108
        // zero bytes and `addrlen` = sizeof(sa_family_t) + 108 = 110.
        let fd = unsafe { libc::socket(AF_UNIX, libc::SOCK_SEQPACKET, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        // sun_path stays all-zero (abstract, empty name).
        addr.sun_family = AF_UNIX as libc::sa_family_t;
        let len = (std::mem::size_of::<libc::sa_family_t>() + 108) as libc::socklen_t;
        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                len,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
        // SAFETY: fd is a valid connected socket fd.
        Ok(unsafe { UnixStream::from_raw_fd(fd) })
    }

    fn write_all(stream: &mut UnixStream, buf: &[u8]) -> io::Result<()> {
        stream.write_all(buf)
    }

    /// Run the full DCI bootstrap: connect, register, stream-init, vote.
    /// Returns the client_id (1 for the first DCI client).
    pub fn register() -> io::Result<Self> {
        let mut stream = Self::connect()?;

        // 2. DCI_REG: [23][client_id=0][periph=MPSS(2)][signal=0][u16 notif=0]
        let mut reg = [0u8; 18];
        put32(&mut reg[0..4], DCI_REG);
        put32(&mut reg[4..8], 0);
        put32(&mut reg[8..12], 2); // DIAG_CON_MPSS
        put32(&mut reg[12..16], 0);
        reg[16] = 0;
        reg[17] = 0;
        Self::write_all(&mut stream, &reg)?;

        // Drain the bootstrap dumps (feature 0x01/0x02/0x04) and the register ack.
        let mut client_id = 0u32;
        let mut buf = [0u8; 22000];
        for _ in 0..10 {
            let n = match Self::recv_timeout(&stream, &mut buf, Duration::from_millis(500)) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n >= 8 {
                let w1 = get32(&buf[4..8]);
                // The register ack is an 8-byte message whose 2nd u32 is the
                // client_id (1..10). Feature dumps are much larger.
                if n == 8 && (1..=10).contains(&w1) {
                    client_id = w1;
                }
            }
            if n < 8 {
                break;
            }
        }
        if client_id == 0 {
            // Fall back to assuming 1 (first client) — matches observed behavior.
            client_id = 1;
            warn!("DCI_REG did not expose client_id; assuming 1");
        }
        info!("DCI client registered, client_id = {client_id}");

        // 3. DCI_STREAM_INIT: [24][client_id]
        let mut si = [0u8; 8];
        put32(&mut si[0..4], DCI_STREAM_INIT);
        put32(&mut si[4..8], client_id);
        Self::write_all(&mut stream, &si)?;

        // 4. vote_real_time: [33][1][0]
        let mut rt = [0u8; 12];
        put32(&mut rt[0..4], VOTE_REAL_TIME);
        put32(&mut rt[4..8], 1);
        put32(&mut rt[8..12], 0);
        Self::write_all(&mut stream, &rt)?;

        Ok(DiagSocket { stream, client_id })
    }

    fn recv_timeout(stream: &UnixStream, buf: &mut [u8], dur: Duration) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        let mut fds: libc::fd_set = unsafe { std::mem::zeroed() };
        let mut tv = libc::timeval {
            tv_sec: dur.as_secs() as _,
            tv_usec: dur.subsec_micros() as _,
        };
        unsafe {
            libc::FD_ZERO(&mut fds);
            libc::FD_SET(stream.as_raw_fd(), &mut fds);
        }
        let rc = unsafe {
            libc::select(
                stream.as_raw_fd() + 1,
                &mut fds,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut tv,
            )
        };
        if rc <= 0 {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "timeout"));
        }
        let mut s = stream;
        s.read(buf)
    }

    /// Send a `diag_log_stream_config` SET for one u16 log code (e.g. 0xB0C0).
    /// Wire format: [0x40][0xFFFFFFFF][client_id][set_flag=1][count=1][u16 code].
    pub fn set_log_code(&mut self, code: u16) -> io::Result<()> {
        let mut m = [0u8; 22];
        put32(&mut m[0..4], DCI_CMD);
        put32(&mut m[4..8], 0xFFFFFFFF); // DCI_LOG_MASK (all data types)
        put32(&mut m[8..12], self.client_id);
        put32(&mut m[12..16], 1); // set_flag = SET
        put32(&mut m[16..20], 1); // num_codes
        m[20] = code as u8;
        m[21] = (code >> 8) as u8;
        Self::write_all(&mut self.stream, &m)
    }

    /// Read one raw SEQPACKET data record, blocking until data arrives.
    /// `timeout` is ignored for now; the caller drives the read loop and the
    /// daemon blocks here until the modem streams log records.
    pub fn read_record(&self, buf: &mut [u8], _timeout: Duration) -> io::Result<usize> {
        // Block in 1s select slices until a record arrives, so we never busy-spin.
        loop {
            match Self::recv_timeout(&self.stream, buf, Duration::from_secs(1)) {
                Ok(n) if n > 0 => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
                Ok(_) => continue,
            }
        }
    }

    /// Downcast one raw DCI data record into HDLC-encapsulated diag log
    /// messages ready for `MessagesContainer`.
    ///
    /// A DCI data record has a 12-byte outer envelope `[u32 0x40][u32 0]
    /// [u32 payload_len]` followed by `payload_len` bytes of payload. The
    /// payload is a repeating run of log entries, each:
    ///   `[u32 0xFFFFFFFD][u32 0x198][u32 1][u32 0xFFFFFFFF]`  (16-byte header)
    ///   `[u16 len][u16 log_code]`                            (4-byte tuple)
    ///   body of `len - 4` bytes
    /// The body is `Message::Log`'s post-log_type payload
    /// (`[u64 timestamp][u8 ext_header_version][packet]`). Rebuild the canonical
    /// `0x10` `Message::Log` and HDLC-encapsulate it so the downstream
    /// `MessagesContainer::messages()` / QMDL writer parse it.
    ///
    /// Verifified against live MR6500 captures: every entry carried
    /// `code = 0xB0C0` and `ext_header_version = 27`.
    pub fn record_to_messages(record: &[u8]) -> Vec<crate::diag::HdlcEncapsulatedMessage> {
        // 12-byte outer envelope: [0x40][0][payload_len].
        const OUTER_LEN: usize = 12;
        // Per-entry 16-byte header: [0xFFFFFFFD][0x198][1][0xFFFFFFFF].
        const ENTRY_HEADER_LEN: usize = 16;
        if record.len() < OUTER_LEN + ENTRY_HEADER_LEN + 4 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut off = OUTER_LEN;
        while off + ENTRY_HEADER_LEN + 4 <= record.len() {
            // Skip the per-entry 16-byte header, then read [u16 len][u16 code].
            off += ENTRY_HEADER_LEN;
            let len = u16::from_le_bytes([record[off], record[off + 1]]) as usize;
            let code = u16::from_le_bytes([record[off + 2], record[off + 3]]);
            off += 4;
            // `len` counts the `[u16 code]` field plus the body, so the body
            // proper is `len - 4` bytes (verified: `len == body + 4`).
            if len < 4 {
                break;
            }
            let body_len = len - 4;
            let body_end = (off + body_len).min(record.len());
            let body = &record[off..body_end];
            if body.len() == body_len {
                if let Some(raw) = rebuild_log_message_bytes(code, body) {
                    let framed = crate::hdlc::hdlc_encapsulate(&raw, &crate::diag::CRC_CCITT);
                    out.push(crate::diag::HdlcEncapsulatedMessage {
                        len: framed.len() as u32,
                        data: framed,
                    });
                }
            }
            off = body_end;
            if off + ENTRY_HEADER_LEN + 4 > record.len() {
                break;
            }
        }
        out
    }

    pub fn into_inner(self) -> UnixStream {
        self.stream
    }
}

/// Rebuild a canonical `0x10` diag `Log` message from a DCI log `(code, body)`
/// where body = `[u64 timestamp][u8 ext_header_version][packet]`.
fn rebuild_log_message_bytes(code: u16, body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 9 {
        return None;
    }
    let timestamp = u64::from_le_bytes(body[0..8].try_into().ok()?);
    let _ext_header_version = body[8];
    let packet = &body[9..];

    // Canonical Message::Log wire bytes:
    // [0x10][pending u8][outer u16][inner u16][log_type u16][timestamp u64][body]
    // body for LteRrcOtaMessage = [ext_header_version u8][packet]; body len = 1 +
    // packet.len(). inner_length = sizeof(log_type) + sizeof(timestamp) + body_len
    //   = 2 + 8 + (1 + packet.len()) = 11 + packet.len()
    let inner_length = 11u16 + packet.len() as u16;
    let outer_length = inner_length; // outer == inner for a single Log message
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.push(0x10); // cmd
    msg.push(0); // pending_msgs
    msg.extend_from_slice(&outer_length.to_le_bytes());
    msg.extend_from_slice(&inner_length.to_le_bytes());
    msg.extend_from_slice(&code.to_le_bytes());
    msg.extend_from_slice(&timestamp.to_le_bytes());
    msg.extend_from_slice(&body[8..]); // ext_header_version + packet
    Some(msg)
}

#[cfg(test)]
mod test {
    use super::*;

    // Live MR6500 DCI capture (record 1): a single 0xB0C0 entry, 68 bytes.
    const REC1: &[u8] = b"\x40\x00\x00\x00\x00\x00\x00\x00\x38\x00\x00\x00\xfd\xff\xff\xff\x98\x01\x00\x00\x01\x00\x00\x00\xff\xff\xff\xff\x28\x00\xc0\xb0\x0b\x44\x57\x6d\x85\x62\x12\x01\x1b\x10\x10\x10\x60\x00\x93\x00\x6b\x03\x00\x00\x09\x4e\x07\x00\x00\x00\x00\x07\x00\x40\x02\x7c\x65\xad\x12\xe0";

    // Live MR6500 DCI capture (record 0): outer payload_len 108, TWO 0xB0C0
    // entries sharing one SEQPACKET record.
    const REC0: &[u8] = b"\x40\x00\x00\x00\x00\x00\x00\x00\x6c\x00\x00\x00\xfd\xff\xff\xff\x98\x01\x00\x00\x01\x00\x00\x00\xff\xff\xff\xff\x29\x00\xc0\xb0\x05\x6a\x08\x68\x85\x62\x12\x01\x1b\x10\x10\x10\x60\x01\x93\x00\x6b\x03\x00\x00\x00\x00\x0b\x00\x00\x00\x00\x08\x00\x08\x14\x1f\x40\x02\x8d\x98\x24\xfd\xff\xff\xff\x98\x01\x00\x00\x01\x00\x00\x00\xff\xff\xff\xff\x23\x00\xc0\xb0\x6c\x01\x0c\x68\x85\x62\x12\x01\x1b\x10\x10\x10\x60\x01\x93\x00\x6b\x03\x00\x00\x76\x03\x09\x00\x00\x00\x00\x02\x00\x2e\x02";

    #[test]
    fn record_to_messages_single_entry() {
        let msgs = DiagSocket::record_to_messages(REC1);
        assert_eq!(msgs.len(), 1, "expected one 0xB0C0 message, got {msgs:?}");
        // The HDLC-encapsulated message must decapsulate to a Message::Log
        // with log_type 0xB0C0 (not the 0xFFFF misparse).
        let parsed = crate::diag::Message::from_hdlc(&msgs[0].data);
        match parsed {
            Ok(crate::diag::Message::Log { log_type, .. }) => {
                assert_eq!(log_type, 0xB0C0);
            }
            other => panic!("expected Log 0xB0C0, got {other:?}"),
        }
    }

    #[test]
    fn record_to_messages_two_entries_one_record() {
        let msgs = DiagSocket::record_to_messages(REC0);
        assert_eq!(msgs.len(), 2, "expected two 0xB0C0 messages, got {msgs:?}");
        for m in &msgs {
            match crate::diag::Message::from_hdlc(&m.data) {
                Ok(crate::diag::Message::Log { log_type, .. }) => {
                    assert_eq!(log_type, 0xB0C0);
                }
                other => panic!("expected Log 0xB0C0, got {other:?}"),
            }
        }
    }
}
