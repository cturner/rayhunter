//! evdev input handling for the M3100 LCD UI.
//!
//! Three input devices (mapped on-device):
//!   - `/dev/input/event0` = qpnp_pon (power button)
//!   - `/dev/input/event1` = soc:gpio_keys (single physical button)
//!   - `/dev/input/event2` = cyttsp5_mt (Cypress TrueTouch multitouch)
//!
//! We read raw `struct input_event` (native endian, 24 bytes in-memory but 16
//! bytes of interest: type/code/value at offsets 8/10/14 in the 32-byte layout
//! used elsewhere). Touch produces multitouch ABS slots (the panel sends
//! ABS_MT_POSITION_X/Y and BTN_TOUCH / key BTN_TOUCH for tap-up).
//!
//! Events are folded into a small high-level `InputEvent` stream consumed by
//! the screen state machine.

use std::time::{Duration, Instant};

/// High-level input semantics for the UI.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InputEvent {
    /// A tap at framebuffer coordinates (pixels), on release.
    Tap { x: u16, y: u16 },
    /// A horizontal swipe: negative dx = left swipe, positive = right swipe.
    Swipe { dx: i32 },
    /// The physical GPIO button was pressed and released (short press).
    ButtonPress,
    /// Power-button double press (used to start/stop recording elsewhere).
    PowerDoublePress,
}

/// Size of a Linux `struct input_event` for this target (armv7-unknown-linux-
/// musleabihf, 32-bit): `struct timeval` = 2x i32 = 8 bytes, then u16 type,
/// u16 code, i32 value => 16 bytes. (On 64-bit targets `timeval` is 16 bytes,
/// making the struct 24 bytes — offsets shift accordingly.)
const INPUT_EVENT_SIZE: usize = 16;

/// Decode a little-endian `struct input_event` into (type, code, value).
///
/// 32-bit (armv7) layout: tv_sec[0..4] tv_usec[4..8] type[8..10] code[10..12]
/// value[12..16].
fn decode_ev(buf: &[u8]) -> (u16, u16, i32) {
    let t = u16::from_le_bytes([buf[8], buf[9]]);
    let code = u16::from_le_bytes([buf[10], buf[11]]);
    let value = i32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    (t, code, value)
}

const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_ABS: u16 = 0x03;

/// Linux key/button codes we care about.
const BTN_TOUCH: u16 = 0x14a;
const KEY_POWER: u16 = 0x74;
const BTN_1: u16 = 0x100;

const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;

/// A stateful decoder for a single event device stream. Feeds `InputEvent`s.
pub struct InputDecoder {
    // touch
    touching: bool,
    last_x: i32,
    last_y: i32,
    touch_down_at: Option<Instant>,
    // accumulated raw X/Y deltas since touch-down for swipe detection
    down_x: i32,
    down_y: i32,
    moved: bool,
    // power double-press
    last_power_up: Option<Instant>,
    // gpio button
    last_button_up: Option<Instant>,
    pending: Vec<InputEvent>,
}

impl Default for InputDecoder {
    fn default() -> Self {
        InputDecoder {
            touching: false,
            last_x: 0,
            last_y: 0,
            touch_down_at: None,
            down_x: 0,
            down_y: 0,
            moved: false,
            last_power_up: None,
            last_button_up: None,
            pending: Vec::new(),
        }
    }
}

/// Classification tolerances.
const SWIPE_DISTANCE: i32 = 30;
const TAP_MAX_MOVE: i32 = 12;
const TAP_MAX_DURATION: Duration = Duration::from_millis(500);

impl InputDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push one decoded `struct input_event` (24 bytes). Any resulting
    /// high-level events are accumulated in `self.pending`.
    pub fn feed(&mut self, ev: (u16, u16, i32)) {
        let (t, code, value) = ev;
        let now = Instant::now();
        match t {
            EV_KEY => {
                // BTN_TOUCH (touch primary contact) or BTN_1 (gpio button).
                if code == BTN_TOUCH {
                    if value == 1 {
                        self.touching = true;
                        self.touch_down_at = Some(now);
                        self.down_x = self.last_x;
                        self.down_y = self.last_y;
                        self.moved = false;
                    } else if value == 0 {
                        // Touch release -> decide tap vs swipe.
                        if self.touching {
                            self.finish_touch(now);
                        }
                        self.touching = false;
                    }
                } else if code == KEY_POWER {
                    if value == 0 {
                        self.finish_power(now);
                    }
                } else if code == BTN_1 {
                    if value == 0 {
                        self.finish_button(now);
                    }
                }
            }
            EV_ABS => {
                if code == ABS_MT_POSITION_X || code == ABS_X {
                    let nx = value;
                    if nx != self.last_x {
                        self.moved = self.moved
                            || (nx - self.down_x).abs() > TAP_MAX_MOVE;
                        self.last_x = nx;
                    }
                } else if code == ABS_MT_POSITION_Y || code == ABS_Y {
                    let ny = value;
                    if ny != self.last_y {
                        self.moved = self.moved
                            || (ny - self.down_y).abs() > TAP_MAX_MOVE;
                        self.last_y = ny;
                    }
                }
            }
            EV_SYN => { /* batch boundary; nothing per-event */ }
            _ => {}
        }
    }

    fn finish_touch(&mut self, _now: Instant) {
        let x = self.last_x as u16;
        let y = self.last_y as u16;
        let dx = self.last_x - self.down_x;
        let _dy = self.last_y - self.down_y;

        if dx.abs() >= SWIPE_DISTANCE {
            self.pending.push(InputEvent::Swipe { dx });
        } else if !self.moved {
            // Quick contact = tap.
            self.pending.push(InputEvent::Tap { x, y });
        }
        // else: slow drag, ignore.
    }

    fn finish_power(&mut self, now: Instant) {
        // Double-press detection: two releases within 800ms.
        if let Some(last) = self.last_power_up {
            if now.duration_since(last) <= Duration::from_millis(800) {
                self.pending.push(InputEvent::PowerDoublePress);
                self.last_power_up = None;
                return;
            }
        }
        self.last_power_up = Some(now);
    }

    fn finish_button(&mut self, now: Instant) {
        // Debounce: ignore repeats within 100ms.
        if let Some(last) = self.last_button_up {
            if now.duration_since(last) < Duration::from_millis(100) {
                return;
            }
        }
        self.last_button_up = Some(now);
        self.pending.push(InputEvent::ButtonPress);
    }

    /// Drain accumulated high-level events.
    pub fn drain(&mut self) -> Vec<InputEvent> {
        std::mem::take(&mut self.pending)
    }
}

/// Parse a raw 24/32-byte `input_event` into (type, code, value). The caller
/// supplies the buffer as read; we accept either the 24-byte native struct or
/// the 32-byte padded form used by the pre-existing key_input.rs (fields at the
/// same offsets only if identical layout — here we require 24-byte).
pub fn parse_event(buf: &[u8]) -> (u16, u16, i32) {
    decode_ev(&buf[..INPUT_EVENT_SIZE])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_touch_x() {
        // EV_ABS, code=ABS_MT_POSITION_X, value=160 (16-byte armv7 layout)
        let mut ev = [0u8; 16];
        ev[8] = EV_ABS as u8; // type lo
        ev[10] = ABS_MT_POSITION_X as u8;
        ev[12] = 160;
        let (t, code, value) = parse_event(&ev);
        assert_eq!(t, EV_ABS);
        assert_eq!(code, ABS_MT_POSITION_X);
        assert_eq!(value, 160);
    }

    #[test]
    fn tap_produces_event() {
        let mut d = InputDecoder::new();
        // touch down
        d.feed((EV_ABS, ABS_MT_POSITION_X, 100));
        d.feed((EV_ABS, ABS_MT_POSITION_Y, 50));
        d.feed((EV_KEY, BTN_TOUCH, 1));
        // touch up (no move)
        d.feed((EV_KEY, BTN_TOUCH, 0));
        let evs = d.drain();
        assert!(matches!(evs.as_slice(), [InputEvent::Tap { x: 100, y: 50 }]));
    }

    #[test]
    fn swipe_produces_event() {
        let mut d = InputDecoder::new();
        d.feed((EV_ABS, ABS_MT_POSITION_X, 100));
        d.feed((EV_ABS, ABS_MT_POSITION_Y, 50));
        d.feed((EV_KEY, BTN_TOUCH, 1));
        d.feed((EV_ABS, ABS_MT_POSITION_X, 200)); // big move right
        d.feed((EV_KEY, BTN_TOUCH, 0));
        let evs = d.drain();
        assert!(matches!(evs.as_slice(), [InputEvent::Swipe { dx }] if *dx > 0));
    }
}
