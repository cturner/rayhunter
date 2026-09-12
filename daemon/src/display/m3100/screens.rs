//! M3100 LCD UI: screen state machine + rendering.
//!
//! Replaces the stock Qt `devuiappd` UI with a native rayhunter-themed UI that
//! reproduces the stock menu tree 1:1 while adding live rayhunter status.
//!
//! Screens:
//!   - Home (status: recording/warning, signal, battery, connected devices)
//!   - Menu (the config.xml menu tree)
//!   - Info panels (swipeable network/messages/charging/battery/usage/notif)
//!   - Individual app screens (Wi-Fi, Settings, About, Help, ...)

use super::canvas::{Canvas, Color};
use super::input::{InputDecoder, InputEvent};
use super::menus::{enabled_menu, MenuApp};
use super::theme;
use crate::display::DisplayState;
use rayhunter::analysis::analyzer::EventType;

/// Which screen is currently shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Screen {
    Home,
    Menu { selected: usize },
    App(&'static str),
    InfoPanel(usize),
}

/// The UI renderer + state machine.
pub struct Ui {
    screen: Screen,
    menu_index: usize,
    info_panel_index: usize,
    decoder: InputDecoder,
    state: DisplayState,
    /// live battery percent (0..=100), None if unreadable
    battery_pct: Option<u8>,
    /// signal/technology string (best-effort)
    tech: String,
    /// # of connected WiFi devices (best-effort)
    device_count: Option<u32>,
}

impl Ui {
    pub fn new() -> Self {
        Ui {
            screen: Screen::Home,
            menu_index: 0,
            info_panel_index: 0,
            decoder: InputDecoder::new(),
            state: DisplayState::Recording,
            battery_pct: None,
            tech: String::new(),
            device_count: None,
        }
    }

    /// Update rayhunter display state (recording/paused/warning).
    pub fn set_state(&mut self, s: DisplayState) {
        self.state = s;
    }

    /// Refresh live data providers (battery/tech/devices) reading sysfs.
    pub fn refresh_live(&mut self) {
        self.battery_pct = read_battery();
        self.tech = read_technology();
        self.device_count = count_devices();
    }

    /// Feed one raw input event; returns whether the UI changed (to trigger a
    /// repaint).
    pub fn feed_raw(&mut self, ev: (u16, u16, i32)) -> bool {
        self.decoder.feed(ev);
        self.drain_events()
    }

    fn drain_events(&mut self) -> bool {
        let events = self.decoder.drain();
        if events.is_empty() {
            return false;
        }
        let mut changed = false;
        for ev in events {
            changed |= self.handle(ev);
        }
        changed
    }

    fn handle(&mut self, ev: InputEvent) -> bool {
        match ev {
            InputEvent::Tap { x, y } => self.on_tap(x, y),
            InputEvent::Swipe { dx } => self.on_swipe(dx),
            InputEvent::ButtonPress => self.on_button(),
            InputEvent::PowerDoublePress => {
                // Power double-press is handled by key_input.rs (recording
                // toggle). Here it can also mean "back to home".
                self.screen = Screen::Home;
                true
            }
        }
    }

    fn on_button(&mut self) -> bool {
        // The single GPIO button toggles between Home and Menu.
        match self.screen {
            Screen::Home => {
                self.screen = Screen::Menu { selected: 0 };
            }
            Screen::Menu { .. } => {
                self.screen = Screen::Home;
            }
            _ => {
                self.screen = Screen::Home;
            }
        }
        true
    }

    fn on_swipe(&mut self, dx: i32) -> bool {
        match self.screen {
            Screen::Home | Screen::InfoPanel(_) => {
                let n = super::menus::INFO_PANELS
                    .iter()
                    .filter(|(_, en)| *en)
                    .count();
                if n == 0 {
                    return false;
                }
                let delta = if dx < 0 { 1i32 } else { -1i32 };
                let cur = self.screen_index();
                let next = (cur + delta).rem_euclid(n as i32) as usize;
                self.info_panel_index = next;
                self.screen = Screen::InfoPanel(next);
                true
            }
            _ => false,
        }
    }

    fn screen_index(&self) -> i32 {
        match self.screen {
            Screen::InfoPanel(i) => i as i32,
            _ => self.info_panel_index as i32,
        }
    }

    fn on_tap(&mut self, _x: u16, _y: u16) -> bool {
        match self.screen {
            Screen::Home => {
                self.screen = Screen::Menu { selected: 0 };
                true
            }
            Screen::Menu { selected } => {
                self.open_menu_item(selected);
                true
            }
            Screen::App(_) => {
                self.screen = Screen::Home;
                true
            }
            Screen::InfoPanel(_) => {
                self.screen = Screen::Home;
                true
            }
        }
    }

    fn open_menu_item(&mut self, selected: usize) {
        let apps: Vec<&MenuApp> = enabled_menu().collect();
        if let Some(app) = apps.get(selected) {
            if app.id == "home" {
                self.screen = Screen::Home;
            } else {
                self.screen = Screen::App(app.id);
            }
        }
    }

    /// Render the current screen into `canvas`.
    pub fn render(&self, canvas: &mut Canvas) {
        canvas.clear(theme::BG_COLOR);
        match self.screen {
            Screen::Home => self.render_home(canvas),
            Screen::Menu { selected } => self.render_menu(canvas, selected),
            Screen::InfoPanel(i) => self.render_info_panel(canvas, i),
            Screen::App(id) => self.render_app(canvas, id),
        }
    }

    // ---- screen renderers ----

    fn render_header(&self, canvas: &mut Canvas, title: &str) {
        canvas.fill_rect(0, 0, Canvas::WIDTH, 24, theme::RAYHUNTER_BLUE);
        canvas.text(4, 4, title, Color::WHITE);
    }

    fn render_home(&self, canvas: &mut Canvas) {
        self.render_header(canvas, "rayhunter");

        // Status banner.
        let (status, color) = match self.state {
            DisplayState::Paused => ("PAUSED", theme::STOCK_GRAY),
            DisplayState::Recording => ("RECORDING", theme::RAYHUNTER_GREEN),
            DisplayState::WarningDetected { event_type } => match event_type {
                EventType::Low => ("WARNING: LOW", theme::STOCK_GREEN),
                EventType::Medium => ("WARNING: MED", Color(0xff, 0xa5, 0x00)),
                EventType::High => ("WARNING: HIGH", theme::STOCK_RED),
                EventType::Informational => ("RECORDING", theme::RAYHUNTER_GREEN),
            },
        };
        let y = 32;
        canvas.text_center((Canvas::WIDTH / 2) as i32, y, status, color);

        let mut row = 72u32;
        // Battery
        match self.battery_pct {
            Some(p) => {
                canvas.text(16, row as i32, "Battery", theme::TEXT_COLOR);
                canvas.text_right(
                    (Canvas::WIDTH - 16) as i32,
                    row as i32,
                    &format!("{}%", p),
                    theme::BATTERY_GREEN,
                );
                row += 24;
            }
            None => {}
        }

        // Network technology
        if !self.tech.is_empty() {
            canvas.text(16, row as i32, "Network", theme::TEXT_COLOR);
            canvas.text_right(
                (Canvas::WIDTH - 16) as i32,
                row as i32,
                &self.tech,
                theme::TEXT_COLOR,
            );
            row += 24;
        }

        // Connected devices
        if let Some(n) = self.device_count {
            canvas.text(16, row as i32, "Devices", theme::TEXT_COLOR);
            canvas.text_right(
                (Canvas::WIDTH - 16) as i32,
                row as i32,
                &n.to_string(),
                theme::TEXT_COLOR,
            );
            row += 24;
        }

        // Hint
        canvas.text_center(
            (Canvas::WIDTH / 2) as i32,
            (Canvas::HEIGHT - 24) as i32,
            "Tap for menu",
            theme::STOCK_DARK_GRAY,
        );
    }

    fn render_menu(&self, canvas: &mut Canvas, selected: usize) {
        self.render_header(canvas, "Menu");
        let apps: Vec<&MenuApp> = enabled_menu().collect();
        let h = theme::MENU_ITEM_HEIGHT;
        let start_y = 24u32;
        for (i, app) in apps.iter().enumerate() {
            let y = start_y + i as u32 * h;
            if y >= Canvas::HEIGHT {
                break;
            }
            let sel = i == selected;
            let fill = if sel {
                theme::RAYHUNTER_BLUE
            } else {
                theme::BG_COLOR
            };
            let fg = if sel { Color::WHITE } else { theme::TEXT_COLOR };
            canvas.fill_rect(0, y as i32, Canvas::WIDTH, h, fill);
            canvas.text(16, (y + (h - 16) / 2) as i32, app.title, fg);
            canvas.hline(0, (y + h - 1) as i32, Canvas::WIDTH, theme::STOCK_GRIDLINE);
        }
    }

    fn render_info_panel(&self, canvas: &mut Canvas, i: usize) {
        let panels: Vec<(&str, bool)> = super::menus::INFO_PANELS
            .iter()
            .filter(|(_, en)| *en)
            .copied()
            .collect();
        let (name, _) = panels.get(i).copied().unwrap_or(("network", true));
        self.render_header(canvas, match name {
            "network" => "Network",
            "messages" => "Messages",
            "universal_charging" => "Charging",
            "battery_preservation" => "Battery",
            "data_usage" => "Data Usage",
            "notifications" => "Notifications",
            _ => name,
        });
        let body = match name {
            "network" => format!("Technology: {}", if self.tech.is_empty() { "—" } else { &self.tech }),
            "messages" => "No new messages".to_string(),
            "universal_charging" => "USB charging available".to_string(),
            "battery_preservation" => {
                format!("Battery: {}", self.battery_pct.map(|p| format!("{}%", p)).unwrap_or_else(|| "?".into()))
            }
            "data_usage" => "Data usage unavailable".to_string(),
            "notifications" => "No notifications".to_string(),
            _ => String::new(),
        };
        canvas.text(16, 40, &body, theme::TEXT_COLOR);
    }

    fn render_app(&self, canvas: &mut Canvas, id: &str) {
        let title = enabled_menu()
            .find(|a| a.id == id)
            .map(|a| a.title)
            .unwrap_or(id);
        self.render_header(canvas, title);
        // Placeholder body for each app (will be fleshed out with live data).
        let body = match id {
            "wifi" => "Wi-Fi settings",
            "connected_devices" => "Connected devices",
            "data_usage" => "Data usage",
            "settings" => "Settings",
            "universal_charging" => "Universal charging",
            "software_update" => "Software update",
            "sms" => "Messages",
            "mifi_info" => "About this device",
            "help" => "Help",
            "sim_unlock" => "SIM status",
            _ => "—",
        };
        canvas.text_center((Canvas::WIDTH / 2) as i32, 96, body, theme::TEXT_COLOR);
        canvas.text_center(
            (Canvas::WIDTH / 2) as i32,
            (Canvas::HEIGHT - 24) as i32,
            "Tap to return",
            theme::STOCK_DARK_GRAY,
        );
    }
}

// ---- live data providers (sysfs) ----

fn read_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn read_battery() -> Option<u8> {
    read_file("/sys/class/power_supply/battery/capacity")
        .and_then(|s| s.parse::<u8>().ok())
}

fn read_technology() -> String {
    // Best-effort: read the modem tech from a few candidate sysfs paths.
    for path in [
        "/sys/class/net/wwan0/device/technology",
        "/sys/class/net/rmnet0/device/technology",
    ] {
        if let Some(v) = read_file(path) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    // Fallback: check for an LTE attach hint.
    String::new()
}

fn count_devices() -> Option<u32> {
    // Count associated stations via dhcp leases.
    let leases = read_file("/tmp/dnsmasq.leases")
        .or_else(|| read_file("/var/lib/dnsmasq/dnsmasq.leases"));
    if let Some(content) = leases {
        let n = content.lines().filter(|l| !l.trim().is_empty()).count() as u32;
        return Some(n);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_starts_on_home() {
        let ui = Ui::new();
        assert_eq!(ui.screen, Screen::Home);
    }

    #[test]
    fn button_toggles_menu() {
        let mut ui = Ui::new();
        assert!(ui.on_button());
        assert!(matches!(ui.screen, Screen::Menu { .. }));
        assert!(ui.on_button());
        assert_eq!(ui.screen, Screen::Home);
    }
}
