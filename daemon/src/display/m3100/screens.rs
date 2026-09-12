//! M3100 LCD UI: screen state machine + rendering.
//!
//! Replaces the stock Qt `devuiappd` UI with a native rayhunter-themed UI that
//! reproduces the stock menu tree 1:1 while adding live rayhunter status.
//!
//! Screens:
//!   - Home (recording/warning status + battery/signal/devices summary)
//!   - Menu (the config.xml menu tree)
//!   - Info panels (swipeable network/messages/charging/battery/usage/notif)
//!   - Individual app screens (Wi-Fi, About, Settings, Help, Messages, ...)

use super::canvas::{Canvas, Color};
use super::data::LiveData;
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
    info_panel_index: usize,
    decoder: InputDecoder,
    state: DisplayState,
    data: LiveData,
}

impl Ui {
    pub fn new() -> Self {
        Ui {
            screen: Screen::Home,
            info_panel_index: 0,
            decoder: InputDecoder::new(),
            state: DisplayState::Recording,
            data: LiveData::default(),
        }
    }

    /// Mutable access to live device data (refresh happens in the UI loop).
    pub fn data_mut(&mut self) -> &mut LiveData {
        &mut self.data
    }

    /// Update rayhunter display state (recording/paused/warning).
    pub fn set_state(&mut self, s: DisplayState) {
        self.state = s;
    }

    /// Feed one raw input event; returns whether the UI changed.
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
                // Power double-press already toggles recording elsewhere
                // (key_input). Here: return to Home.
                self.screen = Screen::Home;
                true
            }
        }
    }

    fn on_button(&mut self) -> bool {
        // The single GPIO button toggles between Home and Menu.
        self.screen = match self.screen {
            Screen::Home => Screen::Menu { selected: 0 },
            _ => Screen::Home,
        };
        true
    }

    fn on_swipe(&mut self, dx: i32) -> bool {
        let panels: Vec<(&str, bool)> = super::menus::INFO_PANELS
            .iter()
            .filter(|(_, en)| *en)
            .copied()
            .collect();
        if panels.is_empty() {
            return false;
        }
        let n = panels.len() as i32;
        // Enter/advance info panel from Home too.
        let cur: i32 = match self.screen {
            Screen::InfoPanel(i) => i as i32,
            _ => self.info_panel_index as i32,
        };
        let delta = if dx < 0 { 1 } else { -1 };
        let next = (cur + delta).rem_euclid(n) as usize;
        self.info_panel_index = next;
        self.screen = Screen::InfoPanel(next);
        true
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
            Screen::App(_) | Screen::InfoPanel(_) => {
                self.screen = Screen::Home;
                true
            }
        }
    }

    fn open_menu_item(&mut self, selected: usize) {
        let apps: Vec<&MenuApp> = enabled_menu().collect();
        if let Some(app) = apps.get(selected) {
            self.screen = if app.id == "home" {
                Screen::Home
            } else {
                Screen::App(app.id)
            };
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

    // ---- shared render helpers ----

    fn render_header(&self, canvas: &mut Canvas, title: &str) {
        canvas.fill_rect(0, 0, Canvas::WIDTH, 24, theme::RAYHUNTER_BLUE);
        canvas.text(4, 4, title, Color::WHITE);
    }

    /// A key/value row: label left, value right (value color optional).
    fn row(
        &self,
        canvas: &mut Canvas,
        y: i32,
        label: &str,
        value: &str,
        value_color: Color,
    ) {
        canvas.text(16, y, label, theme::TEXT_COLOR);
        canvas.text_right((Canvas::WIDTH as i32) - 16, y, value, value_color);
    }

    fn status_banner(&self) -> (&'static str, Color) {
        match self.state {
            DisplayState::Paused => ("PAUSED", theme::STOCK_GRAY),
            DisplayState::Recording => ("RECORDING", theme::RAYHUNTER_GREEN),
            DisplayState::WarningDetected { event_type } => match event_type {
                EventType::Low => ("WARNING: LOW", theme::STOCK_GREEN),
                EventType::Medium => ("WARNING: MEDIUM", Color(0xff, 0xa5, 0x00)),
                EventType::High => ("WARNING: HIGH", theme::STOCK_RED),
                EventType::Informational => ("RECORDING", theme::RAYHUNTER_GREEN),
            },
        }
    }

    // ---- screens ----

    fn render_home(&self, canvas: &mut Canvas) {
        self.render_header(canvas, "rayhunter");

        let (status, color) = self.status_banner();
        canvas.text_center((Canvas::WIDTH / 2) as i32, 34, status, color);

        let mut y = 68i32;
        // battery + charge state
        match self.data.battery_pct {
            Some(p) => {
                let mut v = format!("{p}%");
                if self.data.plugged_in {
                    v.push_str(" (plugged)");
                }
                self.row(canvas, y, "Battery", &v, theme::BATTERY_GREEN);
                y += 22;
            }
            None => {}
        }
        // signal (RSSI) + active band
        let mut sig = String::new();
        if !self.data.rssi.is_empty() {
            sig.push_str(&format!("{} dBm", self.data.rssi));
        }
        if !self.data.active_band.is_empty() {
            if !sig.is_empty() {
                sig.push_str("  ");
            }
            sig.push_str(&format!("B{}", self.data.active_band));
        }
        if !sig.is_empty() {
            self.row(canvas, y, "Signal", &sig, theme::TEXT_COLOR);
            y += 22;
        }
        // operator (MCC/MNC)
        if !self.data.mcc_mnc.is_empty() {
            self.row(canvas, y, "Carrier", &self.data.mcc_mnc, theme::TEXT_COLOR);
            y += 22;
        }
        // connected devices count
        let n = self.data.clients.len();
        self.row(canvas, y, "Devices", &n.to_string(), theme::TEXT_COLOR);
        y += 22;
        // SSID
        if !self.data.ssid.is_empty() {
            self.row(canvas, y, "Wi-Fi", &self.data.ssid, theme::TEXT_COLOR);
        }

        canvas.text_center(
            (Canvas::WIDTH / 2) as i32,
            (Canvas::HEIGHT - 24) as i32,
            "Tap for menu  |  swipe for info",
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

    fn enabled_panels() -> Vec<(&'static str, bool)> {
        super::menus::INFO_PANELS
            .iter()
            .filter(|(_, en)| *en)
            .copied()
            .collect()
    }

    fn render_info_panel(&self, canvas: &mut Canvas, i: usize) {
        let panels = Self::enabled_panels();
        let (name, _) = panels.get(i).copied().unwrap_or(("network", true));
        let title = match name {
            "network" => "Network",
            "messages" => "Messages",
            "universal_charging" => "Charging",
            "battery_preservation" => "Battery",
            "data_usage" => "Data Usage",
            "notifications" => "Notifications",
            _ => name,
        };
        self.render_header(canvas, title);

        let mut y = 40i32;
        match name {
            "network" => {
                if !self.data.mcc_mnc.is_empty() {
                    self.row(canvas, y, "Operator", &self.data.mcc_mnc, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.rssi.is_empty() {
                    self.row(canvas, y, "RSSI", &self.data.rssi, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.active_band.is_empty() {
                    self.row(canvas, y, "Band", &self.data.active_band, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.wan_ip.is_empty() {
                    self.row(canvas, y, "WAN IP", &self.data.wan_ip, theme::TEXT_COLOR);
                }
            }
            "messages" => {
                canvas.text(16, y, "No new messages", theme::STOCK_DARK_GRAY);
            }
            "universal_charging" => {
                let txt = if self.data.plugged_in {
                    "Charging via USB-C"
                } else {
                    "Not charging"
                };
                canvas.text(16, y, txt, theme::TEXT_COLOR);
            }
            "battery_preservation" => {
                let pct = self
                    .data
                    .battery_pct
                    .map(|p| format!("{p}%"))
                    .unwrap_or_else(|| "?".into());
                self.row(canvas, y, "Battery", &pct, theme::BATTERY_GREEN);
            }
            "data_usage" => {
                canvas.text(16, y, "Metered usage", theme::TEXT_COLOR);
                y += 22;
                canvas.text(16, y, "Refer to web UI", theme::STOCK_DARK_GRAY);
            }
            "notifications" => {
                canvas.text(16, y, "No notifications", theme::STOCK_DARK_GRAY);
            }
            _ => {}
        }

        // swipe hint
        canvas.text_center(
            (Canvas::WIDTH / 2) as i32,
            (Canvas::HEIGHT - 16) as i32,
            &format!("swipe  ({}/{})", i + 1, panels.len()),
            theme::STOCK_DARK_GRAY,
        );
    }

    fn render_app(&self, canvas: &mut Canvas, id: &str) {
        let title = enabled_menu()
            .find(|a| a.id == id)
            .map(|a| a.title)
            .unwrap_or(id);
        self.render_header(canvas, title);

        let mut y = 36i32;
        match id {
            "wifi" => {
                if !self.data.ssid.is_empty() {
                    self.row(canvas, y, "SSID", &self.data.ssid, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.channel.is_empty() {
                    self.row(canvas, y, "Channel", &self.data.channel, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.wifi_state.is_empty() {
                    self.row(canvas, y, "Status", &self.data.wifi_state, theme::TEXT_COLOR);
                }
            }
            "connected_devices" => {
                if self.data.clients.is_empty() {
                    canvas.text(16, y, "No devices connected", theme::STOCK_DARK_GRAY);
                } else {
                    for (ip, name) in self.data.clients.iter().take((Canvas::HEIGHT as usize - 60) / 22) {
                        let label = format!("{name}  {ip}");
                        canvas.text(16, y, &label, theme::TEXT_COLOR);
                        y += 22;
                    }
                    let total = self.data.clients.len();
                    canvas.text_center(
                        (Canvas::WIDTH / 2) as i32,
                        (Canvas::HEIGHT - 16) as i32,
                        &format!("{total} device(s)"),
                        theme::STOCK_DARK_GRAY,
                    );
                }
            }
            "data_usage" => {
                canvas.text(16, y, "Metered usage", theme::TEXT_COLOR);
                y += 22;
                canvas.text(16, y, "Refer to web UI", theme::STOCK_DARK_GRAY);
            }
            "settings" => {
                self.row(canvas, y, "Firmware", &self.data.fw_version, theme::TEXT_COLOR);
                y += 22;
                if !self.data.model.is_empty() {
                    self.row(canvas, y, "Model", &self.data.model, theme::TEXT_COLOR);
                }
            }
            "universal_charging" => {
                let txt = if self.data.plugged_in {
                    "Charging via USB-C"
                } else {
                    "Not charging"
                };
                canvas.text(16, y, txt, theme::TEXT_COLOR);
            }
            "sim_unlock" => {
                if !self.data.mcc_mnc.is_empty() {
                    self.row(canvas, y, "Operator", &self.data.mcc_mnc, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.imsi.is_empty() {
                    self.row(canvas, y, "IMSI", &self.data.imsi, theme::TEXT_COLOR);
                }
            }
            "mifi_info" => {
                if !self.data.model.is_empty() {
                    self.row(canvas, y, "Model", &self.data.model, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.fw_version.is_empty() {
                    self.row(canvas, y, "Firmware", &self.data.fw_version, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.lan_ip.is_empty() {
                    self.row(canvas, y, "LAN IP", &self.data.lan_ip, theme::TEXT_COLOR);
                    y += 22;
                }
                if !self.data.wan_ip.is_empty() {
                    self.row(canvas, y, "WAN IP", &self.data.wan_ip, theme::TEXT_COLOR);
                }
            }
            "help" => {
                canvas.text(16, y, "rayhunter on M3100", theme::TEXT_COLOR);
                y += 22;
                canvas.text(16, y, "Tap button for menu", theme::STOCK_DARK_GRAY);
            }
            _ => {
                canvas.text_center(
                    (Canvas::WIDTH / 2) as i32,
                    96,
                    "Not yet implemented",
                    theme::STOCK_DARK_GRAY,
                );
            }
        }

        canvas.text_center(
            (Canvas::WIDTH / 2) as i32,
            (Canvas::HEIGHT - 16) as i32,
            "Tap to return",
            theme::STOCK_DARK_GRAY,
        );
    }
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

    #[test]
    fn swipe_advances_info_panel() {
        let mut ui = Ui::new();
        assert!(ui.on_swipe(1));
        assert!(matches!(ui.screen, Screen::InfoPanel(_)));
    }
}
