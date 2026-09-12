//! Menu tree + screen definitions for the M3100 UI, mirroring
//! `/opt/nvtl/data/branding/etc/devui/config.xml` (the authoritative 1:1 spec).
//!
//! Enabled flags and ordering are taken verbatim from the `<Menu>` and
//! `<InfoPanel>` sections so the port matches the stock device exactly.

/// A top-level menu app, matching the `<Menu><App id=...>` entries.
pub struct MenuApp {
    pub id: &'static str,
    pub title: &'static str,
    pub enabled: bool,
}

/// Menu order is the `<Menu>` order in config.xml (edited: network-function
/// apps come first, Home is last as in the stock list).
pub const MENU: &[MenuApp] = &[
    MenuApp { id: "sim_unlock", title: "SIM", enabled: true },
    MenuApp { id: "wifi", title: "Wi-Fi", enabled: true },
    MenuApp { id: "connected_devices", title: "Connected Devices", enabled: true },
    MenuApp { id: "data_usage", title: "Data Usage", enabled: true },
    MenuApp { id: "settings", title: "Settings", enabled: true },
    MenuApp { id: "speed_test", title: "Speed Test", enabled: false },
    MenuApp { id: "universal_charging", title: "Universal Charging", enabled: true },
    MenuApp { id: "file_sharing", title: "File Sharing", enabled: false },
    MenuApp { id: "software_update", title: "Software Update", enabled: true },
    MenuApp { id: "sms", title: "Messages", enabled: true },
    MenuApp { id: "mifi_info", title: "About", enabled: true },
    MenuApp { id: "help", title: "Help", enabled: true },
    MenuApp { id: "home", title: "Home", enabled: true },
];

/// The swipeable info-panel list (order = `<InfoPanel><Panels>` order).
pub const INFO_PANELS: &[(&str, bool)] = &[
    ("network", true),
    ("messages", true),
    ("universal_charging", true),
    ("battery_preservation", true),
    ("mifi_sharing", false),
    ("data_usage", true),
    ("notifications", true),
];

/// Enabled menu apps (filtered), used by the renderer.
pub fn enabled_menu() -> impl Iterator<Item = &'static MenuApp> {
    MENU.iter().filter(|a| a.enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_has_home_last() {
        assert_eq!(MENU.last().unwrap().id, "home");
    }

    #[test]
    fn enabled_excludes_speed_test_and_file_sharing() {
        let enabled: Vec<_> = enabled_menu().map(|a| a.id).collect();
        assert!(!enabled.contains(&"speed_test"));
        assert!(!enabled.contains(&"file_sharing"));
        assert!(enabled.contains(&"wifi"));
    }
}
