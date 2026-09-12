//! Theme tokens for the M3100 rayhunter LCD.
//!
//! Combines the rayhunter brand palette (shared with the MR6500 web UI) with
//! the stock M3100 devui color scheme read from
//! `/opt/nvtl/data/branding/etc/devui/config.xml`, so the 1:1 port reads like
//! the original while carrying rayhunter identity.

use super::canvas::Color;

// --- rayhunter brand (web UI `@theme` tokens) ---
pub const RAYHUNTER_BLUE: Color = Color(0x4e, 0x4e, 0xb1);
pub const RAYHUNTER_DARK_BLUE: Color = Color(0x3f, 0x3d, 0xa0);
pub const RAYHUNTER_GREEN: Color = Color(0x94, 0xea, 0x18);

// --- stock M3100 devui palette (from config.xml <Configs>) ---
pub const STOCK_GREEN: Color = Color(0x00, 0x9b, 0x00); // <GreenColor> toggles
pub const STOCK_RED: Color = Color(0xcd, 0x04, 0x0b); // <RedColor>
pub const STOCK_GRAY: Color = Color(0x95, 0x95, 0x95); // progress bg / disabled
pub const STOCK_DARK_GRAY: Color = Color(0x7a, 0x7a, 0x7a);
pub const STOCK_DISABLED: Color = Color(0xcc, 0xcc, 0xcc);
pub const STOCK_GRIDLINE: Color = Color(0xf2, 0xf2, 0xf2);
pub const BATTERY_GREEN: Color = Color(0x41, 0xcc, 0x22); // <BatteryIndicatorColor>

pub const TEXT_COLOR: Color = Color::BLACK;
pub const BG_COLOR: Color = Color::WHITE;

/// Menu list geometry (from config.xml `<MenuItemHeight>` etc.).
pub const MENU_ITEM_HEIGHT: u32 = 48;
pub const PIXEL_SIZE: u32 = 16; // base font height
pub const TOP_MARGIN: u32 = 10;
pub const BOTTOM_MARGIN: u32 = 10;
pub const LEFT_MARGIN: u32 = 10;
pub const RIGHT_MARGIN: u32 = 10;
