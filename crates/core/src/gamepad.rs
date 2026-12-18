//! Native XInput (`xinput1_4.dll` / `xinput1_3.dll`) and Linux `evdev` gamepad reader.
//!
//! Resolves ordinal `100` (`XInputGetStateEx`) dynamically to expose the Xbox Guide / PS button
//! (`0x0400`) alongside standard buttons and analog triggers (`LT`/`RT`), falling back to
//! `XInputGetState` when unavailable.

/// Virtual bit flags representing pressed controller buttons & trigger thresholds.
pub const PAD_DPAD_UP: u32 = 0x0001;
pub const PAD_DPAD_DOWN: u32 = 0x0002;
pub const PAD_DPAD_LEFT: u32 = 0x0004;
pub const PAD_DPAD_RIGHT: u32 = 0x0008;
pub const PAD_START: u32 = 0x0010;
pub const PAD_BACK: u32 = 0x0020;
pub const PAD_LTHUMB: u32 = 0x0040;
pub const PAD_RTHUMB: u32 = 0x0080;
pub const PAD_LB: u32 = 0x0100;
pub const PAD_RB: u32 = 0x0200;
pub const PAD_GUIDE: u32 = 0x0400; // Exposed by XInputGetStateEx (ordinal 100)
pub const PAD_A: u32 = 0x1000;
pub const PAD_B: u32 = 0x2000;
pub const PAD_X: u32 = 0x4000;
pub const PAD_Y: u32 = 0x8000;
pub const PAD_LT: u32 = 1 << 16;
pub const PAD_RT: u32 = 1 << 17;

/// Live snapshot of the first connected gamepad (used for hotkey recording & live tester).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct GamepadSnapshot {
    pub connected: bool,
    pub slot: u32,
    pub is_playstation: bool,
    pub kind_label: Option<&'static str>,
    pub battery: Option<&'static str>,
    pub buttons_mask: u32,
    pub lt: f32,
    pub rt: f32,
    pub lx: f32,
    pub ly: f32,
    pub rx: f32,
    pub ry: f32,
}

struct PadButtonEntry {
    bit: u32,
    ffxi_code: Option<i32>,
    xbox_mask: &'static str,
    ps_mask: &'static str,
    xbox_badge: &'static str,
    ps_badge: &'static str,
    xbox_color: Option<u32>,
    ps_color: Option<u32>,
}

/// Single authoritative controller button table (mask display order, FFXI `padsin000` XInput
/// codes `0..=15`, Xbox/PlayStation labels, and face-button accent colors).
const PAD_BUTTONS: &[PadButtonEntry] = &[
    PadButtonEntry { bit: PAD_GUIDE,      ffxi_code: None,     xbox_mask: "Guide",   ps_mask: "PS",            xbox_badge: "Guide",   ps_badge: "PS",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_LB,         ffxi_code: Some(8),  xbox_mask: "LB",      ps_mask: "L1",            xbox_badge: "LB",      ps_badge: "L1",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_RB,         ffxi_code: Some(11), xbox_mask: "RB",      ps_mask: "R1",            xbox_badge: "RB",      ps_badge: "R1",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_LT,         ffxi_code: Some(9),  xbox_mask: "LT",      ps_mask: "L2",            xbox_badge: "LT",      ps_badge: "L2",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_RT,         ffxi_code: Some(12), xbox_mask: "RT",      ps_mask: "R2",            xbox_badge: "RT",      ps_badge: "R2",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_BACK,       ffxi_code: Some(15), xbox_mask: "View",    ps_mask: "Create",        xbox_badge: "View",    ps_badge: "Create",  xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_START,      ffxi_code: Some(14), xbox_mask: "Menu",    ps_mask: "Options",       xbox_badge: "Menu",    ps_badge: "Options", xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_LTHUMB,     ffxi_code: Some(10), xbox_mask: "LS",      ps_mask: "L3",            xbox_badge: "LS",      ps_badge: "L3",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_RTHUMB,     ffxi_code: Some(13), xbox_mask: "RS",      ps_mask: "R3",            xbox_badge: "RS",      ps_badge: "R3",      xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_DPAD_UP,    ffxi_code: Some(6),  xbox_mask: "D-Up",    ps_mask: "D-Up",          xbox_badge: "D-Up",    ps_badge: "D-Up",    xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_DPAD_DOWN,  ffxi_code: Some(7),  xbox_mask: "D-Down",  ps_mask: "D-Down",        xbox_badge: "D-Down",  ps_badge: "D-Down",  xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_DPAD_LEFT,  ffxi_code: Some(5),  xbox_mask: "D-Left",  ps_mask: "D-Left",        xbox_badge: "D-Left",  ps_badge: "D-Left",  xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_DPAD_RIGHT, ffxi_code: Some(4),  xbox_mask: "D-Right", ps_mask: "D-Right",       xbox_badge: "D-Right", ps_badge: "D-Right", xbox_color: None,           ps_color: None },
    PadButtonEntry { bit: PAD_A,          ffxi_code: Some(3),  xbox_mask: "A",       ps_mask: "Cross (×)",     xbox_badge: "A",       ps_badge: "×",       xbox_color: Some(0x6CC24A), ps_color: Some(0x7FA9EE) },
    PadButtonEntry { bit: PAD_B,          ffxi_code: Some(0),  xbox_mask: "B",       ps_mask: "Circle (○)",    xbox_badge: "B",       ps_badge: "○",       xbox_color: Some(0xE9493F), ps_color: Some(0xEE6F6F) },
    PadButtonEntry { bit: PAD_X,          ffxi_code: Some(1),  xbox_mask: "X",       ps_mask: "Square (□)",    xbox_badge: "X",       ps_badge: "□",       xbox_color: Some(0x3D8EEA), ps_color: Some(0xE68BC8) },
    PadButtonEntry { bit: PAD_Y,          ffxi_code: Some(2),  xbox_mask: "Y",       ps_mask: "Triangle (△)",  xbox_badge: "Y",       ps_badge: "△",       xbox_color: Some(0xF2C232), ps_color: Some(0x3EC6A4) },
];

/// Format a button/trigger bitmask into a human-readable combo using Xbox or PlayStation labels.
pub fn format_pad_mask_for_family(mask: u32, is_playstation: bool) -> String {
    let parts: Vec<&str> = PAD_BUTTONS
        .iter()
        .filter(|b| (mask & b.bit) != 0)
        .map(|b| if is_playstation { b.ps_mask } else { b.xbox_mask })
        .collect();
    if parts.is_empty() {
        "Not set".into()
    } else {
        parts.join(" + ")
    }
}

/// Format a button/trigger bitmask into a human-readable combo like `"Guide"` or `"LB + RB"`.
pub fn format_pad_mask(mask: u32) -> String {
    format_pad_mask_for_family(mask, false)
}

// FFXI `padsin000` XInput mapping (`FFXiMain.dll` `0x1032A818`,
// `FFXiPadConfig.exe` `0x6EF318` & `0x6EF8C8`).

/// Official Square Enix US/EU XInput `padsin000` 32-slot table (`FFXiPadConfig.exe` `0x6EF8C8`).
///
/// Button codes `0..=15` correspond directly to `FFXiMain.dll`'s XInput table `dword_1032A818`
/// (`1 << code`): `0`=B/○, `1`=X/□, `2`=Y/△, `3`=A/×, `4`=D-Right, `5`=D-Left, `6`=D-Up,
/// `7`=D-Down, `8`=LB/L1, `9`=LT/L2, `10`=LS/L3, `11`=RB/R1, `12`=RT/R2, `13`=RS/R3,
/// `14`=Menu/Options, `15`=View/Create, `-1`=Unbound.
pub const FFXI_XINPUT_DEFAULT_PADSIN: [i32; 32] = [
    8, 9, 13, 12, 10, 0, 1, 3, 2, 15, -1, -1, 14, -33, -33, 32, 32, -36, -36, 35, 35, 6, 7, 5, 4,
    11, -1, -1, -1, -1, -1, -1,
];

/// Canonical US/EU XInput `padsin000` registry string (`FFXiPadConfig.exe` `0x6EF8C8`).
pub const FFXI_XINPUT_DEFAULT_PADSIN_STR: &str =
    "8,9,13,12,10,0,1,3,2,15,-1,-1,14,-33,-33,32,32,-36,-36,35,35,6,7,5,4,11,-1,-1,-1,-1,-1,-1";

/// Bindable FFXI action slot indices inside `padsin000` (`FFXiPadConfig.exe` `dword_6EF318`).
pub const FFXI_BINDABLE_BUTTON_SLOTS: &[usize] =
    &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 25, 26, 27, 28, 29, 30, 31];

/// Earlier V2 builds accidentally stored a DirectInput axis/button preset string under XInput mode.
/// Recognize and upgrade it transparently so existing profiles immediately get verified XInput codes.
pub const LEGACY_DIRECTINPUT_PADSIN: &str =
    "8,9,14,13,10,3,1,0,2,16,25,26,15,23,24,22,21,19,20,18,17,6,7,5,4,12,31,32,33,34,35,36";

/// Returns `true` when `raw` matches the legacy DirectInput `padsin000` string written by early V2 builds.
pub fn is_legacy_directinput_padsin(raw: &str) -> bool {
    raw.trim() == LEGACY_DIRECTINPUT_PADSIN
}

/// Parse a `padsin000` CSV string into its 32-slot integer array, defaulting missing entries to
/// Square Enix's verified US/EU XInput preset.
pub fn parse_padsin(raw: Option<&str>) -> [i32; 32] {
    let mut out = FFXI_XINPUT_DEFAULT_PADSIN;
    let Some(s) = raw else {
        return out;
    };
    if is_legacy_directinput_padsin(s) {
        return out;
    }
    let mut parsed_any = false;
    for (dst, tok) in out.iter_mut().zip(s.split([',', ' ']).filter(|t| !t.is_empty())) {
        if let Ok(v) = tok.trim().parse::<i32>() {
            *dst = v;
            parsed_any = true;
        }
    }
    if parsed_any {
        out
    } else {
        FFXI_XINPUT_DEFAULT_PADSIN
    }
}

/// Serialize a 32-slot `padsin000` array into the exact comma-separated format `FFXiMain.dll` reads.
pub fn format_padsin(slots: &[i32; 32]) -> String {
    let mut out = String::with_capacity(96);
    for (i, v) in slots.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&v.to_string());
    }
    out
}

/// Map a pressed `PAD_*` bitmask to its FFXI XInput `padsin000` button code (`0..=15`).
/// Ignores `PAD_GUIDE` (not bindable inside FFXI).
pub fn pad_mask_to_ffxi_code(mask: u32) -> Option<i32> {
    PAD_BUTTONS
        .iter()
        .filter_map(|b| b.ffxi_code.filter(|_| (mask & b.bit) != 0))
        .min()
}

/// Map an FFXI XInput `padsin000` button code (`0..=15`) back to its `PAD_*` live-highlight bit.
pub fn ffxi_code_to_pad_bit(code: i32) -> Option<u32> {
    PAD_BUTTONS
        .iter()
        .find(|b| b.ffxi_code == Some(code))
        .map(|b| b.bit)
}

/// Format an FFXI `padsin000` button code into a DualSense or Xbox badge label and optional
/// signature face-button accent color.
pub fn format_ffxi_code_for_family(
    code: i32,
    is_playstation: bool,
) -> (&'static str, Option<u32>) {
    if code < 0 {
        return ("Unbound", None);
    }
    match PAD_BUTTONS.iter().find(|b| b.ffxi_code == Some(code)) {
        Some(b) if is_playstation => (b.ps_badge, b.ps_color),
        Some(b) => (b.xbox_badge, b.xbox_color),
        None => ("Button", None),
    }
}

/// Human-readable FFXI action name for a `padsin000` slot index.
pub fn ffxi_slot_label(slot: usize) -> &'static str {
    match slot {
        0 => "Auto-run",
        1 => "Macro palette (Ctrl)",
        2 => "First / third person",
        3 => "Macro palette (Alt)",
        4 => "Heal / Lock target",
        5 => "Cancel",
        6 => "Main menu",
        7 => "Confirm",
        8 => "Active window",
        9 => "Hide windows",
        10 => "Menu movement",
        11 => "Camera movement",
        12 => "Log out",
        25 => "Screenshot",
        26 => "Directional controls",
        27 => "Shutdown",
        28 => "Target nearest NPC",
        29 => "Combination modifier",
        30 => "Jump (/jump)",
        31 => "Map (/map)",
        _ => "Controller action",
    }
}

/// Poll all currently connected gamepads (up to 4 slots).
pub fn poll_all_gamepads() -> Vec<GamepadSnapshot> {
    #[cfg(windows)]
    {
        win32_xinput::poll_all()
    }
    #[cfg(target_os = "linux")]
    {
        linux_evdev::poll_all()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Poll the first connected gamepad (Win32 XInput on Windows, native `/dev/input/event*` evdev on Linux).
pub fn poll_primary_gamepad() -> GamepadSnapshot {
    #[cfg(windows)]
    {
        win32_xinput::poll_first()
    }
    #[cfg(target_os = "linux")]
    {
        linux_evdev::poll_first()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        GamepadSnapshot::default()
    }
}

/// Return the combined pressed button mask across all connected gamepads.
pub fn poll_any_gamepad_mask() -> u32 {
    #[cfg(windows)]
    {
        win32_xinput::poll_combined_mask()
    }
    #[cfg(target_os = "linux")]
    {
        linux_evdev::poll_combined_mask()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        0
    }
}

/// True if at least one gamepad is currently connected (honoring the 2 s disconnected-slot
/// rescan backoff on Windows so idle hot-plug detection never hammers XInput).
pub fn any_gamepad_connected() -> bool {
    #[cfg(windows)]
    {
        win32_xinput::any_connected()
    }
    #[cfg(target_os = "linux")]
    {
        linux_evdev::any_connected()
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        false
    }
}

/// Trigger a brief 300 ms dual-motor rumble pulse on gamepad `slot` (non-blocking).
pub fn pulse_gamepad_vibration(slot: u32) {
    #[cfg(windows)]
    {
        win32_xinput::pulse_rumble(slot);
    }
    #[cfg(target_os = "linux")]
    {
        linux_evdev::pulse_rumble(slot);
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let _ = slot;
    }
}

#[cfg(windows)]
mod win32_xinput {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    const RESCAN_INTERVAL_MS: u64 = 2_000;
    const BATTERY_CACHE_TTL: Duration = Duration::from_secs(30);

    static EPOCH: OnceLock<Instant> = OnceLock::new();
    /// Bitmask of currently connected XInput slots (bits 0..4).
    static CONNECTED_SLOTS: AtomicU32 = AtomicU32::new(0);
    /// Monotonic millisecond timestamp (+1) of the last disconnected-slot probe (`0` = never scanned).
    static LAST_RESCAN_MS: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone, Copy, Default)]
    struct BatteryCacheEntry {
        fetched_at: Option<Instant>,
        value: Option<&'static str>,
    }

    static BATTERY_CACHE: OnceLock<Mutex<[BatteryCacheEntry; 4]>> = OnceLock::new();

    fn battery_cache() -> &'static Mutex<[BatteryCacheEntry; 4]> {
        BATTERY_CACHE.get_or_init(|| Mutex::new([BatteryCacheEntry::default(); 4]))
    }

    fn clear_battery_cache(slot: u32) {
        let idx = slot as usize;
        if idx < 4
            && let Ok(mut guard) = battery_cache().lock()
        {
            guard[idx] = BatteryCacheEntry::default();
        }
    }

    fn now_ms() -> u64 {
        EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
    }

    fn take_rescan_window() -> bool {
        let now = now_ms();
        let prev = LAST_RESCAN_MS.load(Ordering::Acquire);
        if prev == 0 || now.saturating_sub(prev) >= RESCAN_INTERVAL_MS {
            LAST_RESCAN_MS
                .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        } else {
            false
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XInputGamepad {
        buttons: u16,
        left_trigger: u8,
        right_trigger: u8,
        thumb_lx: i16,
        thumb_ly: i16,
        thumb_rx: i16,
        thumb_ry: i16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XInputState {
        packet_number: u32,
        gamepad: XInputGamepad,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XInputVibration {
        left_motor: u16,
        right_motor: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XInputBatteryInfo {
        battery_type: u8,
        battery_level: u8,
    }

    type FnXInputGetState = unsafe extern "system" fn(u32, *mut XInputState) -> u32;
    type FnXInputSetState = unsafe extern "system" fn(u32, *mut XInputVibration) -> u32;
    type FnXInputGetBattery = unsafe extern "system" fn(u32, u8, *mut XInputBatteryInfo) -> u32;

    struct XInputApi {
        get_state: Option<FnXInputGetState>,
        set_state: Option<FnXInputSetState>,
        get_battery: Option<FnXInputGetBattery>,
    }

    static API: OnceLock<XInputApi> = OnceLock::new();

    fn api() -> &'static XInputApi {
        API.get_or_init(|| unsafe {
            let candidates = [c"xinput1_4.dll", c"xinput1_3.dll", c"xinput9_1_0.dll"];
            for name in candidates {
                let h = LoadLibraryA(name.as_ptr().cast());
                if h.is_null() {
                    continue;
                }
                // Ordinal 100 is `XInputGetStateEx` (identical struct, includes Guide bit 0x0400).
                let proc = GetProcAddress(h, 100usize as *const u8)
                    .or_else(|| GetProcAddress(h, c"XInputGetState".as_ptr().cast()));
                if let Some(p) = proc {
                    let get_state: FnXInputGetState = std::mem::transmute(p);
                    let set_state: Option<FnXInputSetState> =
                        GetProcAddress(h, c"XInputSetState".as_ptr().cast())
                            .map(|f| std::mem::transmute(f));
                    let get_battery: Option<FnXInputGetBattery> =
                        GetProcAddress(h, c"XInputGetBatteryInformation".as_ptr().cast())
                            .map(|f| std::mem::transmute(f));
                    return XInputApi {
                        get_state: Some(get_state),
                        set_state,
                        get_battery,
                    };
                }
            }
            XInputApi {
                get_state: None,
                set_state: None,
                get_battery: None,
            }
        })
    }

    fn read_battery(slot: u32) -> Option<&'static str> {
        let idx = slot as usize;
        if idx < 4
            && let Ok(guard) = battery_cache().lock()
            && let Some(ts) = guard[idx].fetched_at
            && ts.elapsed() < BATTERY_CACHE_TTL
        {
            return guard[idx].value;
        }
        let get_bat = api().get_battery?;
        let mut info = XInputBatteryInfo::default();
        let value = if unsafe { get_bat(slot, 0, &mut info) } != 0 {
            None
        } else {
            match info.battery_type {
                1 => Some("Wired"),
                2 | 3 => Some(match info.battery_level {
                    0 => "Battery Empty",
                    1 => "Battery Low",
                    2 => "Battery Medium",
                    _ => "Battery Full",
                }),
                _ => None,
            }
        };
        if idx < 4
            && let Ok(mut guard) = battery_cache().lock()
        {
            guard[idx] = BatteryCacheEntry {
                fetched_at: Some(Instant::now()),
                value,
            };
        }
        value
    }

    pub fn pulse_rumble(slot: u32) {
        let Some(set_state) = api().set_state else {
            return;
        };
        std::thread::spawn(move || unsafe {
            let mut on = XInputVibration {
                left_motor: 30_000,
                right_motor: 36_000,
            };
            let _ = set_state(slot, &mut on);
            std::thread::sleep(std::time::Duration::from_millis(280));
            let mut off = XInputVibration::default();
            let _ = set_state(slot, &mut off);
        });
    }

    fn state_to_mask(gp: &XInputGamepad) -> u32 {
        let mut mask = gp.buttons as u32;
        if gp.left_trigger > 90 {
            mask |= PAD_LT;
        }
        if gp.right_trigger > 90 {
            mask |= PAD_RT;
        }
        mask
    }

    fn norm_axis(v: i16) -> f32 {
        let f = (v as f32) / 32767.0;
        if f.abs() < 0.08 {
            0.0
        } else {
            f.clamp(-1.0, 1.0)
        }
    }

    fn snapshot_from_state(slot: u32, gp: &XInputGamepad) -> GamepadSnapshot {
        GamepadSnapshot {
            connected: true,
            slot,
            is_playstation: false,
            kind_label: Some("Xbox Controller"),
            battery: read_battery(slot),
            buttons_mask: state_to_mask(gp),
            lt: gp.left_trigger as f32 / 255.0,
            rt: gp.right_trigger as f32 / 255.0,
            lx: norm_axis(gp.thumb_lx),
            ly: norm_axis(gp.thumb_ly),
            rx: norm_axis(gp.thumb_rx),
            ry: norm_axis(gp.thumb_ry),
        }
    }

    fn probe_slot(
        get_state: FnXInputGetState,
        slot: u32,
        rescan_disconnected: bool,
    ) -> Option<XInputGamepad> {
        let bit = 1u32 << slot;
        let was_connected = (CONNECTED_SLOTS.load(Ordering::Acquire) & bit) != 0;
        if !was_connected && !rescan_disconnected {
            return None;
        }
        let mut st = XInputState::default();
        if unsafe { get_state(slot, &mut st) } == 0 {
            if !was_connected {
                CONNECTED_SLOTS.fetch_or(bit, Ordering::AcqRel);
            }
            Some(st.gamepad)
        } else {
            if was_connected {
                CONNECTED_SLOTS.fetch_and(!bit, Ordering::AcqRel);
                clear_battery_cache(slot);
            }
            None
        }
    }

    pub fn any_connected() -> bool {
        if CONNECTED_SLOTS.load(Ordering::Acquire) != 0 {
            return true;
        }
        let Some(get_state) = api().get_state else {
            return false;
        };
        if take_rescan_window() {
            for slot in 0..4u32 {
                let _ = probe_slot(get_state, slot, true);
            }
        }
        CONNECTED_SLOTS.load(Ordering::Acquire) != 0
    }

    pub fn poll_all() -> Vec<GamepadSnapshot> {
        let Some(get_state) = api().get_state else {
            return Vec::new();
        };
        let rescan = CONNECTED_SLOTS.load(Ordering::Acquire) != 0xF && take_rescan_window();
        let mut out = Vec::with_capacity(4);
        for slot in 0..4u32 {
            if let Some(gp) = probe_slot(get_state, slot, rescan) {
                out.push(snapshot_from_state(slot, &gp));
            }
        }
        out
    }

    pub fn poll_first() -> GamepadSnapshot {
        let Some(get_state) = api().get_state else {
            return GamepadSnapshot::default();
        };
        let connected = CONNECTED_SLOTS.load(Ordering::Acquire);
        if connected != 0 {
            for slot in 0..4u32 {
                if (connected & (1u32 << slot)) != 0
                    && let Some(gp) = probe_slot(get_state, slot, false)
                {
                    return snapshot_from_state(slot, &gp);
                }
            }
        }
        if take_rescan_window() {
            let mut first: Option<GamepadSnapshot> = None;
            for slot in 0..4u32 {
                if let Some(gp) = probe_slot(get_state, slot, true)
                    && first.is_none()
                {
                    first = Some(snapshot_from_state(slot, &gp));
                }
            }
            if let Some(snap) = first {
                return snap;
            }
        }
        GamepadSnapshot::default()
    }

    pub fn poll_combined_mask() -> u32 {
        let Some(get_state) = api().get_state else {
            return 0;
        };
        let rescan = CONNECTED_SLOTS.load(Ordering::Acquire) != 0xF && take_rescan_window();
        let mut combined = 0u32;
        for slot in 0..4u32 {
            if let Some(gp) = probe_slot(get_state, slot, rescan) {
                combined |= state_to_mask(&gp);
            }
        }
        combined
    }
}

#[cfg(target_os = "linux")]
mod linux_evdev {
    use super::*;
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    // Linux input-event-codes.h / input.h constants
    const EV_KEY: u32 = 0x01;
    const EV_ABS: u32 = 0x03;
    const EV_FF: u16 = 0x15;
    const FF_RUMBLE: u16 = 0x50;
    const BUS_VIRTUAL: u16 = 0x06;
    const KEY_MAX: usize = 0x2ff;
    const BTN_SOUTH: usize = 0x130;
    const BTN_EAST: usize = 0x131;
    const BTN_NORTH: usize = 0x133;
    const BTN_WEST: usize = 0x134;
    const BTN_TL: usize = 0x136;
    const BTN_TR: usize = 0x137;
    const BTN_TL2: usize = 0x138;
    const BTN_TR2: usize = 0x139;
    const BTN_SELECT: usize = 0x13a;
    const BTN_START: usize = 0x13b;
    const BTN_MODE: usize = 0x13c;
    const BTN_THUMBL: usize = 0x13d;
    const BTN_THUMBR: usize = 0x13e;
    const BTN_DPAD_UP: usize = 0x220;
    const BTN_DPAD_DOWN: usize = 0x221;
    const BTN_DPAD_LEFT: usize = 0x222;
    const BTN_DPAD_RIGHT: usize = 0x223;
    const ABS_X: u32 = 0x00;
    const ABS_Y: u32 = 0x01;
    const ABS_Z: u32 = 0x02;
    const ABS_RX: u32 = 0x03;
    const ABS_RY: u32 = 0x04;
    const ABS_RZ: u32 = 0x05;
    const ABS_HAT0X: u32 = 0x10;
    const ABS_HAT0Y: u32 = 0x11;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct InputAbsInfo {
        pub(super) value: i32,
        pub(super) minimum: i32,
        pub(super) maximum: i32,
        pub(super) fuzz: i32,
        pub(super) flat: i32,
        pub(super) resolution: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct InputId {
        bustype: u16,
        vendor: u16,
        product: u16,
        version: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FfTrigger {
        button: u16,
        interval: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FfReplay {
        length: u16,
        delay: u16,
    }

    /// Kernel `struct ff_effect` (`<linux/input.h>`, 48 bytes on 64-bit, 8-byte aligned union).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FfEffect {
        type_: u16,
        id: i16,
        direction: u16,
        trigger: FfTrigger,
        replay: FfReplay,
        _pad: u16,
        u: [usize; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InputEvent {
        tv_sec: isize,
        tv_usec: isize,
        type_: u16,
        code: u16,
        value: i32,
    }

    unsafe extern "C" {
        fn ioctl(fd: i32, request: usize, ...) -> i32;
    }

    const fn ior(ty: u32, nr: u32, size: usize) -> usize {
        (2usize << 30) | ((size & 0x3fff) << 16) | ((ty as usize) << 8) | (nr as usize)
    }

    const fn iow(ty: u32, nr: u32, size: usize) -> usize {
        (1usize << 30) | ((size & 0x3fff) << 16) | ((ty as usize) << 8) | (nr as usize)
    }

    pub(super) fn bit_set(bits: &[u8], code: usize) -> bool {
        bits.get(code / 8)
            .is_some_and(|byte| (byte & (1 << (code % 8))) != 0)
    }

    fn read_abs_checked(pad: &OpenPad, code: u32) -> Option<InputAbsInfo> {
        if !pad.has_abs || !bit_set(&pad.abs_caps, code as usize) {
            return None;
        }
        let mut info = InputAbsInfo::default();
        let req = ior(b'E' as u32, 0x40 + code, std::mem::size_of::<InputAbsInfo>());
        if unsafe { ioctl(pad.file.as_raw_fd(), req, &mut info) } >= 0
            && info.maximum > info.minimum
        {
            Some(info)
        } else {
            None
        }
    }

    pub(super) fn norm_axis(info: InputAbsInfo) -> f32 {
        if info.maximum <= info.minimum {
            return 0.0;
        }
        let span = info.maximum as f64 - info.minimum as f64;
        let centered = ((info.value as f64 - info.minimum as f64) / span) * 2.0 - 1.0;
        let dead = 0.06;
        let mag = centered.abs();
        if mag < dead {
            0.0
        } else {
            let scaled = ((mag - dead) / (1.0 - dead)).clamp(0.0, 1.0);
            (scaled * centered.signum()) as f32
        }
    }

    pub(super) fn norm_trigger(info: InputAbsInfo) -> f32 {
        if info.maximum <= info.minimum {
            return 0.0;
        }
        let span = info.maximum as f64 - info.minimum as f64;
        (((info.value as f64 - info.minimum as f64) / span).clamp(0.0, 1.0)) as f32
    }

    struct OpenPad {
        slot: u32,
        path: PathBuf,
        file: File,
        has_abs: bool,
        abs_caps: [u8; 16],
        is_playstation: bool,
        kind_label: &'static str,
    }

    pub(super) fn parse_event_index(path: &Path) -> Option<u32> {
        path.file_name()?
            .to_str()?
            .strip_prefix("event")?
            .parse::<u32>()
            .ok()
    }

    fn read_input_id(fd: i32) -> InputId {
        let mut id = InputId::default();
        let req = ior(b'E' as u32, 0x02, std::mem::size_of::<InputId>()); // EVIOCGID
        let _ = unsafe { ioctl(fd, req, &mut id) };
        id
    }

    fn read_device_kind(fd: i32) -> (bool, &'static str, bool) {
        let mut buf = [0u8; 128];
        let req = ior(b'E' as u32, 0x06, buf.len()); // EVIOCGNAME
        if unsafe { ioctl(fd, req, buf.as_mut_ptr()) } <= 0 {
            return (false, "Gamepad", false);
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
        let virtual_name = name.contains("virtual") || name.contains("uinput");
        let (is_ps, label) = if name.contains("dualsense") {
            (true, "Sony DualSense")
        } else if name.contains("dualshock") || name.contains("sony") || name.contains("playstation") {
            (true, "PlayStation Controller")
        } else if name.contains("xbox") || name.contains("microsoft") || name.contains("x-box") {
            (false, "Xbox Controller")
        } else if name.contains("wireless controller") {
            (true, "Sony DualSense")
        } else {
            (false, "Gamepad")
        };
        (is_ps, label, virtual_name)
    }

    fn scan_gamepads() -> (Vec<OpenPad>, bool) {
        let Ok(entries) = fs::read_dir("/dev/input") else {
            return (Vec::new(), false);
        };
        let mut paths: Vec<(u32, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                parse_event_index(&p).map(|idx| (idx, p))
            })
            .collect();
        paths.sort_by_key(|(idx, _)| *idx);

        struct CandidatePad {
            is_virtual: bool,
            event_idx: u32,
            path: PathBuf,
            file: File,
            has_abs: bool,
            abs_caps: [u8; 16],
            is_playstation: bool,
            kind_label: &'static str,
        }

        let mut candidates = Vec::new();
        let mut saw_permission_denied = false;
        for (event_idx, path) in paths {
            let file = match fs::OpenOptions::new()
                .read(true)
                .custom_flags(0o4_000) // O_NONBLOCK
                .open(&path)
            {
                Ok(f) => f,
                Err(err) => {
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        saw_permission_denied = true;
                    }
                    continue;
                }
            };
            let fd = file.as_raw_fd();
            let mut key_caps = [0u8; (KEY_MAX / 8) + 1];
            let req = ior(b'E' as u32, 0x20 + EV_KEY, key_caps.len());
            if unsafe { ioctl(fd, req, key_caps.as_mut_ptr()) } < 0 {
                continue;
            }
            let has_gamepad_btns = bit_set(&key_caps, BTN_SOUTH)
                && (bit_set(&key_caps, BTN_EAST) || bit_set(&key_caps, BTN_START));
            if has_gamepad_btns {
                let mut abs_caps = [0u8; 16];
                let abs_req = ior(b'E' as u32, 0x20 + EV_ABS, abs_caps.len());
                let has_abs = unsafe { ioctl(fd, abs_req, abs_caps.as_mut_ptr()) } >= 0;
                let id = read_input_id(fd);
                let (is_playstation, kind_label, virtual_name) = read_device_kind(fd);
                let is_virtual = id.bustype == BUS_VIRTUAL || virtual_name;
                candidates.push(CandidatePad {
                    is_virtual,
                    event_idx,
                    path,
                    file,
                    has_abs,
                    abs_caps,
                    is_playstation,
                    kind_label,
                });
            }
        }

        // Physical HID controllers take priority ahead of virtual uinput/Steam relays,
        // with numeric eventN ordering within each tier (`event2` before `event10`).
        candidates.sort_by_key(|c| (c.is_virtual, c.event_idx));
        let pads = candidates
            .into_iter()
            .take(4)
            .enumerate()
            .map(|(i, c)| OpenPad {
                slot: i as u32,
                path: c.path,
                file: c.file,
                has_abs: c.has_abs,
                abs_caps: c.abs_caps,
                is_playstation: c.is_playstation,
                kind_label: c.kind_label,
            })
            .collect();
        (pads, saw_permission_denied)
    }

    fn read_snapshot(pad: &OpenPad) -> Option<GamepadSnapshot> {
        let fd = pad.file.as_raw_fd();
        let mut keys = [0u8; (KEY_MAX / 8) + 1];
        let req = ior(b'E' as u32, 0x18, keys.len()); // EVIOCGKEY
        if unsafe { ioctl(fd, req, keys.as_mut_ptr()) } < 0 {
            return None; // Device disconnected — trigger rescan
        }

        // hid-playstation maps 0x133 (BTN_NORTH) = Triangle (top) and 0x134 (BTN_WEST) = Square (left),
        // whereas xpad maps 0x133 (BTN_X) = X (left) and 0x134 (BTN_Y) = Y (top).
        let (code_top, code_left) = if pad.is_playstation {
            (BTN_NORTH, BTN_WEST)
        } else {
            (BTN_WEST, BTN_NORTH)
        };

        let mut mask = 0u32;
        for (code, bit) in [
            (BTN_SOUTH, PAD_A),
            (BTN_EAST, PAD_B),
            (code_left, PAD_X),
            (code_top, PAD_Y),
            (BTN_TL, PAD_LB),
            (BTN_TR, PAD_RB),
            (BTN_SELECT, PAD_BACK),
            (BTN_START, PAD_START),
            (BTN_MODE, PAD_GUIDE),
            (BTN_THUMBL, PAD_LTHUMB),
            (BTN_THUMBR, PAD_RTHUMB),
            (BTN_DPAD_UP, PAD_DPAD_UP),
            (BTN_DPAD_DOWN, PAD_DPAD_DOWN),
            (BTN_DPAD_LEFT, PAD_DPAD_LEFT),
            (BTN_DPAD_RIGHT, PAD_DPAD_RIGHT),
            (BTN_TL2, PAD_LT),
            (BTN_TR2, PAD_RT),
        ] {
            if bit_set(&keys, code) {
                mask |= bit;
            }
        }

        let (mut lx, mut ly, mut rx, mut ry, mut lt, mut rt) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
        if pad.has_abs {
            if let Some(a) = read_abs_checked(pad, ABS_X) {
                lx = norm_axis(a);
            }
            if let Some(a) = read_abs_checked(pad, ABS_Y) {
                ly = -norm_axis(a);
            }
            if let Some(a) = read_abs_checked(pad, ABS_RX) {
                rx = norm_axis(a);
            }
            if let Some(a) = read_abs_checked(pad, ABS_RY) {
                ry = -norm_axis(a);
            }
            if let Some(a) = read_abs_checked(pad, ABS_Z) {
                lt = norm_trigger(a);
                if lt > 0.35 {
                    mask |= PAD_LT;
                }
            }
            if let Some(a) = read_abs_checked(pad, ABS_RZ) {
                rt = norm_trigger(a);
                if rt > 0.35 {
                    mask |= PAD_RT;
                }
            }
            if let Some(h) = read_abs_checked(pad, ABS_HAT0X) {
                if h.value < 0 {
                    mask |= PAD_DPAD_LEFT;
                } else if h.value > 0 {
                    mask |= PAD_DPAD_RIGHT;
                }
            }
            if let Some(h) = read_abs_checked(pad, ABS_HAT0Y) {
                if h.value < 0 {
                    mask |= PAD_DPAD_UP;
                } else if h.value > 0 {
                    mask |= PAD_DPAD_DOWN;
                }
            }
        }

        Some(GamepadSnapshot {
            connected: true,
            slot: pad.slot,
            is_playstation: pad.is_playstation,
            kind_label: Some(pad.kind_label),
            battery: None,
            buttons_mask: mask,
            lt,
            rt,
            lx,
            ly,
            rx,
            ry,
        })
    }

    #[derive(Clone, Default)]
    struct CachedPadState {
        pads: [GamepadSnapshot; 4],
        paths: [Option<PathBuf>; 4],
        count: usize,
        combined_mask: u32,
    }

    fn event_device_fingerprint() -> Vec<u32> {
        let Ok(entries) = fs::read_dir("/dev/input") else {
            return Vec::new();
        };
        let mut nums: Vec<u32> = entries
            .flatten()
            .filter_map(|e| parse_event_index(&e.path()))
            .collect();
        nums.sort_unstable();
        nums
    }

    /// Background 125 Hz evdev reader holding persistent fds (no syscalls on the UI thread).
    fn cached_state() -> &'static Mutex<CachedPadState> {
        static STATE: OnceLock<Mutex<CachedPadState>> = OnceLock::new();
        STATE.get_or_init(|| {
            let state = Mutex::new(CachedPadState::default());
            let _ = std::thread::Builder::new()
                .name("crystal-evdev-pad".into())
                .spawn(move || {
                    let mut pads: Vec<OpenPad> = Vec::new();
                    let mut last_scan: Option<Instant> = None;
                    let mut last_devices: Vec<u32> = Vec::new();
                    let mut acl_retries_left: u8 = 0;
                    loop {
                        let scan_interval = if acl_retries_left > 0 {
                            Duration::from_millis(250)
                        } else if pads.is_empty() {
                            Duration::from_millis(1200)
                        } else {
                            Duration::from_millis(2500)
                        };
                        if last_scan.is_none_or(|t| t.elapsed() >= scan_interval) {
                            last_scan = Some(Instant::now());
                            let devices = event_device_fingerprint();
                            let dev_changed = devices != last_devices;
                            if dev_changed {
                                acl_retries_left = 8;
                            }
                            if pads.is_empty() || (pads.len() < 4 && (dev_changed || acl_retries_left > 0)) {
                                let (scanned, saw_eacces) = scan_gamepads();
                                pads = scanned;
                                last_devices = devices;
                                if saw_eacces && acl_retries_left > 0 {
                                    acl_retries_left -= 1;
                                } else {
                                    acl_retries_left = 0;
                                }
                            }
                        }

                        let mut snaps = [GamepadSnapshot::default(); 4];
                        let mut paths: [Option<PathBuf>; 4] = Default::default();
                        let mut count = 0usize;
                        let mut combined_mask = 0u32;
                        let mut disconnected = false;
                        for pad in &pads {
                            if let Some(snap) = read_snapshot(pad) {
                                if count < snaps.len() {
                                    snaps[count] = snap;
                                    paths[count] = Some(pad.path.clone());
                                    count += 1;
                                }
                                combined_mask |= snap.buttons_mask;
                            } else {
                                disconnected = true;
                            }
                        }
                        if disconnected {
                            pads.clear();
                            last_devices.clear();
                            acl_retries_left = 0;
                            last_scan = None;
                        }

                        if let Some(shared) = STATE.get()
                            && let Ok(mut guard) = shared.lock()
                        {
                            guard.pads = snaps;
                            guard.paths = paths;
                            guard.count = count;
                            guard.combined_mask = combined_mask;
                        }

                        std::thread::sleep(if pads.is_empty() {
                            Duration::from_millis(120)
                        } else {
                            Duration::from_millis(8)
                        });
                    }
                });
            state
        })
    }

    pub fn pulse_rumble(slot: u32) {
        let idx = slot as usize;
        let path = cached_state()
            .lock()
            .ok()
            .and_then(|g| g.paths.get(idx).and_then(Clone::clone));
        let Some(path) = path else {
            return;
        };
        let _ = std::thread::Builder::new()
            .name("crystal-evdev-rumble".into())
            .spawn(move || {
                let Ok(mut file) = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(0o4_000) // O_NONBLOCK
                    .open(&path)
                else {
                    return;
                };
                let fd = file.as_raw_fd();
                let mut effect = FfEffect {
                    type_: FF_RUMBLE,
                    id: -1,
                    direction: 0,
                    trigger: FfTrigger::default(),
                    replay: FfReplay {
                        length: 280,
                        delay: 0,
                    },
                    _pad: 0,
                    u: [0; 4],
                };
                // `struct ff_rumble_effect { u16 strong_magnitude; u16 weak_magnitude; }` at union offset 0
                let packed_mags: u32 = 30_000u32 | (36_000u32 << 16);
                effect.u[0] = packed_mags as usize;

                let upload_req = iow(b'E' as u32, 0x80, std::mem::size_of::<FfEffect>()); // EVIOCSFF
                if unsafe { ioctl(fd, upload_req, &mut effect) } < 0 || effect.id < 0 {
                    return;
                }
                let play = InputEvent {
                    tv_sec: 0,
                    tv_usec: 0,
                    type_: EV_FF,
                    code: effect.id as u16,
                    value: 1,
                };
                let play_bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&play as *const InputEvent).cast::<u8>(),
                        std::mem::size_of::<InputEvent>(),
                    )
                };
                let _ = file.write_all(play_bytes);
                std::thread::sleep(Duration::from_millis(300));
                let rm_req = iow(b'E' as u32, 0x81, std::mem::size_of::<i32>()); // EVIOCRMFF
                let _ = unsafe { ioctl(fd, rm_req, effect.id as i32) };
            });
    }

    pub fn poll_all() -> Vec<GamepadSnapshot> {
        cached_state()
            .lock()
            .map(|g| g.pads[..g.count].to_vec())
            .unwrap_or_default()
    }

    pub fn poll_first() -> GamepadSnapshot {
        cached_state()
            .lock()
            .map(|g| {
                if g.count > 0 {
                    g.pads[0]
                } else {
                    GamepadSnapshot::default()
                }
            })
            .unwrap_or_default()
    }

    pub fn poll_combined_mask() -> u32 {
        cached_state()
            .lock()
            .map(|g| g.combined_mask)
            .unwrap_or(0)
    }

    pub fn any_connected() -> bool {
        cached_state()
            .lock()
            .map(|g| g.count > 0)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_guide_and_multi_button_combos_cleanly() {
        assert_eq!(format_pad_mask(0), "Not set");
        assert_eq!(format_pad_mask(PAD_GUIDE), "Guide");
        assert_eq!(format_pad_mask(PAD_LB | PAD_RB), "LB + RB");
        assert_eq!(format_pad_mask(PAD_LT | PAD_DPAD_RIGHT), "LT + D-Right");

        #[cfg(target_os = "linux")]
        {
            // Degenerate/unallocated ABS axes (`min == max == 0`) must normalize to 0.0, never -1.0/+1.0.
            let unallocated = linux_evdev::InputAbsInfo::default();
            assert_eq!(linux_evdev::norm_axis(unallocated), 0.0);
            assert_eq!(linux_evdev::norm_trigger(unallocated), 0.0);
            assert_eq!(
                linux_evdev::parse_event_index(std::path::Path::new("/dev/input/event2")),
                Some(2)
            );
            assert_eq!(
                linux_evdev::parse_event_index(std::path::Path::new("/dev/input/event10")),
                Some(10)
            );
        }
    }

    #[test]
    fn padsin_round_trips_and_maps_all_ffxi_xinput_codes() {
        let parsed = parse_padsin(Some(FFXI_XINPUT_DEFAULT_PADSIN_STR));
        assert_eq!(parsed, FFXI_XINPUT_DEFAULT_PADSIN);
        assert_eq!(format_padsin(&parsed), FFXI_XINPUT_DEFAULT_PADSIN_STR);
        // US/EU default Confirm (slot 7) = A/× (code 3), Cancel (slot 5) = B/○ (code 0).
        assert_eq!(parsed[7], 3);
        assert_eq!(parsed[5], 0);
        // Missing or empty config falls back to XInput defaults.
        assert_eq!(parse_padsin(None), FFXI_XINPUT_DEFAULT_PADSIN);
        assert_eq!(parse_padsin(Some("  ")), FFXI_XINPUT_DEFAULT_PADSIN);

        // Guide button is not bindable in FFXI; all 16 standard XInput codes round-trip.
        assert_eq!(pad_mask_to_ffxi_code(PAD_GUIDE), None);
        for code in 0..=15 {
            let bit = ffxi_code_to_pad_bit(code).expect("valid XInput code");
            assert_eq!(pad_mask_to_ffxi_code(bit), Some(code));
        }
        assert_eq!(ffxi_code_to_pad_bit(-1), None);

        assert_eq!(format_ffxi_code_for_family(3, true).0, "×");
        assert_eq!(format_ffxi_code_for_family(3, false).0, "A");
        assert_eq!(format_ffxi_code_for_family(0, true).0, "○");
        assert_eq!(format_ffxi_code_for_family(0, false).0, "B");
        assert_eq!(format_ffxi_code_for_family(-1, true), ("Unbound", None));
    }
}
