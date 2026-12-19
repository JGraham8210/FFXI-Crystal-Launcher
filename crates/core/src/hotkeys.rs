//! Global multibox hotkey engine: Win32 `RegisterHotKey` + scoped `WH_KEYBOARD_LL` (over tracked
//! FFXI windows) + adaptive 60 Hz XInput/evdev controller chord watcher.
//!
//! - Keyboard shortcuts on Windows run via `RegisterHotKey` for non-game windows plus a scoped
//!   high-priority `WH_KEYBOARD_LL` hook armed ONLY while a tracked FFXI PID is foreground (ahead
//!   of `dinput8.dll`), with live OS conflict reporting (`GetLastError`) per binding.
//! - Controller shortcuts (including Xbox Guide / PS button via `XInputGetStateEx` & Linux `evdev`)
//!   run on a 60 Hz chord-edge watcher (backing off to 500 ms when no gamepad is connected) ONLY
//!   while at least one gamepad binding is configured, supporting rapid modifier-hold cycling
//!   (e.g., hold `LB`/`L1` and tap `D-Right` repeatedly).

use crate::gamepad::{any_gamepad_connected, poll_any_gamepad_mask};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Win32 modifier bitmask values (`MOD_ALT`, `MOD_CONTROL`, `MOD_SHIFT`, `MOD_WIN`).
pub const MOD_MASK_ALT: u32 = 0x0001;
pub const MOD_MASK_CTRL: u32 = 0x0002;
pub const MOD_MASK_SHIFT: u32 = 0x0004;
pub const MOD_MASK_WIN: u32 = 0x0008;

/// Persisted custom keyboard shortcut (`Ctrl+Alt+]`, `Ctrl+Tab`, `F9`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBinding {
    pub mods: u32,
    pub vk: u32,
    pub label: String,
}

impl KeyBinding {
    pub fn new(mods: u32, vk: u32) -> Self {
        Self {
            mods,
            vk,
            label: format_key_combo(mods, vk),
        }
    }
}

/// Persisted custom controller button/combo shortcut (`Guide`, `LB + RB`, `LT + D-Right`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PadBinding {
    pub mask: u32,
    pub label: String,
}

impl PadBinding {
    pub fn new(mask: u32) -> Self {
        Self {
            mask,
            label: crate::gamepad::format_pad_mask(mask),
        }
    }
}

/// Identifies any configurable keyboard or controller hotkey action.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HotkeyAction {
    CycleNext,
    CyclePrev,
    ToggleEco,
    AutoTile,
    FocusAccount(String),
}

/// Registration status reported back to the UI for live green `✓` / amber `!` conflict badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingStatus {
    Unset,
    Active,
    Conflict,
    Disabled,
}

/// Complete persisted hotkey profile stored inside `AppSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyBindings {
    #[serde(
        default = "default_cycle_next",
        serialize_with = "serialize_opt_key_binding",
        deserialize_with = "deserialize_opt_key_binding"
    )]
    pub cycle_next: Option<KeyBinding>,
    #[serde(
        default = "default_cycle_prev",
        serialize_with = "serialize_opt_key_binding",
        deserialize_with = "deserialize_opt_key_binding"
    )]
    pub cycle_prev: Option<KeyBinding>,
    #[serde(
        default = "default_toggle_eco",
        serialize_with = "serialize_opt_key_binding",
        deserialize_with = "deserialize_opt_key_binding"
    )]
    pub toggle_eco: Option<KeyBinding>,
    #[serde(
        default = "default_auto_tile",
        serialize_with = "serialize_opt_key_binding",
        deserialize_with = "deserialize_opt_key_binding"
    )]
    pub auto_tile: Option<KeyBinding>,
    #[serde(default)]
    pub per_account: BTreeMap<String, KeyBinding>,

    #[serde(default)]
    pub pad_cycle_next: Option<PadBinding>,
    #[serde(default)]
    pub pad_cycle_prev: Option<PadBinding>,
    #[serde(default)]
    pub pad_toggle_eco: Option<PadBinding>,
    #[serde(default)]
    pub pad_auto_tile: Option<PadBinding>,
    #[serde(default)]
    pub pad_per_account: BTreeMap<String, PadBinding>,
}

/// Wire representation for defaulted global `Option<KeyBinding>` fields.
///
/// TOML omits `Option::None` by default, which caused `#[serde(default = "default_*")]` to
/// resurrect cleared default shortcuts on every restart. Explicitly persisting `vk = 0` when
/// `None` preserves cleared bindings across restarts while absent keys in legacy configs still
/// receive their default shortcuts.
#[derive(Serialize, Deserialize)]
struct KeyBindingWire {
    #[serde(default)]
    mods: u32,
    vk: u32,
    #[serde(default)]
    label: String,
}

fn serialize_opt_key_binding<S: serde::Serializer>(
    val: &Option<KeyBinding>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(kb) => kb.serialize(serializer),
        None => KeyBindingWire {
            mods: 0,
            vk: 0,
            label: String::new(),
        }
        .serialize(serializer),
    }
}

fn deserialize_opt_key_binding<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<KeyBinding>, D::Error> {
    let raw = Option::<KeyBindingWire>::deserialize(deserializer)?;
    Ok(raw.and_then(|w| {
        (w.vk != 0).then(|| {
            let label = if w.label.is_empty() {
                format_key_combo(w.mods, w.vk)
            } else {
                w.label
            };
            KeyBinding {
                mods: w.mods,
                vk: w.vk,
                label,
            }
        })
    }))
}

fn default_cycle_next() -> Option<KeyBinding> {
    Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, 0xDD)) // Ctrl+Alt+]
}
fn default_cycle_prev() -> Option<KeyBinding> {
    Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, 0xDB)) // Ctrl+Alt+[
}
fn default_toggle_eco() -> Option<KeyBinding> {
    Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, b'E' as u32))
}
fn default_auto_tile() -> Option<KeyBinding> {
    Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, b'T' as u32))
}

impl Default for HotkeyBindings {
    fn default() -> Self {
        Self {
            cycle_next: default_cycle_next(),
            cycle_prev: default_cycle_prev(),
            toggle_eco: default_toggle_eco(),
            auto_tile: default_auto_tile(),
            per_account: BTreeMap::new(),
            pad_cycle_next: None,
            pad_cycle_prev: None,
            pad_toggle_eco: None,
            pad_auto_tile: None,
            pad_per_account: BTreeMap::new(),
        }
    }
}

const GLOBAL_ACTIONS: [HotkeyAction; 4] = [
    HotkeyAction::CycleNext,
    HotkeyAction::CyclePrev,
    HotkeyAction::ToggleEco,
    HotkeyAction::AutoTile,
];

impl HotkeyBindings {
    pub fn key_for(&self, action: &HotkeyAction) -> Option<&KeyBinding> {
        match action {
            HotkeyAction::CycleNext => self.cycle_next.as_ref(),
            HotkeyAction::CyclePrev => self.cycle_prev.as_ref(),
            HotkeyAction::ToggleEco => self.toggle_eco.as_ref(),
            HotkeyAction::AutoTile => self.auto_tile.as_ref(),
            HotkeyAction::FocusAccount(id) => self.per_account.get(id),
        }
    }

    pub fn set_key(&mut self, action: &HotkeyAction, binding: Option<KeyBinding>) {
        match action {
            HotkeyAction::CycleNext => self.cycle_next = binding,
            HotkeyAction::CyclePrev => self.cycle_prev = binding,
            HotkeyAction::ToggleEco => self.toggle_eco = binding,
            HotkeyAction::AutoTile => self.auto_tile = binding,
            HotkeyAction::FocusAccount(id) => {
                if let Some(b) = binding {
                    self.per_account.insert(id.clone(), b);
                } else {
                    self.per_account.remove(id);
                }
            }
        }
    }

    pub fn pad_for(&self, action: &HotkeyAction) -> Option<&PadBinding> {
        match action {
            HotkeyAction::CycleNext => self.pad_cycle_next.as_ref(),
            HotkeyAction::CyclePrev => self.pad_cycle_prev.as_ref(),
            HotkeyAction::ToggleEco => self.pad_toggle_eco.as_ref(),
            HotkeyAction::AutoTile => self.pad_auto_tile.as_ref(),
            HotkeyAction::FocusAccount(id) => self.pad_per_account.get(id),
        }
    }

    pub fn set_pad(&mut self, action: &HotkeyAction, binding: Option<PadBinding>) {
        match action {
            HotkeyAction::CycleNext => self.pad_cycle_next = binding,
            HotkeyAction::CyclePrev => self.pad_cycle_prev = binding,
            HotkeyAction::ToggleEco => self.pad_toggle_eco = binding,
            HotkeyAction::AutoTile => self.pad_auto_tile = binding,
            HotkeyAction::FocusAccount(id) => {
                if let Some(b) = binding {
                    self.pad_per_account.insert(id.clone(), b);
                } else {
                    self.pad_per_account.remove(id);
                }
            }
        }
    }

    pub fn configured_count(&self) -> usize {
        let pad_count = GLOBAL_ACTIONS.iter().filter(|a| self.pad_for(a).is_some()).count()
            + self.pad_per_account.len();
        #[cfg(windows)]
        {
            GLOBAL_ACTIONS.iter().filter(|a| self.key_for(a).is_some()).count()
                + self.per_account.len()
                + pad_count
        }
        #[cfg(not(windows))]
        {
            pad_count
        }
    }

    fn all_key_entries(&self) -> Vec<(HotkeyAction, KeyBinding)> {
        GLOBAL_ACTIONS
            .iter()
            .filter_map(|a| self.key_for(a).map(|b| (a.clone(), b.clone())))
            .chain(
                self.per_account
                    .iter()
                    .map(|(id, b)| (HotkeyAction::FocusAccount(id.clone()), b.clone())),
            )
            .collect()
    }

    fn all_pad_entries(&self) -> Vec<(HotkeyAction, PadBinding)> {
        let mut out: Vec<_> = GLOBAL_ACTIONS
            .iter()
            .filter_map(|a| self.pad_for(a).map(|b| (a.clone(), b.clone())))
            .chain(
                self.pad_per_account
                    .iter()
                    .map(|(id, b)| (HotkeyAction::FocusAccount(id.clone()), b.clone())),
            )
            .collect();
        // Check multi-button combos BEFORE single buttons so `LB + RB` matches before `LB`.
        out.sort_by_key(|(_, b)| std::cmp::Reverse(b.mask.count_ones()));
        out
    }
}

/// High-level multibox hotkey intents emitted to `Engine::poll_events()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotkeyEvent {
    CycleNext,
    CyclePrev,
    FocusAccount(String),
    ToggleBackgroundEco,
    AutoTile,
}

/// Emitted hotkey trigger carrying the optional controller button mask to suppress in-game bleed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiredHotkey {
    pub event: HotkeyEvent,
    /// Non-zero when triggered by a gamepad chord so running hosts latch those buttons until release.
    pub pad_mask: u32,
}

/// Pure stateful chord matcher for global controller hotkeys.
///
/// - `entries` must be sorted by descending `mask.count_ones()` so multi-button chords
///   (`LB + D-Right`) match before subset single buttons (`LB`).
/// - Supports rapid modifier-hold cycling: holding `LB` and tapping `D-Right` repeatedly fires
///   on every `D-Right` press without releasing `LB`.
/// - Prevents accidental single-button subset misfires when releasing a multi-button chord.
#[derive(Debug, Default)]
pub struct PadChordTracker {
    prev_mask: u32,
    latched_mask: u32,
    suppress_single_until_clear: bool,
}

impl PadChordTracker {
    pub fn step(
        &mut self,
        mask: u32,
        entries: &[(HotkeyAction, PadBinding)],
    ) -> Option<(HotkeyAction, u32)> {
        if mask == 0 {
            self.prev_mask = 0;
            self.latched_mask = 0;
            self.suppress_single_until_clear = false;
            return None;
        }
        // Unlatch when any button of the previously fired chord is released so the user
        // can hold a modifier (e.g. LB / LT / View) and tap D-Right / D-Left repeatedly.
        if self.latched_mask != 0 && (mask & self.latched_mask) != self.latched_mask {
            self.latched_mask = 0;
        }
        let mut fired = None;
        if mask != self.prev_mask {
            for (action, binding) in entries {
                let target = binding.mask;
                if target == 0 {
                    continue;
                }
                if self.suppress_single_until_clear && target.count_ones() == 1 {
                    continue;
                }
                let complete_now = (mask & target) == target;
                let was_complete = (self.prev_mask & target) == target;
                if complete_now && !was_complete && self.latched_mask != target {
                    self.latched_mask = target;
                    if target.count_ones() > 1 {
                        self.suppress_single_until_clear = true;
                    }
                    fired = Some((action.clone(), target));
                    break;
                }
            }
        }
        self.prev_mask = mask;
        fired
    }
}

impl From<&HotkeyAction> for HotkeyEvent {
    fn from(a: &HotkeyAction) -> Self {
        match a {
            HotkeyAction::CycleNext => Self::CycleNext,
            HotkeyAction::CyclePrev => Self::CyclePrev,
            HotkeyAction::ToggleEco => Self::ToggleBackgroundEco,
            HotkeyAction::AutoTile => Self::AutoTile,
            HotkeyAction::FocusAccount(id) => Self::FocusAccount(id.clone()),
        }
    }
}

/// Format Win32 modifier flags and virtual key into a display label (e.g. `"Ctrl+Alt+]"`).
pub fn format_key_combo(mods: u32, vk: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    if (mods & MOD_MASK_CTRL) != 0 {
        parts.push("Ctrl".into());
    }
    if (mods & MOD_MASK_ALT) != 0 {
        parts.push("Alt".into());
    }
    if (mods & MOD_MASK_SHIFT) != 0 {
        parts.push("Shift".into());
    }
    if (mods & MOD_MASK_WIN) != 0 {
        parts.push("Win".into());
    }
    parts.push(vk_label(vk));
    parts.join("+")
}

/// Map a GPUI / standard / v1 lowercase key name to a Win32 Virtual-Key code.
pub fn key_name_to_vk(key: &str) -> Option<u32> {
    let k = key.to_ascii_lowercase();
    if k.len() == 1 {
        let b = k.as_bytes()[0];
        if b.is_ascii_lowercase() {
            return Some((b - 32) as u32);
        }
        if b.is_ascii_digit() {
            return Some(b as u32);
        }
    }
    if let Some(rest) = k.strip_prefix("numpad").or_else(|| k.strip_prefix("num"))
        && rest.len() == 1
        && rest.as_bytes()[0].is_ascii_digit()
    {
        return Some(0x60 + u32::from(rest.as_bytes()[0] - b'0'));
    }
    if let Some(num) = k.strip_prefix('f').and_then(|s| s.parse::<u32>().ok())
        && (1..=24).contains(&num)
    {
        return Some(0x6F + num);
    }
    if let Some(hex) = k.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16)
            .ok()
            .filter(|c| (1..=0xFE).contains(c));
    }
    let vk = match k.as_str() {
        "backspace" | "back" => 0x08,
        "tab" => 0x09,
        "enter" | "return" | "numenter" => 0x0D,
        "pause" => 0x13,
        "esc" | "escape" => 0x1B,
        "space" => 0x20,
        "pageup" => 0x21,
        "pagedown" => 0x22,
        "end" => 0x23,
        "home" => 0x24,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "printscreen" => 0x2C,
        "insert" => 0x2D,
        "delete" => 0x2E,
        "menu" => 0x5D,
        "numpad*" | "num*" | "multiply" => 0x6A,
        "numpad+" | "num+" | "add" => 0x6B,
        "separator" => 0x6C,
        "numpad-" | "num-" | "subtract" => 0x6D,
        "numpad." | "num." | "decimal" => 0x6E,
        "numpad/" | "num/" | "divide" => 0x6F,
        "scrolllock" => 0x91,
        "!" => b'1' as u32,
        "@" => b'2' as u32,
        "#" => b'3' as u32,
        "$" => b'4' as u32,
        "%" => b'5' as u32,
        "^" => b'6' as u32,
        "&" => b'7' as u32,
        "*" => b'8' as u32,
        "(" => b'9' as u32,
        ")" => b'0' as u32,
        ";" | ":" => 0xBA,
        "=" | "+" => 0xBB,
        "," | "<" => 0xBC,
        "-" | "_" => 0xBD,
        "." | ">" => 0xBE,
        "/" | "?" => 0xBF,
        "`" | "~" => 0xC0,
        "[" | "{" => 0xDB,
        "\\" | "|" => 0xDC,
        "]" | "}" => 0xDD,
        "'" | "\"" => 0xDE,
        _ => return None,
    };
    Some(vk)
}

fn vk_label(vk: u32) -> String {
    match vk {
        0x30..=0x39 | 0x41..=0x5A => ((vk as u8) as char).to_string(),
        0x60..=0x69 => format!("Num{}", vk - 0x60),
        0x6A => "Num*".into(),
        0x6B => "Num+".into(),
        0x6C => "NumSep".into(),
        0x6D => "Num-".into(),
        0x6E => "Num.".into(),
        0x6F => "Num/".into(),
        0x70..=0x87 => format!("F{}", vk - 0x6F),
        0x08 => "Backspace".into(),
        0x09 => "Tab".into(),
        0x0D => "Enter".into(),
        0x13 => "Pause".into(),
        0x1B => "Esc".into(),
        0x20 => "Space".into(),
        0x21 => "PgUp".into(),
        0x22 => "PgDn".into(),
        0x23 => "End".into(),
        0x24 => "Home".into(),
        0x25 => "Left".into(),
        0x26 => "Up".into(),
        0x27 => "Right".into(),
        0x28 => "Down".into(),
        0x2D => "Ins".into(),
        0x2E => "Del".into(),
        0xBA => ";".into(),
        0xBB => "=".into(),
        0xBC => ",".into(),
        0xBD => "-".into(),
        0xBE => ".".into(),
        0xBF => "/".into(),
        0xC0 => "`".into(),
        0xDB => "[".into(),
        0xDC => "\\".into(),
        0xDD => "]".into(),
        0xDE => "'".into(),
        other => format!("VK_{other:02X}"),
    }
}

/// Owns the Windows `RegisterHotKey` + scoped `WH_KEYBOARD_LL` worker and optional gamepad watcher.
pub struct HotkeyManager {
    enabled: bool,
    capture_suspended: bool,
    last_bindings: HotkeyBindings,
    statuses: Arc<Mutex<HashMap<HotkeyAction, BindingStatus>>>,
    reg_errors: Arc<Mutex<Vec<String>>>,
    tracked_pids: Arc<Mutex<Vec<u32>>>,
    tracked_targets: Arc<Mutex<Vec<(String, u32)>>>,
    #[cfg(windows)]
    kb_worker: Option<crate::hotkeys_win::WinKeyboardWorker>,
    pad_stop: Arc<(Mutex<bool>, Condvar)>,
    pad_join: Option<JoinHandle<()>>,
    tx: mpsc::Sender<FiredHotkey>,
}

impl HotkeyManager {
    pub fn new(enabled: bool, bindings: &HotkeyBindings) -> (Self, Receiver<FiredHotkey>) {
        let (tx, rx) = mpsc::channel();
        let mut mgr = Self {
            enabled: false,
            capture_suspended: false,
            last_bindings: bindings.clone(),
            statuses: Arc::new(Mutex::new(HashMap::new())),
            reg_errors: Arc::new(Mutex::new(Vec::new())),
            tracked_pids: Arc::new(Mutex::new(Vec::new())),
            tracked_targets: Arc::new(Mutex::new(Vec::new())),
            #[cfg(windows)]
            kb_worker: None,
            pad_stop: Arc::new((Mutex::new(false), Condvar::new())),
            pad_join: None,
            tx,
        };
        mgr.apply(enabled, bindings);
        (mgr, rx)
    }

    /// Re-apply enabled state and custom keyboard/controller bindings.
    pub fn apply(&mut self, enable: bool, bindings: &HotkeyBindings) {
        self.enabled = enable;
        self.last_bindings = bindings.clone();
        self.apply_current();
    }

    /// Temporarily suspend all OS keyboard/gamepad hooks while the UI is capturing a new shortcut.
    pub fn set_capture_suspended(&mut self, suspended: bool) {
        if self.capture_suspended == suspended {
            return;
        }
        self.capture_suspended = suspended;
        if suspended {
            self.stop_all();
        } else {
            self.apply_current();
        }
    }

    /// Update the set of live FFXI process IDs for which Windows arms `WH_KEYBOARD_LL`.
    pub fn set_tracked_game_pids(&mut self, pids: Vec<u32>) {
        let filtered: Vec<u32> = pids.into_iter().filter(|&p| p != 0).collect();
        if let Ok(mut guard) = self.tracked_pids.lock() {
            if *guard == filtered {
                return;
            }
            *guard = filtered;
        }
        #[cfg(windows)]
        if let Some(ref worker) = self.kb_worker {
            worker.notify_pids_changed();
        }
    }

    /// Update ordered live `(account_id, host_pid)` pairs for zero-lag Windows foreground switching
    /// and scoped `WH_KEYBOARD_LL` arming.
    pub fn set_tracked_game_targets(&mut self, targets: Vec<(String, u32)>) {
        let pids: Vec<u32> = targets.iter().map(|(_, p)| *p).filter(|&p| p != 0).collect();
        if let Ok(mut guard) = self.tracked_targets.lock() {
            *guard = targets;
        }
        self.set_tracked_game_pids(pids);
    }

    /// Drain any OS hotkey registration errors (`RegisterHotKey` `GetLastError`) recorded since
    /// the last drain.
    pub fn drain_errors(&self) -> Vec<String> {
        self.reg_errors
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    fn apply_current(&mut self) {
        self.stop_all();
        let enable = self.enabled;
        let bindings = self.last_bindings.clone();

        if let Ok(mut map) = self.statuses.lock() {
            map.clear();
            if !enable {
                for (action, _) in bindings.all_key_entries() {
                    map.insert(action, BindingStatus::Disabled);
                }
                for (action, _) in bindings.all_pad_entries() {
                    map.insert(action, BindingStatus::Disabled);
                }
            }
        }
        if !enable || self.capture_suspended {
            return;
        }

        #[cfg(windows)]
        {
            let key_entries = bindings.all_key_entries();
            if !key_entries.is_empty() {
                self.kb_worker = Some(crate::hotkeys_win::WinKeyboardWorker::spawn(
                    key_entries,
                    Arc::clone(&self.statuses),
                    Arc::clone(&self.reg_errors),
                    Arc::clone(&self.tracked_pids),
                    Arc::clone(&self.tracked_targets),
                    self.tx.clone(),
                ));
            }
        }

        #[cfg(not(windows))]
        if let Ok(mut map) = self.statuses.lock() {
            for (action, _) in bindings.all_key_entries() {
                map.insert(action, BindingStatus::Disabled);
            }
        }

        let pad_entries = bindings.all_pad_entries();
        if !pad_entries.is_empty() {
            // Flag duplicate controller chords as Conflict; mark non-conflicting bindings Active
            // on both Windows and Linux without clobbering any Win32 keyboard Conflict status.
            let mut mask_counts: HashMap<u32, usize> = HashMap::new();
            for (_, b) in &pad_entries {
                if b.mask != 0 {
                    *mask_counts.entry(b.mask).or_default() += 1;
                }
            }
            if let Ok(mut map) = self.statuses.lock() {
                for (action, b) in &pad_entries {
                    if b.mask == 0 {
                        continue;
                    }
                    let is_dup = mask_counts.get(&b.mask).copied().unwrap_or(0) > 1;
                    let next = if is_dup {
                        BindingStatus::Conflict
                    } else {
                        BindingStatus::Active
                    };
                    let entry = map.entry(action.clone()).or_insert(next);
                    if is_dup || *entry == BindingStatus::Disabled {
                        *entry = next;
                    }
                }
            }
            self.start_pad_thread(pad_entries);
        }
    }

    /// Snapshot live keyboard registration status per action (`Active` vs `Conflict`).
    pub fn status_snapshot(&self) -> HashMap<HotkeyAction, BindingStatus> {
        self.statuses
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// True while at least one global controller hotkey watcher thread is actively running.
    pub fn has_active_pad_watcher(&self) -> bool {
        self.pad_join.is_some()
    }

    fn start_pad_thread(&mut self, entries: Vec<(HotkeyAction, PadBinding)>) {
        let tx = self.tx.clone();
        let stop = Arc::clone(&self.pad_stop);
        if let Ok(mut guard) = stop.0.lock() {
            *guard = false;
        }

        self.pad_join = std::thread::Builder::new()
            .name("crystal-pad-hotkeys".into())
            .spawn(move || {
                let mut tracker = PadChordTracker::default();
                let (lock, cv) = &*stop;
                loop {
                    let mask = poll_any_gamepad_mask();
                    if let Some((action, pad_mask)) = tracker.step(mask, &entries) {
                        #[cfg(windows)]
                        unsafe {
                            use windows_sys::Win32::UI::WindowsAndMessaging::{
                                AllowSetForegroundWindow, ASFW_ANY,
                            };
                            let _ = AllowSetForegroundWindow(ASFW_ANY);
                        }
                        if tx
                            .send(FiredHotkey {
                                event: HotkeyEvent::from(&action),
                                pad_mask,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    let cadence = if any_gamepad_connected() {
                        Duration::from_millis(16)
                    } else {
                        Duration::from_millis(500)
                    };
                    let Ok(guard) = lock.lock() else {
                        break;
                    };
                    if *guard {
                        break;
                    }
                    match cv.wait_timeout(guard, cadence) {
                        Ok((guard, _)) if *guard => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            })
            .ok();
    }

    fn stop_all(&mut self) {
        let (lock, cv) = &*self.pad_stop;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cv.notify_all();
        }
        if let Some(join) = self.pad_join.take() {
            let _ = join.join();
        }

        #[cfg(windows)]
        if let Some(mut worker) = self.kb_worker.take() {
            worker.stop();
        }
    }
}

impl Drop for HotkeyManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hotkey_manager_registers_custom_bindings_and_formats_keys_cleanly() {
        assert_eq!(
            format_key_combo(MOD_MASK_CTRL | MOD_MASK_SHIFT, 0x09),
            "Ctrl+Shift+Tab"
        );
        assert_eq!(key_name_to_vk("]"), Some(0xDD));
        assert_eq!(key_name_to_vk("f10"), Some(0x79));
        assert_eq!(key_name_to_vk("f16"), Some(0x7F));
        assert_eq!(key_name_to_vk("numpad5"), Some(0x65));
        assert_eq!(key_name_to_vk("backspace"), Some(0x08));
        assert_eq!(key_name_to_vk("enter"), Some(0x0D));
        assert_eq!(key_name_to_vk("pause"), Some(0x13));
        assert_eq!(format_key_combo(MOD_MASK_CTRL, 0x60), "Ctrl+Num0");
        assert_eq!(format_key_combo(MOD_MASK_ALT, 0x6B), "Alt+Num+");
        assert_eq!(format_key_combo(0, 0x7C), "F13");
        assert_eq!(format_key_combo(0, 0x13), "Pause");
        assert_eq!(key_name_to_vk("a"), Some(b'A' as u32));

        let mut bindings = HotkeyBindings::default();
        bindings.set_key(
            &HotkeyAction::FocusAccount("main".into()),
            Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_ALT, b'9' as u32)),
        );
        let (mut mgr, _rx) = HotkeyManager::new(false, &bindings);
        mgr.apply(true, &bindings);
        mgr.apply(false, &bindings);
    }

    #[test]
    fn pad_chord_tracker_supports_modifier_hold_repeat_and_blocks_subset_release_bleed() {
        use crate::gamepad::{PAD_DPAD_LEFT, PAD_DPAD_RIGHT, PAD_LB};

        let mut bindings = HotkeyBindings::default();
        bindings.set_pad(
            &HotkeyAction::CycleNext,
            Some(PadBinding::new(PAD_LB | PAD_DPAD_RIGHT)),
        );
        bindings.set_pad(
            &HotkeyAction::CyclePrev,
            Some(PadBinding::new(PAD_LB | PAD_DPAD_LEFT)),
        );
        bindings.set_pad(&HotkeyAction::ToggleEco, Some(PadBinding::new(PAD_LB)));
        let entries = bindings.all_pad_entries();

        let mut tracker = PadChordTracker::default();
        // Hold LB then tap D-Right twice without releasing LB: must fire CycleNext twice.
        assert_eq!(
            tracker.step(PAD_LB | PAD_DPAD_RIGHT, &entries),
            Some((HotkeyAction::CycleNext, PAD_LB | PAD_DPAD_RIGHT))
        );
        // Holding chord steady does not repeat
        assert_eq!(tracker.step(PAD_LB | PAD_DPAD_RIGHT, &entries), None);
        // Releasing D-Right while holding LB does NOT trigger subset single-button LB
        assert_eq!(tracker.step(PAD_LB, &entries), None);
        // Tapping D-Right again while still holding LB fires CycleNext again.
        assert_eq!(
            tracker.step(PAD_LB | PAD_DPAD_RIGHT, &entries),
            Some((HotkeyAction::CycleNext, PAD_LB | PAD_DPAD_RIGHT))
        );
        // Switching to D-Left while still holding LB fires CyclePrev
        assert_eq!(tracker.step(PAD_LB, &entries), None);
        assert_eq!(
            tracker.step(PAD_LB | PAD_DPAD_LEFT, &entries),
            Some((HotkeyAction::CyclePrev, PAD_LB | PAD_DPAD_LEFT))
        );
        // Release all buttons clears suppression so fresh LB tap works
        assert_eq!(tracker.step(0, &entries), None);
        assert_eq!(
            tracker.step(PAD_LB, &entries),
            Some((HotkeyAction::ToggleEco, PAD_LB))
        );

        // Duplicate controller chords are flagged Conflict in HotkeyManager status snapshot
        let mut dup = HotkeyBindings::default();
        dup.set_pad(&HotkeyAction::CycleNext, Some(PadBinding::new(PAD_LB | PAD_DPAD_RIGHT)));
        dup.set_pad(&HotkeyAction::CyclePrev, Some(PadBinding::new(PAD_LB | PAD_DPAD_RIGHT)));
        let (mgr, _rx) = HotkeyManager::new(true, &dup);
        let st = mgr.status_snapshot();
        assert_eq!(st.get(&HotkeyAction::CycleNext), Some(&BindingStatus::Conflict));
        assert_eq!(st.get(&HotkeyAction::CyclePrev), Some(&BindingStatus::Conflict));
    }

    #[test]
    fn cleared_default_hotkeys_persist_as_none_across_toml_roundtrip_while_missing_keys_default() {
        // Legacy TOML missing the 4 global keys must still populate defaults.
        let legacy: HotkeyBindings = toml::from_str("").unwrap();
        assert_eq!(legacy, HotkeyBindings::default());

        // Clearing all 4 default global hotkeys must persist as None on reload.
        let mut cleared = HotkeyBindings::default();
        cleared.set_key(&HotkeyAction::CycleNext, None);
        cleared.set_key(&HotkeyAction::CyclePrev, None);
        cleared.set_key(&HotkeyAction::ToggleEco, None);
        cleared.set_key(&HotkeyAction::AutoTile, None);
        let toml_all_cleared = toml::to_string_pretty(&cleared).unwrap();
        let reloaded_all: HotkeyBindings = toml::from_str(&toml_all_cleared).unwrap();
        assert_eq!(reloaded_all.cycle_next, None);
        assert_eq!(reloaded_all.cycle_prev, None);
        assert_eq!(reloaded_all.toggle_eco, None);
        assert_eq!(reloaded_all.auto_tile, None);

        // Mixed config: some cleared, some customized, some missing in a partial TOML snippet.
        let mut mixed = HotkeyBindings::default();
        mixed.set_key(&HotkeyAction::CycleNext, None);
        mixed.set_key(
            &HotkeyAction::ToggleEco,
            Some(KeyBinding::new(MOD_MASK_CTRL | MOD_MASK_SHIFT, b'G' as u32)),
        );
        mixed.set_key(
            &HotkeyAction::FocusAccount("main".into()),
            Some(KeyBinding::new(MOD_MASK_ALT, b'1' as u32)),
        );
        let toml_mixed = toml::to_string_pretty(&mixed).unwrap();
        let reloaded_mixed: HotkeyBindings = toml::from_str(&toml_mixed).unwrap();
        assert_eq!(reloaded_mixed, mixed);

        let partial = r#"
[cycle_next]
vk = 0
"#;
        let parsed_partial: HotkeyBindings = toml::from_str(partial).unwrap();
        assert_eq!(parsed_partial.cycle_next, None);
        assert_eq!(parsed_partial.cycle_prev, default_cycle_prev());
        assert_eq!(parsed_partial.toggle_eco, default_toggle_eco());
        assert_eq!(parsed_partial.auto_tile, default_auto_tile());
    }

    #[test]
    fn key_name_to_vk_maps_all_shifted_us_symbols_and_capture_suspend_pauses_watchers() {
        let cases = [
            ("!", b'1' as u32),
            ("@", b'2' as u32),
            ("#", b'3' as u32),
            ("$", b'4' as u32),
            ("%", b'5' as u32),
            ("^", b'6' as u32),
            ("&", b'7' as u32),
            ("*", b'8' as u32),
            ("(", b'9' as u32),
            (")", b'0' as u32),
            ("_", 0xBD),
            ("+", 0xBB),
            ("{", 0xDB),
            ("}", 0xDD),
            ("|", 0xDC),
            (":", 0xBA),
            ("\"", 0xDE),
            ("<", 0xBC),
            (">", 0xBE),
            ("?", 0xBF),
            ("~", 0xC0),
        ];
        for (sym, expected_vk) in cases {
            assert_eq!(
                key_name_to_vk(sym),
                Some(expected_vk),
                "shifted symbol {sym:?} must map to VK 0x{expected_vk:02X}"
            );
        }

        use crate::gamepad::PAD_LB;
        let mut bindings = HotkeyBindings::default();
        bindings.set_pad(&HotkeyAction::CycleNext, Some(PadBinding::new(PAD_LB)));
        let (mut mgr, _rx) = HotkeyManager::new(true, &bindings);
        assert!(mgr.has_active_pad_watcher());
        mgr.set_tracked_game_pids(vec![1234, 0, 5678]);
        mgr.set_capture_suspended(true);
        assert!(!mgr.has_active_pad_watcher());
        mgr.set_capture_suspended(false);
        assert!(mgr.has_active_pad_watcher());
    }
}
