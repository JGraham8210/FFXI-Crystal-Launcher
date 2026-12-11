use std::time::{SystemTime, UNIX_EPOCH};

/// Vana'diel epoch: 2002-01-01 00:00:00 JST (2001-12-31 15:00:00 UTC) = 1009810800 Unix seconds.
/// Vana'diel runs at exactly 25x Earth time (1 Vana'diel day = 57m 36s Earth time).
const VANADIEL_EPOCH_UNIX: i64 = 1_009_810_800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkyPhase {
    Night = 0,
    Dawn = 1,
    Day = 2,
    Dusk = 3,
}

impl SkyPhase {
    pub const fn from_hour(hour: u32) -> Self {
        match hour {
            4..=6 => Self::Dawn,
            7..=16 => Self::Day,
            17..=19 => Self::Dusk,
            _ => Self::Night,
        }
    }

    pub const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VanaWeekday {
    Firesday = 0,
    Earthsday = 1,
    Watersday = 2,
    Windsday = 3,
    Iceday = 4,
    Lightningsday = 5,
    Lightsday = 6,
    Darksday = 7,
}

impl VanaWeekday {
    pub const fn from_index(idx: i64) -> Self {
        match idx.rem_euclid(8) {
            0 => Self::Firesday,
            1 => Self::Earthsday,
            2 => Self::Watersday,
            3 => Self::Windsday,
            4 => Self::Iceday,
            5 => Self::Lightningsday,
            6 => Self::Lightsday,
            _ => Self::Darksday,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Firesday => "Firesday",
            Self::Earthsday => "Earthsday",
            Self::Watersday => "Watersday",
            Self::Windsday => "Windsday",
            Self::Iceday => "Iceday",
            Self::Lightningsday => "Lightningsday",
            Self::Lightsday => "Lightsday",
            Self::Darksday => "Darksday",
        }
    }

    pub const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VanaClock {
    pub phase: SkyPhase,
    pub weekday: VanaWeekday,
    pub hour: u32,
    pub minute: u32,
    pub moon_percent: u8,
    pub moon_name: &'static str,
    pub waxing: bool,
}

impl VanaClock {
    pub fn now() -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(VANADIEL_EPOCH_UNIX);
        Self::from_unix_secs(secs)
    }

    pub fn from_unix_secs(unix_secs: i64) -> Self {
        let v_secs = (unix_secs - VANADIEL_EPOCH_UNIX).saturating_mul(25);
        let total_mins = v_secs.div_euclid(60);
        // `1009810800` is 0898-02-01 (Firesday, day 0); weekday and moon offsets are relative to it.
        let total_days = total_mins.div_euclid(1440);
        let min_of_day = total_mins.rem_euclid(1440) as u32;
        let hour = min_of_day / 60;
        let minute = (min_of_day % 60 / 10) * 10;

        let weekday = VanaWeekday::from_index(total_days);
        let phase = SkyPhase::from_hour(hour);

        // FFXI lunar cycle is 84 Vana'diel days: day 0 = Full Moon at `(total_days + 26) % 84`.
        let moon_day = (total_days + 26).rem_euclid(84);
        let (moon_percent, waxing) = if moon_day <= 42 {
            ((((42 - moon_day) * 100 + 21) / 42) as u8, false)
        } else {
            ((((moon_day - 42) * 100 + 21) / 42) as u8, true)
        };

        let moon_name = match moon_day {
            0..=3 | 81..=83 => "Full moon",
            4..=17 => "Waning gibbous",
            18..=24 => "Last quarter",
            25..=38 => "Waning crescent",
            39..=45 => "New moon",
            46..=59 => "Waxing crescent",
            60..=66 => "First quarter",
            _ => "Waxing gibbous",
        };

        Self {
            phase,
            weekday,
            hour,
            minute,
            moon_percent,
            moon_name,
            waxing,
        }
    }

    pub fn time_string(&self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    pub fn moon_string(&self) -> String {
        format!("{} {}%", self.moon_name, self.moon_percent)
    }

    pub fn earth_time_string(&self) -> String {
        chrono::Local::now().format("%H:%M").to_string()
    }
}

/// Skyline greeting shown over Vana'diel's sky on Home.
pub fn local_greeting() -> &'static str {
    crate::locale::phrase(
        "Welcome back to Vana'diel.",
        "お帰りなさい、ヴァナ・ディールへ。",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_formats_valid_values() {
        let c = VanaClock::from_unix_secs(1_763_800_000);
        assert!(c.hour < 24);
        assert!(c.minute < 60 && c.minute.is_multiple_of(10));
        assert!(c.moon_percent <= 100);
        assert!(!c.moon_name.is_empty());
        assert_eq!(c.time_string().len(), 5);
    }
}
