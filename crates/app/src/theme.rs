use crystal_core::VanaWeekday;
use gpui_kit::{rgb, rgba, Hsla};

/// UI color and font tokens for dark and light themes.
#[derive(Debug, Clone, Copy)]
pub struct SkylineTheme {
    pub light: bool,
    pub bg: Hsla,
    pub rail: Hsla,
    pub fill: Hsla,
    pub fill2: Hsla,
    pub field: Hsla,
    pub hairline: Hsla,
    pub line: Hsla,
    pub ink: Hsla,
    pub ink2: Hsla,
    pub sub: Hsla,
    pub faint: Hsla,
    pub gold: Hsla,
    pub gold_line: Hsla,
    pub ice: Hsla,
    pub ice_hi: Hsla,
    pub ice_ink: Hsla,
    pub ok: Hsla,
    pub warn: Hsla,
    pub danger: Hsla,
    pub seg: Hsla,
    pub look: Hsla,
    pub badge: Hsla,
    pub play_edge: Hsla,
    pub play_key: Hsla,
    pub close_hot: Hsla,
}

impl SkylineTheme {
    pub const FONT_SANS: &'static str = "Source Sans 3";
    pub const FONT_SERIF: &'static str = "Source Serif 4";
    pub const FONT_MONO: &'static str = "JetBrains Mono";

    pub fn for_mode(light: bool) -> Self {
        if light {
            Self {
                light: true,
                bg: rgb(0xF2ECE0).into(),
                rail: rgb(0xE9E1D2).into(),
                fill: rgb(0xFAF6EE).into(),
                fill2: rgb(0xFFFDF9).into(),
                field: rgb(0xE2D9C8).into(),
                hairline: rgb(0xD9D0BE).into(),
                line: rgb(0xC2B6A0).into(),
                ink: rgb(0x1D1711).into(),
                ink2: rgb(0x3C3227).into(),
                sub: rgb(0x574A3B).into(),
                faint: rgb(0x6A5C4B).into(),
                gold: rgb(0x825A18).into(),
                gold_line: rgba(0x825A1866).into(),
                ice: rgb(0x1668B0).into(),
                ice_hi: rgb(0x0F4E87).into(),
                ice_ink: rgb(0xFAF8F2).into(),
                ok: rgb(0x1A6E47).into(),
                warn: rgb(0x96590D).into(),
                danger: rgb(0xA62F2F).into(),
                seg: rgba(0x2E241812).into(),
                look: rgba(0xFAF6EEE8).into(),
                badge: rgba(0x1668B020).into(),
                play_edge: rgba(0xFFFFFF36).into(),
                play_key: rgba(0xFFFFFF80).into(),
                close_hot: rgb(0xC42B1C).into(),
            }
        } else {
            Self {
                light: false,
                bg: rgb(0x0D0F14).into(),
                rail: rgb(0x12151C).into(),
                fill: rgb(0x171B24).into(),
                fill2: rgb(0x1E232F).into(),
                field: rgb(0x090B0F).into(),
                hairline: rgb(0x252A36).into(),
                line: rgb(0x373E4E).into(),
                ink: rgb(0xF2EDE4).into(),
                ink2: rgb(0xCEC8BC).into(),
                sub: rgb(0xACA598).into(),
                faint: rgb(0x908A7E).into(),
                gold: rgb(0xDFC184).into(),
                gold_line: rgba(0xDFC18466).into(),
                ice: rgb(0x62C2FA).into(),
                ice_hi: rgb(0xA6E0FF).into(),
                ice_ink: rgb(0x06121D).into(),
                ok: rgb(0x5ED49A).into(),
                warn: rgb(0xF0BA62).into(),
                danger: rgb(0xEC7979).into(),
                seg: rgba(0xF2EDE412).into(),
                look: rgba(0x13161EE0).into(),
                badge: rgba(0x62C2FA28).into(),
                play_edge: rgba(0xFFFFFF4D).into(),
                play_key: rgba(0x06121D5C).into(),
                close_hot: rgb(0xC42B1C).into(),
            }
        }
    }

    pub fn weekday_element(&self, day: VanaWeekday) -> Hsla {
        let hex = if self.light {
            match day {
                VanaWeekday::Firesday => 0xC7553A,
                VanaWeekday::Earthsday => 0x9A7428,
                VanaWeekday::Watersday => 0x2F6FB8,
                VanaWeekday::Windsday => 0x2E8A55,
                VanaWeekday::Iceday => 0x58B8E0,
                VanaWeekday::Lightningsday => 0x7C52C8,
                VanaWeekday::Lightsday => 0xA08A2E,
                VanaWeekday::Darksday => 0x5E5378,
            }
        } else {
            match day {
                VanaWeekday::Firesday => 0xF2846B,
                VanaWeekday::Earthsday => 0xD9B26A,
                VanaWeekday::Watersday => 0x6FA8F2,
                VanaWeekday::Windsday => 0x7AD19A,
                VanaWeekday::Iceday => 0x9DD6F0,
                VanaWeekday::Lightningsday => 0xB892F2,
                VanaWeekday::Lightsday => 0xEDE6C8,
                VanaWeekday::Darksday => 0xA699C4,
            }
        };
        rgb(hex).into()
    }
}
