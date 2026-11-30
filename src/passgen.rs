//! Password and passphrase generator.
//!
//! Randomness comes from the operating system (`getrandom`), with rejection
//! sampling so every character / word is equally likely (no modulo bias).

use serde::{Deserialize, Serialize};

/// EFF large wordlist (7776 words), CC BY 3.0 US, https://www.eff.org/dice
const WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&*+-=?@^_~.,:;/()[]{}";
/// Characters that are easily confused when read or typed.
const LOOKALIKES: &str = "0O1lI|5S2Z8B";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Mode {
    Password,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_lookalikes: bool,
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub add_number: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Password,
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            avoid_lookalikes: false,
            words: 5,
            separator: "-".into(),
            capitalize: true,
            add_number: false,
        }
    }
}

pub struct Generated {
    pub value: String,
    /// Entropy in bits of the generation process.
    pub bits: f64,
}

pub fn generate(s: &Settings) -> Generated {
    match s.mode {
        Mode::Password => password(s),
        Mode::Passphrase => passphrase(s),
    }
}

fn classes(s: &Settings) -> Vec<Vec<char>> {
    let keep = |set: &str| -> Vec<char> {
        set.chars().filter(|c| !s.avoid_lookalikes || !LOOKALIKES.contains(*c)).collect()
    };
    let mut out = Vec::new();
    for (on, set) in [(s.upper, UPPER), (s.lower, LOWER), (s.digits, DIGITS), (s.symbols, SYMBOLS)] {
        if on {
            out.push(keep(set));
        }
    }
    if out.is_empty() {
        out.push(keep(LOWER));
    }
    out
}

fn password(s: &Settings) -> Generated {
    let classes = classes(s);
    let pool: Vec<char> = classes.concat();
    let length = s.length.clamp(4, 128).max(classes.len());
    // Draw until every selected class is present: still uniform over all
    // passwords that satisfy the rule.
    loop {
        let value: Vec<char> = (0..length).map(|_| pool[uniform(pool.len())]).collect();
        if classes.iter().all(|class| value.iter().any(|c| class.contains(c))) {
            return Generated { value: value.into_iter().collect(), bits: length as f64 * (pool.len() as f64).log2() };
        }
    }
}

fn passphrase(s: &Settings) -> Generated {
    let words: Vec<&str> = WORDLIST.lines().collect();
    let count = s.words.clamp(3, 12);
    let mut parts: Vec<String> = (0..count)
        .map(|_| {
            let w = words[uniform(words.len())];
            if s.capitalize {
                let mut c = w.chars();
                c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
            } else {
                w.to_string()
            }
        })
        .collect();
    let mut bits = count as f64 * (words.len() as f64).log2();
    if s.add_number {
        let at = uniform(parts.len());
        parts[at].push_str(&uniform(10).to_string());
        bits += (10.0f64).log2() + (parts.len() as f64).log2();
    }
    Generated { value: parts.join(&s.separator), bits }
}

/// Uniform random integer in `0..n` from the OS RNG, without modulo bias.
fn uniform(n: usize) -> usize {
    assert!(n > 0 && n <= u32::MAX as usize);
    let n = n as u32;
    // Largest multiple of n that fits in u32; reject draws above it.
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf).expect("the operating system's random generator failed");
        let x = u32::from_le_bytes(buf);
        if x < zone {
            return (x % n) as usize;
        }
    }
}

/// Rough strength of a password someone typed: length × size of the character
/// classes used. Overestimates dictionary words; good enough as a hint.
pub fn estimate_bits(password: &str) -> f64 {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut pool = 0usize;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if chars.iter().any(|c| c.is_ascii_punctuation() || *c == ' ') {
        pool += 33;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100;
    }
    let mut distinct = chars.clone();
    distinct.sort_unstable();
    distinct.dedup();
    // Repeated characters ("aaaaaaaa") add little.
    let effective = chars.len().min(distinct.len() * 2);
    effective as f64 * (pool.max(1) as f64).log2()
}

pub fn strength_label(bits: f64) -> (&'static str, f32) {
    match bits {
        b if b < 40.0 => ("Weak", 0.2),
        b if b < 60.0 => ("Fair", 0.45),
        b if b < 80.0 => ("Good", 0.65),
        b if b < 110.0 => ("Strong", 0.85),
        _ => ("Very strong", 1.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_is_complete() {
        assert_eq!(WORDLIST.lines().count(), 7776);
    }

    #[test]
    fn passwords_respect_settings() {
        let s = Settings { length: 24, ..Default::default() };
        for _ in 0..200 {
            let g = generate(&s);
            assert_eq!(g.value.chars().count(), 24);
            assert!(g.value.chars().any(|c| c.is_ascii_uppercase()));
            assert!(g.value.chars().any(|c| c.is_ascii_lowercase()));
            assert!(g.value.chars().any(|c| c.is_ascii_digit()));
            assert!(g.value.chars().any(|c| SYMBOLS.contains(c)));
        }
        let digits_only = Settings { upper: false, lower: false, symbols: false, length: 8, ..Default::default() };
        assert!(generate(&digits_only).value.chars().all(|c| c.is_ascii_digit()));
        let no_lookalikes = Settings { avoid_lookalikes: true, length: 64, ..Default::default() };
        for _ in 0..50 {
            assert!(!generate(&no_lookalikes).value.chars().any(|c| LOOKALIKES.contains(c)));
        }
    }

    #[test]
    fn passphrases_have_the_requested_words() {
        let s = Settings { mode: Mode::Passphrase, words: 6, separator: " ".into(), capitalize: true, ..Default::default() };
        let g = generate(&s);
        let words: Vec<&str> = g.value.split(' ').collect();
        assert_eq!(words.len(), 6);
        assert!(words.iter().all(|w| w.chars().next().unwrap().is_uppercase()));
        assert!((g.bits - 6.0 * 7776f64.log2()).abs() < 0.01);
    }

    #[test]
    fn uniform_covers_the_range_evenly() {
        let mut counts = [0u32; 7];
        for _ in 0..70_000 {
            counts[uniform(7)] += 1;
        }
        // Each bucket ~10000; allow 5% deviation.
        assert!(counts.iter().all(|&c| (9_500..=10_500).contains(&c)), "{counts:?}");
    }

    #[test]
    fn entropy_and_labels() {
        let g = generate(&Settings::default());
        assert!(g.bits > 120.0, "20 chars from ~87 symbols: {}", g.bits);
        assert_eq!(strength_label(g.bits).0, "Very strong");
        assert_eq!(strength_label(estimate_bits("password")).0, "Weak");
        assert!(estimate_bits("aaaaaaaaaaaaaaaa") < estimate_bits("correct horse battery"));
    }
}
