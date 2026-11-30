//! Thin wrapper around `nucleo-matcher` (the fuzzy matcher used by helix).

use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};

pub struct Fuzzy {
    matcher: Matcher,
    pattern: Pattern,
    buf: Vec<char>,
}

impl Fuzzy {
    /// `paths`: tune scoring for path-like haystacks (`a/b/c.kdbx`).
    pub fn new(query: &str, paths: bool) -> Self {
        let config = if paths { Config::DEFAULT.match_paths() } else { Config::DEFAULT };
        Self {
            matcher: Matcher::new(config),
            pattern: Pattern::parse(query, CaseMatching::Smart, Normalization::Smart),
            buf: Vec::new(),
        }
    }

    /// Score and matched char indices (sorted), or `None` if it doesn't match.
    pub fn matches(&mut self, haystack: &str) -> Option<(u32, Vec<u32>)> {
        let mut indices = Vec::new();
        let hay = Utf32Str::new(haystack, &mut self.buf);
        let score = self.pattern.indices(hay, &mut self.matcher, &mut indices)?;
        indices.sort_unstable();
        indices.dedup();
        Some((score, indices))
    }
}

/// Rank `items` by fuzzy score against `query`; an empty query keeps the order.
/// Returns (item, matched char indices into its haystack).
pub fn rank<T>(items: impl IntoIterator<Item = T>, query: &str, paths: bool, haystack: impl Fn(&T) -> String) -> Vec<(T, Vec<u32>)> {
    let query = query.trim();
    if query.is_empty() {
        return items.into_iter().map(|t| (t, Vec::new())).collect();
    }
    let mut fuzzy = Fuzzy::new(query, paths);
    let mut scored: Vec<(u32, T, Vec<u32>)> = items
        .into_iter()
        .filter_map(|t| {
            let (score, idx) = fuzzy.matches(&haystack(&t))?;
            Some((score, t, idx))
        })
        .collect();
    // Stable sort keeps the original order (e.g. newest first) among equal scores.
    scored.sort_by_key(|s| std::cmp::Reverse(s.0));
    scored.into_iter().map(|(_, t, idx)| (t, idx)).collect()
}

/// Shift haystack indices so they refer to the suffix starting at char `offset`.
pub fn marks_in_suffix(indices: &[u32], offset: usize) -> Vec<u32> {
    indices
        .iter()
        .filter_map(|&i| (i as usize).checked_sub(offset).map(|i| i as u32))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_better_matches_first() {
        let items = ["My Drive/Old/backup.kdbx", "My Drive/Work/passwords.kdbx"];
        let ranked = rank(items, "pass", true, |s| s.to_string());
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].0, "My Drive/Work/passwords.kdbx");
    }

    #[test]
    fn empty_query_keeps_everything_in_order() {
        let ranked = rank(["b", "a"], "  ", false, |s| s.to_string());
        assert_eq!(ranked.iter().map(|r| r.0).collect::<Vec<_>>(), ["b", "a"]);
    }

    #[test]
    fn suffix_marks() {
        assert_eq!(marks_in_suffix(&[0, 5, 6, 9], 5), vec![0, 1, 4]);
    }
}
