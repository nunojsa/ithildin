//! Errors meant for humans: a plain-language explanation plus, where it
//! helps, a link that fixes the problem.

use std::fmt;

#[derive(Debug, Clone)]
pub struct Hint {
    pub message: String,
    /// (label, url)
    pub link: Option<(String, String)>,
}

impl Hint {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), link: None }
    }

    pub fn with_link(mut self, label: impl Into<String>, url: impl Into<String>) -> Self {
        self.link = Some((label.into(), url.into()));
        self
    }

    /// Turn any error into something showable: the `Hint` itself if the
    /// error carries one, otherwise the full error chain.
    pub fn from_error(e: &anyhow::Error) -> Self {
        e.downcast_ref::<Hint>()
            .cloned()
            .unwrap_or_else(|| Hint::new(format!("{e:#}")))
    }
}

impl fmt::Display for Hint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Hint {}

/// Google couldn't be reached at all (no network, DNS, timeout...).
/// Kept distinct so the app can fall back to the offline copy.
#[derive(Debug)]
pub struct Offline(pub String);

impl fmt::Display for Offline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Can't reach Google ({})", self.0)
    }
}

impl std::error::Error for Offline {}

pub fn is_offline(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Offline>().is_some())
}
