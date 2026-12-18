use std::io;

/// The Status List needs a majority of alpha. Below three a single
/// answer can decide a read or a lookup can ask too few contacts.
pub const MIN_ALPHA: usize = 3;
pub const DEFAULT_KSIZE: usize = 20;
pub const DEFAULT_ALPHA: usize = MIN_ALPHA;

/// Network-wide bucket size and lookup concurrency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthKademliaConfig {
    pub ksize: usize,
    pub alpha: usize,
}

impl Default for AuthKademliaConfig {
    fn default() -> Self {
        Self {
            ksize: DEFAULT_KSIZE,
            alpha: DEFAULT_ALPHA,
        }
    }
}

impl AuthKademliaConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.ksize == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ksize must be positive",
            ));
        }
        if self.alpha < MIN_ALPHA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("alpha is {}, at least {} is needed", self.alpha, MIN_ALPHA),
            ));
        }
        Ok(())
    }
}
