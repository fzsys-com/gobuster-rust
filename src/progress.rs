//! Progress tracking for fuzzing operations.

#[derive(Debug, Default)]
pub struct Progress {
    pub total: usize,
    pub completed: usize,
    pub found: usize,
}

impl Progress {
    pub fn new(total: usize) -> Self {
        Self { total, completed: 0, found: 0 }
    }

    pub fn tick(&mut self, found: bool) {
        self.completed += 1;
        if found {
            self.found += 1;
        }
    }

    pub fn display(&self) -> String {
        format!(
            "Progress: {}/{} ({} found, {}% complete)",
            self.completed,
            self.total,
            self.found,
            if self.total > 0 {
                (self.completed * 100) / self.total
            } else {
                0
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_progress() {
        let mut p = Progress::new(100);
        p.tick(true);
        p.tick(false);
        assert_eq!(p.completed, 2);
        assert_eq!(p.found, 1);
    }
}
