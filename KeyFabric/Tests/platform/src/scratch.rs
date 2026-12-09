use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::report::Report;

pub(crate) struct ScratchDir(Option<PathBuf>);

impl ScratchDir {
    pub(crate) fn create(path: PathBuf) -> io::Result<Self> {
        #[cfg(windows)]
        fs::create_dir(&path)?;
        #[cfg(target_os = "linux")]
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(Some(path)))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_deref().expect("scratch directory is still owned")
    }

    pub(crate) fn finish(mut self, report: &mut Report, check: &str) {
        if let Err(error) = self.remove() {
            report.fail(check, format!("临时目录清理失败：{error}"));
        }
    }

    fn remove(&mut self) -> io::Result<()> {
        self.0.take().map_or(Ok(()), fs::remove_dir_all)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn make_scratch() -> ScratchDir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let pid = std::process::id();
        for _ in 0..32 {
            let index = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("kf06-test-{pid}-{index}"));
            match ScratchDir::create(path) {
                Ok(scratch) => return scratch,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("failed to create probe test directory: {error}"),
            }
        }
        panic!("probe test directory names exhausted");
    }

    #[test]
    fn an_existing_directory_is_not_claimed_or_cleaned_up() {
        let original = make_scratch();
        let path = original.path().to_path_buf();
        let marker = path.join("marker");
        fs::write(&marker, b"original").unwrap();

        let collision = ScratchDir::create(path.clone());
        assert!(matches!(collision, Err(error) if error.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read(marker).unwrap(), b"original");

        let mut report = Report::default();
        original.finish(&mut report, "rundir.cleanup");
        assert_eq!(report.failures(), 0);
        assert!(!path.exists());
    }

    #[test]
    fn dropping_an_owned_directory_cleans_up_partial_work() {
        let scratch = make_scratch();
        let path = scratch.path().to_path_buf();
        fs::create_dir(path.join("partial")).unwrap();

        drop(scratch);

        assert!(!path.exists());
    }
}
