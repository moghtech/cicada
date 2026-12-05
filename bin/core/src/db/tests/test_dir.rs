//! [TestDir]: a folder in the temporary directory for the files of
//! a suite.

use std::path::{Path, PathBuf};

/// A folder in the temporary directory that this value removes when
/// it drops. A suite that stops with a panic also drops its values,
/// and the value removes the folder.
pub(crate) struct TestDir(PathBuf);

impl TestDir {
  /// Makes the empty folder `cicada-<name>-<id>` in the temporary
  /// directory.
  pub(crate) fn new(name: &str) -> TestDir {
    let dir = std::env::temp_dir()
      .join(format!("cicada-{name}-{}", crate::db::sql::new_id()));
    std::fs::create_dir_all(&dir).unwrap();
    TestDir(dir)
  }

  /// Removes the folder `dir` when this value drops. Use it for a
  /// folder that the code of Core makes during the test, for example
  /// the repository caches of the git providers.
  pub(crate) fn removing(dir: PathBuf) -> TestDir {
    TestDir(dir)
  }
}

impl std::ops::Deref for TestDir {
  type Target = Path;

  fn deref(&self) -> &Path {
    &self.0
  }
}

impl Drop for TestDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}
