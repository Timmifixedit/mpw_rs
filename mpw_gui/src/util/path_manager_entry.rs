use std::path::PathBuf;

#[derive(Clone, PartialEq)]
pub struct PathManagerEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_default: bool,
}

impl PathManagerEntry {
    pub fn new(name: String, path: PathBuf, is_default: bool) -> Self {
        Self { name, path, is_default }
    }
}

impl Default for PathManagerEntry {
    fn default() -> Self {
        Self {
            name: "".into(),
            path: "".into(),
            is_default: false,
        }
    }
}

impl AsRef<str> for PathManagerEntry {
    fn as_ref(&self) -> &str {
        &self.name
    }
}