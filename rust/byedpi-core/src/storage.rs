//! Persistent application data models and portable JSON backup support.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const APPLICATION_ID: &str = "io.github.romanvht.byedpi";
const DOMAIN_LISTS_FILE: &str = "domain_lists.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandEntry {
    pub text: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainList {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default = "default_true")]
    pub is_active: bool,
    #[serde(default)]
    pub is_built_in: bool,
    #[serde(default)]
    pub is_modified: bool,
    #[serde(default)]
    pub is_deleted: bool,
}

fn default_true() -> bool {
    true
}

impl DomainList {
    pub fn user(name: impl Into<String>, domains: Vec<String>) -> Self {
        let name = name.into();
        let id = name.to_lowercase().replace(' ', "_");
        Self {
            id,
            name,
            domains,
            is_active: true,
            is_built_in: false,
            is_modified: false,
            is_deleted: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinDomainList {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppBackup {
    pub app: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<CommandEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apps: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_lists: Option<Vec<DomainList>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BackupSections {
    pub settings: bool,
    pub history: bool,
    pub apps: bool,
    pub domain_lists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    InvalidJson(String),
    WrongApplication(String),
    EmptyApplication,
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson(error) => write!(f, "invalid backup JSON: {error}"),
            Self::WrongApplication(app) => write!(f, "backup belongs to another application: {app}"),
            Self::EmptyApplication => write!(f, "backup application id is empty"),
        }
    }
}
impl std::error::Error for BackupError {}

impl AppBackup {
    pub fn export(
        version: impl Into<String>,
        sections: BackupSections,
        history: &[CommandEntry],
        apps: &[String],
        domain_lists: &[DomainList],
        settings: &BTreeMap<String, Value>,
    ) -> Self {
        Self {
            app: APPLICATION_ID.to_owned(),
            version: version.into(),
            history: sections.history.then(|| history.to_vec()),
            apps: sections.apps.then(|| apps.to_vec()),
            domain_lists: sections.domain_lists.then(|| domain_lists.to_vec()),
            settings: sections.settings.then(|| settings.clone()),
        }
    }

    pub fn encode(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn decode_and_validate(json: &str) -> Result<Self, BackupError> {
        let backup: Self = serde_json::from_str(json)
            .map_err(|error| BackupError::InvalidJson(error.to_string()))?;
        if backup.app.trim().is_empty() {
            return Err(BackupError::EmptyApplication);
        }
        if backup.app != APPLICATION_ID {
            return Err(BackupError::WrongApplication(backup.app));
        }
        Ok(backup)
    }

    pub fn available_sections(&self) -> BackupSections {
        BackupSections {
            settings: self.settings.is_some(),
            history: self.history.is_some(),
            apps: self.apps.is_some(),
            domain_lists: self.domain_lists.is_some(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DomainListStore {
    file: PathBuf,
}

impl DomainListStore {
    pub fn new(app_private_dir: impl AsRef<Path>) -> Self {
        Self {
            file: app_private_dir.as_ref().join(DOMAIN_LISTS_FILE),
        }
    }

    pub fn load_all(&self) -> io::Result<Vec<DomainList>> {
        if !self.file.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&self.file)?;
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    pub fn load_visible(&self) -> io::Result<Vec<DomainList>> {
        Ok(self.load_all()?.into_iter().filter(|list| !list.is_deleted).collect())
    }

    pub fn active_domains(&self) -> io::Result<Vec<String>> {
        let mut seen = HashSet::new();
        let mut domains = Vec::new();
        for list in self.load_visible()?.into_iter().filter(|list| list.is_active) {
            for domain in list.domains {
                if seen.insert(domain.clone()) {
                    domains.push(domain);
                }
            }
        }
        Ok(domains)
    }

    pub fn save_all(&self, lists: &[DomainList]) -> io::Result<()> {
        let bytes = serde_json::to_vec(lists)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        self.write_atomic(&bytes)
    }

    pub fn sync_builtins(
        &self,
        builtins: &[BuiltinDomainList],
        language: &str,
    ) -> io::Result<()> {
        let mut lists = self.load_all()?;
        let existing: BTreeMap<String, DomainList> = lists
            .iter()
            .filter(|list| list.is_built_in)
            .cloned()
            .map(|list| (list.id.clone(), list))
            .collect();
        let new_ids: HashSet<String> = builtins.iter().map(|list| list.id.clone()).collect();

        for builtin in builtins {
            match existing.get(&builtin.id) {
                None => lists.push(DomainList {
                    id: builtin.id.clone(),
                    name: builtin.name.clone(),
                    domains: builtin.domains.clone(),
                    is_active: default_active_ids(language).contains(builtin.id.as_str()),
                    is_built_in: true,
                    is_modified: false,
                    is_deleted: false,
                }),
                Some(old) if old.is_deleted || old.is_modified => {}
                Some(old) => {
                    if let Some(current) = lists.iter_mut().find(|list| list.id == old.id) {
                        current.domains = builtin.domains.clone();
                    }
                }
            }
        }

        lists.retain(|list| !list.is_built_in || new_ids.contains(&list.id));
        self.save_all(&lists)
    }

    pub fn add_list(&self, name: &str, domains: Vec<String>) -> io::Result<bool> {
        let mut lists = self.load_all()?;
        let new_list = DomainList::user(name, domains);
        if let Some(index) = lists.iter().position(|list| list.id == new_list.id) {
            if lists[index].is_built_in && lists[index].is_deleted {
                let old_id = lists[index].id.clone();
                lists[index] = DomainList {
                    id: old_id,
                    name: new_list.name,
                    domains: new_list.domains,
                    is_active: true,
                    is_built_in: true,
                    is_modified: true,
                    is_deleted: false,
                };
                self.save_all(&lists)?;
                return Ok(true);
            }
            return Ok(false);
        }
        lists.push(new_list);
        self.save_all(&lists)?;
        Ok(true)
    }

    pub fn update_list(&self, id: &str, name: &str, domains: Vec<String>) -> io::Result<bool> {
        let mut lists = self.load_all()?;
        let Some(list) = lists.iter_mut().find(|list| list.id == id) else {
            return Ok(false);
        };
        list.name = name.to_owned();
        list.domains = domains;
        list.is_modified = list.is_built_in;
        self.save_all(&lists)?;
        Ok(true)
    }

    pub fn toggle_active(&self, id: &str) -> io::Result<bool> {
        let mut lists = self.load_all()?;
        let Some(list) = lists.iter_mut().find(|list| list.id == id) else {
            return Ok(false);
        };
        list.is_active = !list.is_active;
        self.save_all(&lists)?;
        Ok(true)
    }

    pub fn delete_list(&self, id: &str) -> io::Result<bool> {
        let mut lists = self.load_all()?;
        let Some(index) = lists.iter().position(|list| list.id == id) else {
            return Ok(false);
        };
        if lists[index].is_built_in {
            lists[index].is_deleted = true;
            lists[index].is_active = false;
        } else {
            lists.remove(index);
        }
        self.save_all(&lists)?;
        Ok(true)
    }

    pub fn reset(&self, builtins: &[BuiltinDomainList], language: &str) -> io::Result<()> {
        if self.file.exists() {
            fs::remove_file(&self.file)?;
        }
        self.sync_builtins(builtins, language)
    }

    fn write_atomic(&self, bytes: &[u8]) -> io::Result<()> {
        let parent = self.file.parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory"))?;
        fs::create_dir_all(parent)?;
        let temp = self.file.with_extension(format!("json.tmp.{}", std::process::id()));
        {
            let mut file = fs::File::create(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        match fs::rename(&temp, &self.file) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = fs::remove_file(&temp);
                Err(error)
            }
        }
    }
}

fn default_active_ids(language: &str) -> HashSet<&'static str> {
    if language == "tr" {
        ["türkiye", "discord"].into_iter().collect()
    } else {
        ["youtube", "googlevideo"].into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = std::env::temp_dir().join(format!("byedpi-storage-{}-{unique}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn builtin(id: &str) -> BuiltinDomainList {
        BuiltinDomainList {
            id: id.into(),
            name: id.into(),
            domains: vec![format!("{id}.example")],
        }
    }

    #[test]
    fn backup_uses_original_json_field_names_and_sections() {
        let history = vec![CommandEntry { text: "-s1".into(), pinned: true, name: Some("split".into()) }];
        let apps = vec!["com.example.app".into()];
        let lists = vec![DomainList::user("custom", vec!["one.example".into()])];
        let mut settings = BTreeMap::new();
        settings.insert("autostart".into(), Value::Bool(true));
        let backup = AppBackup::export(
            "1.8.3",
            BackupSections { settings: true, history: true, apps: false, domain_lists: false },
            &history, &apps, &lists, &settings,
        );
        let json = backup.encode().unwrap();
        assert!(json.contains("\"history\""));
        assert!(json.contains("\"settings\""));
        assert!(!json.contains("\"domainLists\""));
        assert!(!json.contains("\"apps\""));
        let decoded = AppBackup::decode_and_validate(&json).unwrap();
        assert_eq!(decoded.history, Some(history));
        assert!(decoded.available_sections().history);
        assert!(!decoded.available_sections().apps);
    }

    #[test]
    fn backup_rejects_another_application_id() {
        let json = r#"{"app":"com.other.app","version":"1","settings":{}}"#;
        assert!(matches!(AppBackup::decode_and_validate(json), Err(BackupError::WrongApplication(_))));
    }

    #[test]
    fn builtin_sync_uses_locale_defaults() {
        let dir = TestDir::new();
        let store = DomainListStore::new(&dir.0);
        let builtins = vec![builtin("youtube"), builtin("googlevideo"), builtin("discord")];
        store.sync_builtins(&builtins, "ru").unwrap();
        let lists = store.load_all().unwrap();
        assert!(lists.iter().find(|list| list.id == "youtube").unwrap().is_active);
        assert!(lists.iter().find(|list| list.id == "googlevideo").unwrap().is_active);
        assert!(!lists.iter().find(|list| list.id == "discord").unwrap().is_active);
        store.sync_builtins(&builtins, "tr").unwrap();
        let lists = store.load_all().unwrap();
        assert!(lists.iter().find(|list| list.id == "discord").unwrap().is_active);
        assert!(!lists.iter().find(|list| list.id == "youtube").unwrap().is_active);
    }

    #[test]
    fn user_lists_add_update_toggle_and_delete() {
        let dir = TestDir::new();
        let store = DomainListStore::new(&dir.0);
        assert!(store.add_list("Custom List", vec!["one.example".into()]).unwrap());
        assert!(!store.add_list("Custom List", Vec::new()).unwrap());
        let list = store.load_all().unwrap().remove(0);
        assert_eq!(list.id, "custom_list");
        assert!(store.toggle_active(&list.id).unwrap());
        assert!(store.update_list(&list.id, "Renamed", vec!["two.example".into()]).unwrap());
        let updated = store.load_all().unwrap().remove(0);
        assert_eq!(updated.name, "Renamed");
        assert_eq!(updated.domains, ["two.example"]);
        assert!(store.delete_list(&list.id).unwrap());
        assert!(store.load_all().unwrap().is_empty());
    }

    #[test]
    fn deleting_builtin_hides_it_and_sync_does_not_restore_it() {
        let dir = TestDir::new();
        let store = DomainListStore::new(&dir.0);
        let builtins = vec![builtin("youtube")];
        store.sync_builtins(&builtins, "ru").unwrap();
        assert!(store.delete_list("youtube").unwrap());
        assert!(store.load_visible().unwrap().is_empty());
        store.sync_builtins(&builtins, "ru").unwrap();
        let deleted = store.load_all().unwrap().remove(0);
        assert!(deleted.is_deleted);
        assert_eq!(deleted.domains, ["youtube.example"]);
    }

    #[test]
    fn active_domains_are_distinct_and_keep_order() {
        let dir = TestDir::new();
        let store = DomainListStore::new(&dir.0);
        store.save_all(&[
            DomainList::user("one", vec!["a.example".into(), "b.example".into()]),
            DomainList::user("two", vec!["a.example".into(), "c.example".into()]),
        ]).unwrap();
        assert_eq!(store.active_domains().unwrap(), ["a.example", "b.example", "c.example"]);
    }
}
