use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::domain::{LocalVaultProfile, DEFAULT_QUICK_ACCESS_SHORTCUT};
use crate::error::CoreError;
use crate::protocol::{CipherDto, CollectionDto, FolderDto, OrganizationDto, SendDto};

/// Restrict a directory to owner-only (`0700`) on Unix.
pub fn harden_dir_permissions(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Restrict a file to owner read/write (`0600`) on Unix.
pub fn harden_file_permissions(path: &Path) {
    #[cfg(unix)]
    if path.exists() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn harden_sqlite_sidecars(db_path: &Path) {
    harden_file_permissions(db_path);
    let raw = db_path.to_string_lossy();
    harden_file_permissions(Path::new(&format!("{raw}-wal")));
    harden_file_permissions(Path::new(&format!("{raw}-shm")));
}

#[derive(Debug, Clone)]
pub struct StoredAccount {
    pub id: String,
    pub server_url: String,
    pub email: String,
    pub display_name: String,
    pub kdf_type: u8,
    pub kdf_iterations: u32,
    pub kdf_memory: Option<u32>,
    pub kdf_parallelism: Option<u32>,
    pub protected_symmetric_key: String,
    pub encrypted_private_key: Option<String>,
    pub public_key: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub last_sync_at: Option<String>,
    pub biometric_enabled: bool,
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u64,
    pub device_identifier: String,
    pub is_active: bool,
    pub close_to_tray: bool,
    pub lock_on_sleep: bool,
    pub screen_capture_protected: bool,
    pub vibrancy_enabled: bool,
    pub favicon_enabled: bool,
    pub quick_access_shortcut: String,
    pub biometric_max_days: u32,
    pub launch_at_login: bool,
    pub last_master_password_unlock_at: Option<String>,
    pub travel_mode: bool,
    pub trash_auto_purge_days: u32,
    pub ssh_biometric_confirm: bool,
}

impl StoredAccount {
    pub fn default_prefs(
        id: String,
        server_url: String,
        email: String,
        display_name: String,
        kdf_type: u8,
        kdf_iterations: u32,
        kdf_memory: Option<u32>,
        kdf_parallelism: Option<u32>,
        protected_symmetric_key: String,
        device_identifier: String,
    ) -> Self {
        Self {
            id,
            server_url,
            email,
            display_name,
            kdf_type,
            kdf_iterations,
            kdf_memory,
            kdf_parallelism,
            protected_symmetric_key,
            encrypted_private_key: None,
            public_key: None,
            access_token: None,
            refresh_token: None,
            last_sync_at: None,
            biometric_enabled: false,
            auto_lock_minutes: 15,
            clipboard_clear_seconds: 30,
            device_identifier,
            is_active: true,
            close_to_tray: true,
            lock_on_sleep: true,
            screen_capture_protected: false,
            vibrancy_enabled: true,
            favicon_enabled: true,
            quick_access_shortcut: DEFAULT_QUICK_ACCESS_SHORTCUT.to_string(),
            biometric_max_days: 7,
            launch_at_login: false,
            last_master_password_unlock_at: None,
            travel_mode: false,
            trash_auto_purge_days: 30,
            ssh_biometric_confirm: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoredVault {
    pub id: String,
    pub account_id: String,
    pub name_enc: String,
    pub revision_date: String,
    pub dirty_op: Option<String>,
    pub is_organization: bool,
    pub organization_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoredOrganization {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub key_enc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoredCipher {
    pub id: String,
    pub account_id: String,
    pub folder_id: Option<String>,
    pub cipher_type: u8,
    pub favorite: bool,
    pub name_enc: String,
    pub notes_enc: Option<String>,
    pub raw_json: String,
    pub revision_date: String,
    pub deleted_date: Option<String>,
    pub dirty_op: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StoredGeneratorHistory {
    pub id: String,
    pub account_id: String,
    pub value_enc: String,
    pub mode: String,
    pub entropy_bits: u32,
    pub source_enc: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct StoredLocalAttachment {
    pub id: String,
    pub account_id: String,
    pub cipher_id: String,
    pub file_name_enc: String,
    pub data_enc: String,
    pub size: u64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct StoredSend {
    pub id: String,
    pub account_id: String,
    pub raw_json: String,
    pub revision_date: String,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub id: String,
    pub account_id: String,
    pub file_name: String,
    pub created_at: String,
    pub item_count: usize,
    pub vault_count: usize,
    pub payload_enc: String,
}

#[derive(Debug, Clone)]
pub struct StoredPinUnlockRecord {
    pub scope_key: String,
    pub require_master_password_on_restart: bool,
    pub persistent_envelope_json: Option<String>,
    pub vault_encrypted_pin: Option<String>,
    pub failed_attempts: u8,
    pub updated_at: String,
}

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
    db_path: Option<PathBuf>,
}

const ACCOUNT_COLUMNS: &str = r#"
    id, server_url, email, display_name, kdf_type, kdf_iterations,
    kdf_memory, kdf_parallelism, protected_symmetric_key,
    encrypted_private_key, public_key, access_token, refresh_token,
    last_sync_at, biometric_enabled, auto_lock_minutes,
    clipboard_clear_seconds, device_identifier,
    is_active, close_to_tray, lock_on_sleep, screen_capture_protected,
    vibrancy_enabled, favicon_enabled, quick_access_shortcut,
    biometric_max_days, launch_at_login, last_master_password_unlock_at,
    travel_mode, trash_auto_purge_days, ssh_biometric_confirm
"#;

fn map_account_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredAccount> {
    let shortcut: String = row.get(24)?;
    Ok(StoredAccount {
        id: row.get(0)?,
        server_url: row.get(1)?,
        email: row.get(2)?,
        display_name: row.get(3)?,
        kdf_type: row.get::<_, i64>(4)? as u8,
        kdf_iterations: row.get::<_, i64>(5)? as u32,
        kdf_memory: row.get::<_, Option<i64>>(6)?.map(|v| v as u32),
        kdf_parallelism: row.get::<_, Option<i64>>(7)?.map(|v| v as u32),
        protected_symmetric_key: row.get(8)?,
        encrypted_private_key: row.get(9)?,
        public_key: row.get(10)?,
        access_token: row.get(11)?,
        refresh_token: row.get(12)?,
        last_sync_at: row.get(13)?,
        biometric_enabled: row.get::<_, i64>(14)? != 0,
        auto_lock_minutes: row.get::<_, i64>(15)? as u32,
        clipboard_clear_seconds: row.get::<_, i64>(16)? as u64,
        device_identifier: row.get(17)?,
        is_active: row.get::<_, i64>(18)? != 0,
        close_to_tray: row.get::<_, i64>(19)? != 0,
        lock_on_sleep: row.get::<_, i64>(20)? != 0,
        screen_capture_protected: row.get::<_, i64>(21)? != 0,
        vibrancy_enabled: row.get::<_, i64>(22)? != 0,
        favicon_enabled: row.get::<_, i64>(23)? != 0,
        quick_access_shortcut: if shortcut.trim().is_empty() {
            DEFAULT_QUICK_ACCESS_SHORTCUT.to_string()
        } else {
            shortcut
        },
        biometric_max_days: row.get::<_, i64>(25)? as u32,
        launch_at_login: row.get::<_, i64>(26)? != 0,
        last_master_password_unlock_at: row.get(27)?,
        travel_mode: row.get::<_, i64>(28)? != 0,
        trash_auto_purge_days: row.get::<_, i64>(29)? as u32,
        ssh_biometric_confirm: row.get::<_, i64>(30)? != 0,
    })
}

impl Storage {
    pub fn default_db_path() -> Result<PathBuf, CoreError> {
        let dir = {
            #[cfg(target_os = "macos")]
            {
                let home = std::env::var_os("HOME")
                    .ok_or_else(|| CoreError::Storage("无法获取用户 HOME 目录".to_string()))?;
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("dev.keysmith.desktop")
            }
            #[cfg(target_os = "windows")]
            {
                let appdata = std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("USERPROFILE")
                            .map(|u| PathBuf::from(u).join("AppData").join("Roaming"))
                    })
                    .ok_or_else(|| CoreError::Storage("无法获取 APPDATA 目录".to_string()))?;
                appdata.join("dev.keysmith.desktop")
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            {
                let base = std::env::var_os("XDG_DATA_HOME")
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|h| PathBuf::from(h).join(".local").join("share"))
                    })
                    .ok_or_else(|| CoreError::Storage("无法获取用户数据目录".to_string()))?;
                base.join("dev.keysmith.desktop")
            }
        };
        std::fs::create_dir_all(&dir)
            .map_err(|e| CoreError::Storage(format!("创建数据目录失败: {e}")))?;
        harden_dir_permissions(&dir);
        Ok(dir.join("keysmith.db"))
    }

    pub fn open_default() -> Result<Self, CoreError> {
        let path = Self::default_db_path()?;
        Self::open(&path)
    }

    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| CoreError::Storage(format!("创建数据库目录失败: {e}")))?;
                harden_dir_permissions(parent);
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| CoreError::Storage(format!("打开 SQLite 数据库失败: {e}")))?;
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        harden_sqlite_sidecars(path);
        let storage = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: Some(path.to_path_buf()),
        };
        storage.migrate()?;
        harden_sqlite_sidecars(path);
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| CoreError::Storage(format!("打开内存数据库失败: {e}")))?;
        let storage = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: None,
        };
        storage.migrate()?;
        Ok(storage)
    }

    pub fn db_dir(&self) -> Option<PathBuf> {
        self.db_path
            .as_ref()
            .and_then(|p| p.parent().map(Path::to_path_buf))
    }

    fn exec_alter_ignore_dup(conn: &Connection, sql: &str) -> Result<(), CoreError> {
        match conn.execute(sql, []) {
            Ok(_) => Ok(()),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("duplicate column name") {
                    Ok(())
                } else {
                    Err(CoreError::Storage(format!("表结构升级失败: {msg}")))
                }
            }
        }
    }

    fn migrate(&self) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                server_url TEXT NOT NULL,
                email TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                kdf_type INTEGER NOT NULL,
                kdf_iterations INTEGER NOT NULL,
                kdf_memory INTEGER,
                kdf_parallelism INTEGER,
                protected_symmetric_key TEXT NOT NULL,
                encrypted_private_key TEXT,
                public_key TEXT,
                access_token TEXT,
                refresh_token TEXT,
                last_sync_at TEXT,
                biometric_enabled INTEGER NOT NULL DEFAULT 0,
                auto_lock_minutes INTEGER NOT NULL DEFAULT 15,
                clipboard_clear_seconds INTEGER NOT NULL DEFAULT 30,
                device_identifier TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                close_to_tray INTEGER NOT NULL DEFAULT 1,
                lock_on_sleep INTEGER NOT NULL DEFAULT 1,
                screen_capture_protected INTEGER NOT NULL DEFAULT 0,
                vibrancy_enabled INTEGER NOT NULL DEFAULT 1,
                favicon_enabled INTEGER NOT NULL DEFAULT 1,
                quick_access_shortcut TEXT NOT NULL DEFAULT 'CommandOrControl+Shift+Space',
                biometric_max_days INTEGER NOT NULL DEFAULT 7,
                launch_at_login INTEGER NOT NULL DEFAULT 0,
                last_master_password_unlock_at TEXT,
                travel_mode INTEGER NOT NULL DEFAULT 0,
                trash_auto_purge_days INTEGER NOT NULL DEFAULT 30,
                ssh_biometric_confirm INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS vaults (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                name_enc TEXT NOT NULL,
                revision_date TEXT NOT NULL,
                dirty_op TEXT,
                is_organization INTEGER NOT NULL DEFAULT 0,
                organization_id TEXT
            );

            CREATE TABLE IF NOT EXISTS organizations (
                id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                name TEXT NOT NULL,
                key_enc TEXT,
                PRIMARY KEY (id, account_id)
            );

            CREATE TABLE IF NOT EXISTS ciphers (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                folder_id TEXT,
                cipher_type INTEGER NOT NULL,
                favorite INTEGER NOT NULL DEFAULT 0,
                name_enc TEXT NOT NULL,
                notes_enc TEXT,
                raw_json TEXT NOT NULL,
                revision_date TEXT NOT NULL,
                deleted_date TEXT,
                dirty_op TEXT
            );

            CREATE TABLE IF NOT EXISTS account_passkeys (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                json_data TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS generator_history (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                value_enc TEXT NOT NULL,
                mode TEXT NOT NULL,
                entropy_bits INTEGER NOT NULL,
                source_enc TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_attachments (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                cipher_id TEXT NOT NULL,
                file_name_enc TEXT NOT NULL,
                data_enc TEXT NOT NULL,
                size INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS favicon_cache (
                host TEXT PRIMARY KEY,
                data_uri TEXT NOT NULL,
                fetched_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sends (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                revision_date TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_snapshots (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                file_name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                item_count INTEGER NOT NULL DEFAULT 0,
                vault_count INTEGER NOT NULL DEFAULT 0,
                payload_enc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_vault_profiles (
                vault_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                target_path TEXT NOT NULL,
                target_bookmark BLOB,
                last_opened_at TEXT NOT NULL,
                last_target_sha256 TEXT,
                pending_push INTEGER NOT NULL DEFAULT 0,
                biometric_enabled INTEGER NOT NULL DEFAULT 0,
                auto_lock_minutes INTEGER,
                clipboard_clear_seconds INTEGER
            );

            CREATE TABLE IF NOT EXISTS two_factor_tokens (
                server_url TEXT NOT NULL,
                email TEXT NOT NULL,
                token TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (server_url, email)
            );

            CREATE TABLE IF NOT EXISTS pin_unlock_records (
                scope_key TEXT PRIMARY KEY,
                require_master_password_on_restart INTEGER NOT NULL DEFAULT 1,
                persistent_envelope_json TEXT,
                vault_encrypted_pin TEXT,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| CoreError::Storage(format!("执行数据库迁移失败: {e}")))?;

        // Idempotent column migrations for existing pre-upgrade DBs
        let account_alters = [
            "ALTER TABLE accounts ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE accounts ADD COLUMN close_to_tray INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE accounts ADD COLUMN lock_on_sleep INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE accounts ADD COLUMN screen_capture_protected INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE accounts ADD COLUMN vibrancy_enabled INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE accounts ADD COLUMN favicon_enabled INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE accounts ADD COLUMN quick_access_shortcut TEXT NOT NULL DEFAULT 'CommandOrControl+Shift+Space'",
            "ALTER TABLE accounts ADD COLUMN biometric_max_days INTEGER NOT NULL DEFAULT 7",
            "ALTER TABLE accounts ADD COLUMN launch_at_login INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE accounts ADD COLUMN last_master_password_unlock_at TEXT",
            "ALTER TABLE accounts ADD COLUMN travel_mode INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE accounts ADD COLUMN trash_auto_purge_days INTEGER NOT NULL DEFAULT 30",
            "ALTER TABLE accounts ADD COLUMN ssh_biometric_confirm INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE vaults ADD COLUMN is_organization INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE vaults ADD COLUMN organization_id TEXT",
        ];
        for sql in account_alters {
            Self::exec_alter_ignore_dup(&conn, sql)?;
        }

        Ok(())
    }

    pub fn load_primary_account(&self) -> Result<Option<StoredAccount>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let active_sql = format!(
            "SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE is_active = 1 LIMIT 1"
        );
        let active = conn
            .query_row(&active_sql, [], map_account_row)
            .optional()
            .map_err(|e| CoreError::Storage(format!("读取活跃账户信息失败: {e}")))?;
        if active.is_some() {
            return Ok(active);
        }
        let fallback_sql = format!("SELECT {ACCOUNT_COLUMNS} FROM accounts LIMIT 1");
        conn.query_row(&fallback_sql, [], map_account_row)
            .optional()
            .map_err(|e| CoreError::Storage(format!("读取账户信息失败: {e}")))
    }

    pub fn load_account_by_id(&self, id: &str) -> Result<Option<StoredAccount>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM accounts WHERE id = ?1");
        conn.query_row(&sql, params![id], map_account_row)
            .optional()
            .map_err(|e| CoreError::Storage(format!("读取指定账户失败: {e}")))
    }

    pub fn list_accounts(&self) -> Result<Vec<StoredAccount>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let sql = format!(
            "SELECT {ACCOUNT_COLUMNS} FROM accounts ORDER BY is_active DESC, email ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], map_account_row)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn set_active_account(&self, account_id: &str) -> Result<StoredAccount, CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        tx.execute("UPDATE accounts SET is_active = 0", [])
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let updated = tx
            .execute(
                "UPDATE accounts SET is_active = 1 WHERE id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        if updated == 0 {
            return Err(CoreError::NotFound("目标账户不存在".to_string()));
        }
        tx.commit()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        drop(conn);
        self.load_account_by_id(account_id)?
            .ok_or_else(|| CoreError::NotFound("目标账户不存在".to_string()))
    }

    pub fn upsert_account(&self, account: &StoredAccount) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(format!("开启账户事务失败: {e}")))?;

        if account.is_active {
            tx.execute(
                "UPDATE accounts SET is_active = 0 WHERE id != ?1",
                params![account.id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        }

        tx.execute(
            r#"
            INSERT INTO accounts (
                id, server_url, email, display_name, kdf_type, kdf_iterations,
                kdf_memory, kdf_parallelism, protected_symmetric_key,
                encrypted_private_key, public_key, access_token, refresh_token,
                last_sync_at, biometric_enabled, auto_lock_minutes,
                clipboard_clear_seconds, device_identifier,
                is_active, close_to_tray, lock_on_sleep, screen_capture_protected,
                vibrancy_enabled, favicon_enabled, quick_access_shortcut,
                biometric_max_days, launch_at_login, last_master_password_unlock_at,
                travel_mode, trash_auto_purge_days, ssh_biometric_confirm
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28,
                ?29, ?30, ?31
            )
            ON CONFLICT(id) DO UPDATE SET
                server_url = excluded.server_url,
                email = excluded.email,
                display_name = excluded.display_name,
                kdf_type = excluded.kdf_type,
                kdf_iterations = excluded.kdf_iterations,
                kdf_memory = excluded.kdf_memory,
                kdf_parallelism = excluded.kdf_parallelism,
                protected_symmetric_key = excluded.protected_symmetric_key,
                encrypted_private_key = excluded.encrypted_private_key,
                public_key = excluded.public_key,
                access_token = excluded.access_token,
                refresh_token = excluded.refresh_token,
                last_sync_at = excluded.last_sync_at,
                biometric_enabled = excluded.biometric_enabled,
                auto_lock_minutes = excluded.auto_lock_minutes,
                clipboard_clear_seconds = excluded.clipboard_clear_seconds,
                device_identifier = excluded.device_identifier,
                is_active = excluded.is_active,
                close_to_tray = excluded.close_to_tray,
                lock_on_sleep = excluded.lock_on_sleep,
                screen_capture_protected = excluded.screen_capture_protected,
                vibrancy_enabled = excluded.vibrancy_enabled,
                favicon_enabled = excluded.favicon_enabled,
                quick_access_shortcut = excluded.quick_access_shortcut,
                biometric_max_days = excluded.biometric_max_days,
                launch_at_login = excluded.launch_at_login,
                last_master_password_unlock_at = excluded.last_master_password_unlock_at,
                travel_mode = excluded.travel_mode,
                trash_auto_purge_days = excluded.trash_auto_purge_days,
                ssh_biometric_confirm = excluded.ssh_biometric_confirm
            "#,
            params![
                account.id,
                account.server_url,
                account.email,
                account.display_name,
                account.kdf_type as i64,
                account.kdf_iterations as i64,
                account.kdf_memory.map(|v| v as i64),
                account.kdf_parallelism.map(|v| v as i64),
                account.protected_symmetric_key,
                account.encrypted_private_key,
                account.public_key,
                account.access_token,
                account.refresh_token,
                account.last_sync_at,
                if account.biometric_enabled { 1 } else { 0 },
                account.auto_lock_minutes as i64,
                account.clipboard_clear_seconds as i64,
                account.device_identifier,
                if account.is_active { 1 } else { 0 },
                if account.close_to_tray { 1 } else { 0 },
                if account.lock_on_sleep { 1 } else { 0 },
                if account.screen_capture_protected { 1 } else { 0 },
                if account.vibrancy_enabled { 1 } else { 0 },
                if account.favicon_enabled { 1 } else { 0 },
                account.quick_access_shortcut,
                account.biometric_max_days as i64,
                if account.launch_at_login { 1 } else { 0 },
                account.last_master_password_unlock_at,
                if account.travel_mode { 1 } else { 0 },
                account.trash_auto_purge_days as i64,
                if account.ssh_biometric_confirm { 1 } else { 0 },
            ],
        )
        .map_err(|e| CoreError::Storage(format!("写入账户信息失败: {e}")))?;

        tx.commit()
            .map_err(|e| CoreError::Storage(format!("提交账户事务失败: {e}")))?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    pub fn clear_account_data(&self, account_id: &str, clear_cache: bool) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        if clear_cache {
            conn.execute(
                "DELETE FROM ciphers WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
            conn.execute(
                "DELETE FROM vaults WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
            conn.execute(
                "DELETE FROM account_passkeys WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
            conn.execute(
                "DELETE FROM generator_history WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
            conn.execute(
                "DELETE FROM local_attachments WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
            conn.execute("DELETE FROM sends WHERE account_id = ?1", params![account_id])
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            conn.execute(
                "DELETE FROM organizations WHERE account_id = ?1",
                params![account_id],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        conn.execute("DELETE FROM accounts WHERE id = ?1", params![account_id])
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let pin_scope = format!("cloud:{account_id}");
        conn.execute(
            "DELETE FROM pin_unlock_records WHERE scope_key = ?1",
            params![pin_scope],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn clear_account_and_data(&self, clear_cache: bool) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        if clear_cache {
            conn.execute_batch(
                "DELETE FROM ciphers; DELETE FROM vaults; DELETE FROM organizations; DELETE FROM account_passkeys; DELETE FROM generator_history; DELETE FROM local_attachments; DELETE FROM sends; DELETE FROM accounts; DELETE FROM pin_unlock_records WHERE scope_key LIKE 'cloud:%';",
            )
            .map_err(|e| CoreError::Storage(format!("清空本地缓存失败: {e}")))?;
        } else {
            conn.execute_batch(
                "DELETE FROM accounts; DELETE FROM pin_unlock_records WHERE scope_key LIKE 'cloud:%';",
            )
            .map_err(|e| CoreError::Storage(format!("清除账户会话失败: {e}")))?;
        }
        Ok(())
    }

    pub fn replace_synced_vaults_clean(
        &self,
        account_id: &str,
        folders: &[FolderDto],
        collections: &[CollectionDto],
    ) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(format!("开启事务失败: {e}")))?;
        tx.execute(
            "DELETE FROM vaults WHERE account_id = ?1 AND dirty_op IS NULL",
            params![account_id],
        )
        .map_err(|e| CoreError::Storage(format!("清理同步文件夹失败: {e}")))?;

        for f in folders {
            let rev = f.revision_date.clone().unwrap_or_default();
            tx.execute(
                r#"
                INSERT INTO vaults (id, account_id, name_enc, revision_date, dirty_op, is_organization, organization_id)
                VALUES (?1, ?2, ?3, ?4, NULL, 0, NULL)
                ON CONFLICT(id) DO UPDATE SET
                    name_enc = excluded.name_enc,
                    revision_date = excluded.revision_date,
                    dirty_op = NULL,
                    is_organization = 0,
                    organization_id = NULL
                WHERE vaults.dirty_op IS NULL
                "#,
                params![f.id, account_id, f.name, rev],
            )
            .map_err(|e| CoreError::Storage(format!("写入文件夹失败: {e}")))?;
        }

        for c in collections {
            tx.execute(
                r#"
                INSERT INTO vaults (id, account_id, name_enc, revision_date, dirty_op, is_organization, organization_id)
                VALUES (?1, ?2, ?3, '', NULL, 1, ?4)
                ON CONFLICT(id) DO UPDATE SET
                    name_enc = excluded.name_enc,
                    is_organization = 1,
                    organization_id = excluded.organization_id,
                    dirty_op = NULL
                "#,
                params![c.id, account_id, c.name, c.organization_id],
            )
            .map_err(|e| CoreError::Storage(format!("写入组织集合失败: {e}")))?;
        }

        tx.commit()
            .map_err(|e| CoreError::Storage(format!("提交事务失败: {e}")))?;
        Ok(())
    }

    pub fn replace_synced_organizations(
        &self,
        account_id: &str,
        orgs: &[OrganizationDto],
    ) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(format!("开启事务失败: {e}")))?;
        tx.execute(
            "DELETE FROM organizations WHERE account_id = ?1",
            params![account_id],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        for org in orgs {
            tx.execute(
                r#"
                INSERT INTO organizations (id, account_id, name, key_enc)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(id, account_id) DO UPDATE SET
                    name = excluded.name,
                    key_enc = excluded.key_enc
                "#,
                params![
                    org.id,
                    account_id,
                    org.name.clone().unwrap_or_default(),
                    org.key
                ],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        }

        tx.commit()
            .map_err(|e| CoreError::Storage(format!("提交事务失败: {e}")))?;
        Ok(())
    }

    pub fn list_organizations(
        &self,
        account_id: &str,
    ) -> Result<Vec<StoredOrganization>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare("SELECT id, account_id, name, key_enc FROM organizations WHERE account_id = ?1")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(StoredOrganization {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    name: row.get(2)?,
                    key_enc: row.get(3)?,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn upsert_vault(&self, v: &StoredVault) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO vaults (id, account_id, name_enc, revision_date, dirty_op, is_organization, organization_id)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                name_enc = excluded.name_enc,
                revision_date = excluded.revision_date,
                dirty_op = excluded.dirty_op,
                is_organization = excluded.is_organization,
                organization_id = excluded.organization_id
            "#,
            params![
                v.id,
                v.account_id,
                v.name_enc,
                v.revision_date,
                v.dirty_op,
                if v.is_organization { 1 } else { 0 },
                v.organization_id
            ],
        )
        .map_err(|e| CoreError::Storage(format!("保存文件夹失败: {e}")))?;
        Ok(())
    }

    pub fn delete_vault_row(&self, id: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute("DELETE FROM vaults WHERE id = ?1", params![id])
            .map_err(|e| CoreError::Storage(format!("删除文件夹失败: {e}")))?;
        Ok(())
    }

    pub fn list_vaults(&self, account_id: &str) -> Result<Vec<StoredVault>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, account_id, name_enc, revision_date, dirty_op, is_organization, organization_id FROM vaults WHERE account_id = ?1",
            )
            .map_err(|e| CoreError::Storage(format!("查询文件夹失败: {e}")))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(StoredVault {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    name_enc: row.get(2)?,
                    revision_date: row.get(3)?,
                    dirty_op: row.get(4)?,
                    is_organization: row.get::<_, i64>(5)? != 0,
                    organization_id: row.get(6)?,
                })
            })
            .map_err(|e| CoreError::Storage(format!("读取文件夹行失败: {e}")))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn replace_synced_ciphers_clean(
        &self,
        account_id: &str,
        ciphers: &[CipherDto],
    ) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(format!("开启事务失败: {e}")))?;
        tx.execute(
            "DELETE FROM ciphers WHERE account_id = ?1 AND dirty_op IS NULL",
            params![account_id],
        )
        .map_err(|e| CoreError::Storage(format!("清理同步条目失败: {e}")))?;

        for c in ciphers {
            let raw_json = serde_json::to_string(c)
                .map_err(|e| CoreError::Storage(format!("序列化 Cipher 失败: {e}")))?;
            let name_enc = c.name.clone().unwrap_or_default();
            let rev = c.revision_date.clone().unwrap_or_default();
            tx.execute(
                r#"
                INSERT INTO ciphers (
                    id, account_id, folder_id, cipher_type, favorite,
                    name_enc, notes_enc, raw_json, revision_date, deleted_date, dirty_op
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
                ON CONFLICT(id) DO UPDATE SET
                    folder_id = excluded.folder_id,
                    cipher_type = excluded.cipher_type,
                    favorite = excluded.favorite,
                    name_enc = excluded.name_enc,
                    notes_enc = excluded.notes_enc,
                    raw_json = excluded.raw_json,
                    revision_date = excluded.revision_date,
                    deleted_date = excluded.deleted_date,
                    dirty_op = NULL
                WHERE ciphers.dirty_op IS NULL
                "#,
                params![
                    c.id,
                    account_id,
                    c.folder_id,
                    c.cipher_type as i64,
                    if c.favorite { 1 } else { 0 },
                    name_enc,
                    c.notes,
                    raw_json,
                    rev,
                    c.deleted_date,
                ],
            )
            .map_err(|e| CoreError::Storage(format!("写入条目密文失败: {e}")))?;
        }
        tx.commit()
            .map_err(|e| CoreError::Storage(format!("提交事务失败: {e}")))?;
        Ok(())
    }

    pub fn upsert_cipher(
        &self,
        account_id: &str,
        c: &CipherDto,
        dirty_op: Option<&str>,
    ) -> Result<(), CoreError> {
        let raw_json = serde_json::to_string(c)
            .map_err(|e| CoreError::Storage(format!("序列化 Cipher 失败: {e}")))?;
        let name_enc = c.name.clone().unwrap_or_default();
        let rev = c.revision_date.clone().unwrap_or_default();

        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO ciphers (
                id, account_id, folder_id, cipher_type, favorite,
                name_enc, notes_enc, raw_json, revision_date, deleted_date, dirty_op
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(id) DO UPDATE SET
                folder_id = excluded.folder_id,
                cipher_type = excluded.cipher_type,
                favorite = excluded.favorite,
                name_enc = excluded.name_enc,
                notes_enc = excluded.notes_enc,
                raw_json = excluded.raw_json,
                revision_date = excluded.revision_date,
                deleted_date = excluded.deleted_date,
                dirty_op = excluded.dirty_op
            "#,
            params![
                c.id,
                account_id,
                c.folder_id,
                c.cipher_type as i64,
                if c.favorite { 1 } else { 0 },
                name_enc,
                c.notes,
                raw_json,
                rev,
                c.deleted_date,
                dirty_op,
            ],
        )
        .map_err(|e| CoreError::Storage(format!("保存条目密文失败: {e}")))?;
        Ok(())
    }

    pub fn delete_cipher_row(&self, id: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute("DELETE FROM ciphers WHERE id = ?1", params![id])
            .map_err(|e| CoreError::Storage(format!("删除条目缓存失败: {e}")))?;
        Ok(())
    }

    pub fn list_ciphers(&self, account_id: &str) -> Result<Vec<StoredCipher>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, account_id, folder_id, cipher_type, favorite,
                       name_enc, notes_enc, raw_json, revision_date, deleted_date, dirty_op
                FROM ciphers
                WHERE account_id = ?1
                "#,
            )
            .map_err(|e| CoreError::Storage(format!("查询条目密文失败: {e}")))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(StoredCipher {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    folder_id: row.get(2)?,
                    cipher_type: row.get::<_, i64>(3)? as u8,
                    favorite: row.get::<_, i64>(4)? != 0,
                    name_enc: row.get(5)?,
                    notes_enc: row.get(6)?,
                    raw_json: row.get(7)?,
                    revision_date: row.get(8)?,
                    deleted_date: row.get(9)?,
                    dirty_op: row.get(10)?,
                })
            })
            .map_err(|e| CoreError::Storage(format!("读取条目密文行失败: {e}")))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn count_pending_dirty(&self, account_id: &str) -> Result<usize, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let c_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM ciphers WHERE account_id = ?1 AND dirty_op IS NOT NULL",
                params![account_id],
                |r| r.get(0),
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let v_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM vaults WHERE account_id = ?1 AND dirty_op IS NOT NULL",
                params![account_id],
                |r| r.get(0),
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok((c_cnt + v_cnt) as usize)
    }

    // --- Generator History (encrypted) ---

    pub fn insert_generator_history(
        &self,
        entry: &StoredGeneratorHistory,
    ) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        tx.execute(
            r#"
            INSERT INTO generator_history (id, account_id, value_enc, mode, entropy_bits, source_enc, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                entry.id,
                entry.account_id,
                entry.value_enc,
                entry.mode,
                entry.entropy_bits as i64,
                entry.source_enc,
                entry.created_at,
            ],
        )
        .map_err(|e| CoreError::Storage(format!("写入生成器历史失败: {e}")))?;

        // Keep newest 50 entries per account
        tx.execute(
            r#"
            DELETE FROM generator_history
            WHERE account_id = ?1 AND id NOT IN (
                SELECT id FROM generator_history
                WHERE account_id = ?1
                ORDER BY created_at DESC, rowid DESC
                LIMIT 50
            )
            "#,
            params![entry.account_id],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        tx.commit()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_generator_history(
        &self,
        account_id: &str,
    ) -> Result<Vec<StoredGeneratorHistory>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, account_id, value_enc, mode, entropy_bits, source_enc, created_at
                FROM generator_history
                WHERE account_id = ?1
                ORDER BY created_at DESC, rowid DESC
                LIMIT 50
                "#,
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(StoredGeneratorHistory {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    value_enc: row.get(2)?,
                    mode: row.get(3)?,
                    entropy_bits: row.get::<_, i64>(4)? as u32,
                    source_enc: row.get(5)?,
                    created_at: row.get(6)?,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn clear_generator_history(&self, account_id: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "DELETE FROM generator_history WHERE account_id = ?1",
            params![account_id],
        )
        .map_err(|e| CoreError::Storage(format!("清空生成器历史失败: {e}")))?;
        Ok(())
    }

    // --- Local Encrypted Attachments ---

    pub fn upsert_local_attachment(&self, att: &StoredLocalAttachment) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO local_attachments (id, account_id, cipher_id, file_name_enc, data_enc, size, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                file_name_enc = excluded.file_name_enc,
                data_enc = excluded.data_enc,
                size = excluded.size
            "#,
            params![
                att.id,
                att.account_id,
                att.cipher_id,
                att.file_name_enc,
                att.data_enc,
                att.size as i64,
                att.created_at,
            ],
        )
        .map_err(|e| CoreError::Storage(format!("保存本地加密附件失败: {e}")))?;
        Ok(())
    }

    pub fn get_local_attachment(
        &self,
        account_id: &str,
        attachment_id: &str,
    ) -> Result<Option<StoredLocalAttachment>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.query_row(
            r#"
            SELECT id, account_id, cipher_id, file_name_enc, data_enc, size, created_at
            FROM local_attachments
            WHERE account_id = ?1 AND id = ?2
            "#,
            params![account_id, attachment_id],
            |row| {
                Ok(StoredLocalAttachment {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    cipher_id: row.get(2)?,
                    file_name_enc: row.get(3)?,
                    data_enc: row.get(4)?,
                    size: row.get::<_, i64>(5)? as u64,
                    created_at: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| CoreError::Storage(e.to_string()))
    }

    pub fn delete_local_attachment(&self, account_id: &str, attachment_id: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "DELETE FROM local_attachments WHERE account_id = ?1 AND id = ?2",
            params![account_id, attachment_id],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    // --- Vaultwarden Sends Cache ---

    pub fn replace_synced_sends(&self, account_id: &str, sends: &[SendDto]) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(format!("开启事务失败: {e}")))?;
        tx.execute("DELETE FROM sends WHERE account_id = ?1", params![account_id])
            .map_err(|e| CoreError::Storage(format!("清理 Send 缓存失败: {e}")))?;

        for s in sends {
            let raw_json = serde_json::to_string(s)
                .map_err(|e| CoreError::Storage(format!("序列化 Send 失败: {e}")))?;
            let rev = s.revision_date.clone().unwrap_or_default();
            tx.execute(
                r#"
                INSERT INTO sends (id, account_id, raw_json, revision_date)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(id) DO UPDATE SET
                    raw_json = excluded.raw_json,
                    revision_date = excluded.revision_date
                "#,
                params![s.id, account_id, raw_json, rev],
            )
            .map_err(|e| CoreError::Storage(format!("写入 Send 缓存失败: {e}")))?;
        }
        tx.commit()
            .map_err(|e| CoreError::Storage(format!("提交事务失败: {e}")))?;
        Ok(())
    }

    pub fn upsert_send(&self, account_id: &str, s: &SendDto) -> Result<(), CoreError> {
        let raw_json = serde_json::to_string(s)
            .map_err(|e| CoreError::Storage(format!("序列化 Send 失败: {e}")))?;
        let rev = s.revision_date.clone().unwrap_or_default();
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO sends (id, account_id, raw_json, revision_date)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(id) DO UPDATE SET
                raw_json = excluded.raw_json,
                revision_date = excluded.revision_date
            "#,
            params![s.id, account_id, raw_json, rev],
        )
        .map_err(|e| CoreError::Storage(format!("保存 Send 缓存失败: {e}")))?;
        Ok(())
    }

    pub fn delete_send_row(&self, id: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute("DELETE FROM sends WHERE id = ?1", params![id])
            .map_err(|e| CoreError::Storage(format!("删除 Send 缓存失败: {e}")))?;
        Ok(())
    }

    pub fn list_sends(&self, account_id: &str) -> Result<Vec<StoredSend>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare("SELECT id, account_id, raw_json, revision_date FROM sends WHERE account_id = ?1 ORDER BY revision_date DESC")
            .map_err(|e| CoreError::Storage(format!("查询 Send 缓存失败: {e}")))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(StoredSend {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    raw_json: row.get(2)?,
                    revision_date: row.get(3)?,
                })
            })
            .map_err(|e| CoreError::Storage(format!("读取 Send 行失败: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    // --- Favicon Cache ---

    pub fn get_favicon_cache(&self, host: &str) -> Result<Option<(String, String)>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.query_row(
            "SELECT data_uri, fetched_at FROM favicon_cache WHERE host = ?1",
            params![host],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| CoreError::Storage(e.to_string()))
    }

    pub fn upsert_favicon_cache(
        &self,
        host: &str,
        data_uri: &str,
        fetched_at: &str,
    ) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO favicon_cache (host, data_uri, fetched_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(host) DO UPDATE SET
                data_uri = excluded.data_uri,
                fetched_at = excluded.fetched_at
            "#,
            params![host, data_uri, fetched_at],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    // --- App Settings & WAL Maintenance ---

    pub fn get_all_app_settings(&self) -> Result<HashMap<String, String>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare("SELECT key, value FROM app_settings")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut out = HashMap::new();
        for r in rows {
            let (k, v) = r.map_err(|e| CoreError::Storage(e.to_string()))?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn set_app_setting(&self, key: &str, value: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO app_settings (key, value)
            VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value
            "#,
            params![key, value],
        )
        .map_err(|e| CoreError::Storage(format!("保存应用设置失败: {e}")))?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    pub fn delete_app_setting(&self, key: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute("DELETE FROM app_settings WHERE key = ?1", params![key])
            .map_err(|e| CoreError::Storage(format!("删除应用设置失败: {e}")))?;
        Ok(())
    }

    pub fn get_or_create_device_identifier(&self) -> Result<String, CoreError> {
        let existing_setting = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
            let from_settings: Option<String> = conn
                .query_row(
                    "SELECT value FROM app_settings WHERE key = 'device_identifier'",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            if let Some(id) = from_settings.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                return Ok(id);
            }
            let from_accounts: Option<String> = conn
                .query_row(
                    "SELECT device_identifier FROM accounts WHERE TRIM(device_identifier) != '' ORDER BY is_active DESC, rowid DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            from_accounts.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        };
        let device_id = existing_setting.unwrap_or_else(new_device_identifier);
        self.set_app_setting("device_identifier", &device_id)?;
        Ok(device_id)
    }

    fn normalize_two_factor_key(server_url: &str, email: &str) -> (String, String) {
        let url = server_url.trim().trim_end_matches('/').to_ascii_lowercase();
        let mail = email.trim().to_ascii_lowercase();
        (url, mail)
    }

    pub fn get_two_factor_token(
        &self,
        server_url: &str,
        email: &str,
    ) -> Result<Option<String>, CoreError> {
        let (norm_url, norm_email) = Self::normalize_two_factor_key(server_url, email);
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let token: Option<String> = conn
            .query_row(
                "SELECT token FROM two_factor_tokens WHERE server_url = ?1 AND email = ?2",
                params![norm_url, norm_email],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(token.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
    }

    pub fn has_two_factor_token(
        &self,
        server_url: &str,
        email: &str,
    ) -> Result<bool, CoreError> {
        Ok(self.get_two_factor_token(server_url, email)?.is_some())
    }

    pub fn upsert_two_factor_token(
        &self,
        server_url: &str,
        email: &str,
        token: &str,
    ) -> Result<(), CoreError> {
        let trimmed_tok = token.trim();
        if trimmed_tok.is_empty() {
            return Ok(());
        }
        let (norm_url, norm_email) = Self::normalize_two_factor_key(server_url, email);
        let now = chrono::Utc::now().to_rfc3339();
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO two_factor_tokens (server_url, email, token, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(server_url, email) DO UPDATE SET
                token = excluded.token,
                updated_at = excluded.updated_at
            "#,
            params![norm_url, norm_email, trimmed_tok, now],
        )
        .map_err(|e| CoreError::Storage(format!("保存设备 2FA 令牌失败: {e}")))?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    pub fn delete_two_factor_token(
        &self,
        server_url: &str,
        email: &str,
    ) -> Result<(), CoreError> {
        let (norm_url, norm_email) = Self::normalize_two_factor_key(server_url, email);
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "DELETE FROM two_factor_tokens WHERE server_url = ?1 AND email = ?2",
            params![norm_url, norm_email],
        )
        .map_err(|e| CoreError::Storage(format!("删除设备 2FA 令牌失败: {e}")))?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    // --- Local Encrypted Snapshots ---

    pub fn insert_snapshot(
        &self,
        snap: &StoredSnapshot,
        keep_count: usize,
    ) -> Result<(), CoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        tx.execute(
            r#"
            INSERT INTO local_snapshots (id, account_id, file_name, created_at, item_count, vault_count, payload_enc)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                snap.id,
                snap.account_id,
                snap.file_name,
                snap.created_at,
                snap.item_count as i64,
                snap.vault_count as i64,
                snap.payload_enc,
            ],
        )
        .map_err(|e| CoreError::Storage(format!("写入本地加密快照失败: {e}")))?;

        let keep = keep_count.max(1) as i64;
        tx.execute(
            r#"
            DELETE FROM local_snapshots
            WHERE account_id = ?1 AND id NOT IN (
                SELECT id FROM local_snapshots
                WHERE account_id = ?1
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?2
            )
            "#,
            params![snap.account_id, keep],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        tx.commit()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        drop(conn);

        if let Some(dir) = self.db_dir() {
            let snap_dir = dir.join("snapshots");
            if std::fs::create_dir_all(&snap_dir).is_ok() {
                harden_dir_permissions(&snap_dir);
                let snap_path = snap_dir.join(&snap.file_name);
                let _ = std::fs::write(&snap_path, snap.payload_enc.as_bytes());
                harden_file_permissions(&snap_path);
                // Prune older snapshot files on disk matching active DB rows
                if let Ok(active) = self.list_snapshots(&snap.account_id) {
                    let active_names: std::collections::HashSet<&str> =
                        active.iter().map(|s| s.file_name.as_str()).collect();
                    if let Ok(entries) = std::fs::read_dir(&snap_dir) {
                        for entry in entries.flatten() {
                            if let Some(fname) = entry.file_name().to_str() {
                                if fname.starts_with(&format!("snapshot-{}-", &snap.account_id[..snap.account_id.len().min(8)]))
                                    && !active_names.contains(fname)
                                {
                                    let _ = std::fs::remove_file(entry.path());
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn list_snapshots(&self, account_id: &str) -> Result<Vec<StoredSnapshot>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, account_id, file_name, created_at, item_count, vault_count, payload_enc
                FROM local_snapshots
                WHERE account_id = ?1
                ORDER BY created_at DESC, rowid DESC
                "#,
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(StoredSnapshot {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    file_name: row.get(2)?,
                    created_at: row.get(3)?,
                    item_count: row.get::<_, i64>(4)? as usize,
                    vault_count: row.get::<_, i64>(5)? as usize,
                    payload_enc: row.get(6)?,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn get_snapshot(
        &self,
        account_id: &str,
        snapshot_id: &str,
    ) -> Result<Option<StoredSnapshot>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.query_row(
            r#"
            SELECT id, account_id, file_name, created_at, item_count, vault_count, payload_enc
            FROM local_snapshots
            WHERE account_id = ?1 AND id = ?2
            "#,
            params![account_id, snapshot_id],
            |row| {
                Ok(StoredSnapshot {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    file_name: row.get(2)?,
                    created_at: row.get(3)?,
                    item_count: row.get::<_, i64>(4)? as usize,
                    vault_count: row.get::<_, i64>(5)? as usize,
                    payload_enc: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(|e| CoreError::Storage(e.to_string()))
    }

    pub fn delete_snapshot(&self, account_id: &str, snapshot_id: &str) -> Result<(), CoreError> {
        let existing = self.get_snapshot(account_id, snapshot_id)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "DELETE FROM local_snapshots WHERE account_id = ?1 AND id = ?2",
            params![account_id, snapshot_id],
        )
        .map_err(|e| CoreError::Storage(format!("删除快照失败: {e}")))?;
        drop(conn);

        if let (Some(snap), Some(dir)) = (existing, self.db_dir()) {
            let _ = std::fs::remove_file(dir.join("snapshots").join(&snap.file_name));
        }
        Ok(())
    }

    // --- Local Vault Profiles (§2.4) ---

    /// Insert or update a local vault profile in `local_vault_profiles`.
    pub fn upsert_local_vault_profile(&self, profile: &LocalVaultProfile) -> Result<(), CoreError> {
        let bookmark_blob = match profile.target_bookmark_base64.as_deref() {
            Some(b64) => Some(BASE64.decode(b64).map_err(|e| {
                CoreError::Validation(format!("本地库书签 Base64 解码失败: {e}"))
            })?),
            None => None,
        };

        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO local_vault_profiles (
                vault_id, display_name, target_path, target_bookmark,
                last_opened_at, last_target_sha256, pending_push,
                biometric_enabled, auto_lock_minutes, clipboard_clear_seconds
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(vault_id) DO UPDATE SET
                display_name = excluded.display_name,
                target_path = excluded.target_path,
                target_bookmark = excluded.target_bookmark,
                last_opened_at = excluded.last_opened_at,
                last_target_sha256 = excluded.last_target_sha256,
                pending_push = excluded.pending_push,
                biometric_enabled = excluded.biometric_enabled,
                auto_lock_minutes = excluded.auto_lock_minutes,
                clipboard_clear_seconds = excluded.clipboard_clear_seconds
            "#,
            params![
                profile.vault_id,
                profile.display_name,
                profile.target_path,
                bookmark_blob,
                profile.last_opened_at,
                profile.last_target_sha256,
                if profile.pending_push { 1i64 } else { 0i64 },
                if profile.biometric_enabled { 1i64 } else { 0i64 },
                profile.auto_lock_minutes.map(|v| v as i64),
                profile.clipboard_clear_seconds.map(|v| v as i64),
            ],
        )
        .map_err(|e| CoreError::Storage(format!("写入本地库配置失败: {e}")))?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    /// List all local vault profiles ordered by most recently opened first.
    pub fn list_local_vault_profiles(&self) -> Result<Vec<LocalVaultProfile>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT
                    vault_id, display_name, target_path, target_bookmark,
                    last_opened_at, last_target_sha256, pending_push,
                    biometric_enabled, auto_lock_minutes, clipboard_clear_seconds
                FROM local_vault_profiles
                ORDER BY last_opened_at DESC, vault_id ASC
                "#,
            )
            .map_err(|e| CoreError::Storage(format!("查询本地库列表失败: {e}")))?;
        let rows = stmt
            .query_map([], map_local_vault_profile_row)
            .map_err(|e| CoreError::Storage(format!("读取本地库列表失败: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Fetch a single local vault profile by `vault_id`.
    pub fn get_local_vault_profile(
        &self,
        vault_id: &str,
    ) -> Result<Option<LocalVaultProfile>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.query_row(
            r#"
            SELECT
                vault_id, display_name, target_path, target_bookmark,
                last_opened_at, last_target_sha256, pending_push,
                biometric_enabled, auto_lock_minutes, clipboard_clear_seconds
            FROM local_vault_profiles
            WHERE vault_id = ?1
            "#,
            params![vault_id],
            map_local_vault_profile_row,
        )
        .optional()
        .map_err(|e| CoreError::Storage(format!("读取本地库配置失败: {e}")))
    }

    /// Remove a local vault profile entry from SQLite (idempotent).
    pub fn delete_local_vault_profile(&self, vault_id: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "DELETE FROM local_vault_profiles WHERE vault_id = ?1",
            params![vault_id],
        )
        .map_err(|e| CoreError::Storage(format!("删除本地库配置失败: {e}")))?;
        let pin_scope = format!("local:{}", vault_id.trim().to_ascii_lowercase());
        conn.execute(
            "DELETE FROM pin_unlock_records WHERE scope_key = ?1",
            params![pin_scope],
        )
        .map_err(|e| CoreError::Storage(format!("删除本地库 PIN 配置失败: {e}")))?;
        Ok(())
    }

    pub fn get_pin_unlock_record(
        &self,
        scope_key: &str,
    ) -> Result<Option<StoredPinUnlockRecord>, CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.query_row(
            r#"
            SELECT scope_key, require_master_password_on_restart, persistent_envelope_json,
                   vault_encrypted_pin, failed_attempts, updated_at
            FROM pin_unlock_records
            WHERE scope_key = ?1
            "#,
            params![scope_key],
            |row| {
                Ok(StoredPinUnlockRecord {
                    scope_key: row.get(0)?,
                    require_master_password_on_restart: row.get::<_, i64>(1)? != 0,
                    persistent_envelope_json: row.get(2)?,
                    vault_encrypted_pin: row.get(3)?,
                    failed_attempts: row.get::<_, i64>(4)?.clamp(0, 255) as u8,
                    updated_at: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(|e| CoreError::Storage(format!("读取 PIN 解锁记录失败: {e}")))
    }

    pub fn upsert_pin_unlock_record(&self, record: &StoredPinUnlockRecord) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            r#"
            INSERT INTO pin_unlock_records (
                scope_key, require_master_password_on_restart, persistent_envelope_json,
                vault_encrypted_pin, failed_attempts, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(scope_key) DO UPDATE SET
                require_master_password_on_restart = excluded.require_master_password_on_restart,
                persistent_envelope_json = excluded.persistent_envelope_json,
                vault_encrypted_pin = excluded.vault_encrypted_pin,
                failed_attempts = excluded.failed_attempts,
                updated_at = excluded.updated_at
            "#,
            params![
                record.scope_key,
                if record.require_master_password_on_restart { 1i64 } else { 0i64 },
                record.persistent_envelope_json,
                record.vault_encrypted_pin,
                record.failed_attempts as i64,
                record.updated_at,
            ],
        )
        .map_err(|e| CoreError::Storage(format!("保存 PIN 解锁记录失败: {e}")))?;
        Ok(())
    }

    pub fn set_pin_failed_attempts(&self, scope_key: &str, failed_attempts: u8) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "UPDATE pin_unlock_records SET failed_attempts = ?2 WHERE scope_key = ?1",
            params![scope_key, failed_attempts as i64],
        )
        .map_err(|e| CoreError::Storage(format!("更新 PIN 失败次数失败: {e}")))?;
        Ok(())
    }

    pub fn delete_pin_unlock_record(&self, scope_key: &str) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute(
            "DELETE FROM pin_unlock_records WHERE scope_key = ?1",
            params![scope_key],
        )
        .map_err(|e| CoreError::Storage(format!("删除 PIN 解锁记录失败: {e}")))?;
        Ok(())
    }

    /// Update sync state (`last_target_sha256` and `pending_push`) for a local vault profile.
    /// When `last_target_sha256` is `None`, the previously recorded hash is preserved.
    pub fn update_local_vault_sync_state(
        &self,
        vault_id: &str,
        last_target_sha256: Option<&str>,
        pending_push: bool,
    ) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        let updated = conn
            .execute(
                r#"
                UPDATE local_vault_profiles
                SET
                    last_target_sha256 = COALESCE(?2, last_target_sha256),
                    pending_push = ?3
                WHERE vault_id = ?1
                "#,
                params![
                    vault_id,
                    last_target_sha256,
                    if pending_push { 1i64 } else { 0i64 },
                ],
            )
            .map_err(|e| CoreError::Storage(format!("更新本地库同步状态失败: {e}")))?;
        if updated == 0 {
            return Err(CoreError::NotFound(format!(
                "本地库配置不存在: {vault_id}"
            )));
        }
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok(())
    }

    pub fn wal_checkpoint(&self) -> Result<(), CoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CoreError::Storage("数据库锁已损坏".to_string()))?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(|e| CoreError::Storage(format!("同步数据库日志失败: {e}")))?;
        if let Some(ref p) = self.db_path {
            harden_sqlite_sidecars(p);
        }
        Ok(())
    }
}

fn map_local_vault_profile_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LocalVaultProfile> {
    let bookmark_blob: Option<Vec<u8>> = row.get(3)?;
    Ok(LocalVaultProfile {
        vault_id: row.get(0)?,
        display_name: row.get(1)?,
        target_path: row.get(2)?,
        target_bookmark_base64: bookmark_blob.map(|bytes| BASE64.encode(bytes)),
        last_opened_at: row.get(4)?,
        last_target_sha256: row.get(5)?,
        pending_push: row.get::<_, i64>(6)? != 0,
        biometric_enabled: row.get::<_, i64>(7)? != 0,
        auto_lock_minutes: row.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u32),
        clipboard_clear_seconds: row.get::<_, Option<i64>>(9)?.map(|v| v.max(0) as u64),
    })
}

pub fn new_device_identifier() -> String {
    Uuid::new_v4().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile(vault_id: &str, last_opened_at: &str) -> LocalVaultProfile {
        LocalVaultProfile {
            vault_id: vault_id.to_string(),
            display_name: format!("Vault {vault_id}"),
            target_path: format!("/tmp/{vault_id}.keysmith"),
            target_bookmark_base64: Some(BASE64.encode(b"bookmark-bytes")),
            last_opened_at: last_opened_at.to_string(),
            last_target_sha256: Some("a".repeat(64)),
            pending_push: false,
            biometric_enabled: true,
            auto_lock_minutes: Some(10),
            clipboard_clear_seconds: Some(45),
        }
    }

    #[test]
    fn local_vault_profiles_crud_and_sync_state() {
        let storage = Storage::open_in_memory().unwrap();

        assert!(storage.list_local_vault_profiles().unwrap().is_empty());
        assert!(storage
            .get_local_vault_profile("missing")
            .unwrap()
            .is_none());

        let p1 = sample_profile("7f3c2d8a4e114b908c5f22a1b4c8d9e0", "2026-11-29T10:00:00.000Z");
        let mut p2 = sample_profile("11111111222233334444555566667777", "2026-11-29T12:00:00.000Z");
        p2.target_bookmark_base64 = None;
        p2.auto_lock_minutes = None;
        p2.clipboard_clear_seconds = None;

        storage.upsert_local_vault_profile(&p1).unwrap();
        storage.upsert_local_vault_profile(&p2).unwrap();

        let fetched = storage
            .get_local_vault_profile(&p1.vault_id)
            .unwrap()
            .expect("profile should exist");
        assert_eq!(fetched, p1);

        // Listed newest-opened first
        let list = storage.list_local_vault_profiles().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].vault_id, p2.vault_id);
        assert_eq!(list[1].vault_id, p1.vault_id);

        // Upsert updates existing row
        let mut p1_updated = p1.clone();
        p1_updated.display_name = "Renamed Vault".to_string();
        p1_updated.last_opened_at = "2026-11-29T13:00:00.000Z".to_string();
        storage.upsert_local_vault_profile(&p1_updated).unwrap();
        let list = storage.list_local_vault_profiles().unwrap();
        assert_eq!(list[0].vault_id, p1.vault_id);
        assert_eq!(list[0].display_name, "Renamed Vault");

        // update_local_vault_sync_state with None preserves last_target_sha256
        storage
            .update_local_vault_sync_state(&p1.vault_id, None, true)
            .unwrap();
        let after_pending = storage
            .get_local_vault_profile(&p1.vault_id)
            .unwrap()
            .unwrap();
        assert!(after_pending.pending_push);
        assert_eq!(after_pending.last_target_sha256, p1.last_target_sha256);

        // update_local_vault_sync_state with Some updates hash and clears pending_push
        let new_hash = "b".repeat(64);
        storage
            .update_local_vault_sync_state(&p1.vault_id, Some(&new_hash), false)
            .unwrap();
        let after_sync = storage
            .get_local_vault_profile(&p1.vault_id)
            .unwrap()
            .unwrap();
        assert!(!after_sync.pending_push);
        assert_eq!(after_sync.last_target_sha256.as_deref(), Some(new_hash.as_str()));

        // Missing profile returns NotFound
        assert!(matches!(
            storage.update_local_vault_sync_state("unknown-id", None, true),
            Err(CoreError::NotFound(_))
        ));

        // Delete is idempotent
        storage.delete_local_vault_profile(&p1.vault_id).unwrap();
        assert!(storage
            .get_local_vault_profile(&p1.vault_id)
            .unwrap()
            .is_none());
        storage.delete_local_vault_profile(&p1.vault_id).unwrap();
    }

    #[test]
    fn migration_on_existing_cloud_db_adds_local_vault_profiles_without_data_loss() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "keysmith-storage-mig-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("legacy.db");

        // Simulate a pre-upgrade DB containing Cloud tables & rows, without local_vault_profiles
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE accounts (
                    id TEXT PRIMARY KEY,
                    server_url TEXT NOT NULL,
                    email TEXT NOT NULL,
                    display_name TEXT NOT NULL DEFAULT '',
                    kdf_type INTEGER NOT NULL,
                    kdf_iterations INTEGER NOT NULL,
                    kdf_memory INTEGER,
                    kdf_parallelism INTEGER,
                    protected_symmetric_key TEXT NOT NULL,
                    encrypted_private_key TEXT,
                    public_key TEXT,
                    access_token TEXT,
                    refresh_token TEXT,
                    last_sync_at TEXT,
                    biometric_enabled INTEGER NOT NULL DEFAULT 0,
                    auto_lock_minutes INTEGER NOT NULL DEFAULT 15,
                    clipboard_clear_seconds INTEGER NOT NULL DEFAULT 30,
                    device_identifier TEXT NOT NULL
                );
                INSERT INTO accounts (
                    id, server_url, email, display_name, kdf_type, kdf_iterations,
                    protected_symmetric_key, device_identifier
                ) VALUES (
                    'cloud-acc-1', 'https://vault.example.com', 'alice@example.com',
                    'Alice', 0, 600000, 'enc-key', 'dev-1'
                );
                CREATE TABLE vaults (
                    id TEXT PRIMARY KEY,
                    account_id TEXT NOT NULL,
                    name_enc TEXT NOT NULL,
                    revision_date TEXT NOT NULL,
                    dirty_op TEXT
                );
                "#,
            )
            .unwrap();
        }

        let storage = Storage::open(&db_path).unwrap();

        // Cloud account remains intact
        let acct = storage
            .load_account_by_id("cloud-acc-1")
            .unwrap()
            .expect("existing cloud account must survive migration");
        assert_eq!(acct.email, "alice@example.com");

        // local_vault_profiles is now available
        let profile = sample_profile("aabbccddeeff00112233445566778899", "2026-11-29T12:00:00.000Z");
        storage.upsert_local_vault_profile(&profile).unwrap();
        assert_eq!(
            storage.get_local_vault_profile(&profile.vault_id).unwrap(),
            Some(profile)
        );

        drop(storage);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
