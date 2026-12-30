use alloc::{borrow::Cow, string::String};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request<'a> {
    pub id: Option<u64>,
    #[serde(borrow)]
    pub command: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub pin: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub new_pin: Option<Cow<'a, str>>,
    pub object_id: Option<i64>,
    #[serde(borrow)]
    pub label: Option<Cow<'a, str>>,
    #[serde(borrow)]
    pub app: Option<Cow<'a, str>>,
    pub private: Option<bool>,
    pub size: Option<f64>,
    /// `ota_begin` only: how long the image is, when it comes packed.
    pub whole: Option<f64>,
    #[serde(borrow)]
    pub data: Option<Cow<'a, str>>,
    pub offset: Option<i64>,
    pub rev: Option<u32>,
    pub time: Option<u64>,
    /// `status` only: include the radio log (`radioLog`). It is up to 1.5 KB
    /// and the app asks for `status` every few seconds, which over Bluetooth
    /// is slow; only diagnostics need it.
    pub log: Option<bool>,
    /// `read`: only looking (the app showing a list), not a use; the usage
    /// log does not count it.
    pub peek: Option<bool>,
}

impl<'a> Request<'a> {
    pub fn decode(line: &'a [u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(line)
    }

    pub fn command(&self) -> Option<Command> {
        self.command.as_deref().and_then(Command::parse)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultReply<T> {
    pub id: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    pub result: Option<T>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PasskeyReply<T> {
    pub id: i64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<T>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Status,
    InitStorage,
    SetupPin,
    Unlock,
    Lock,
    /// Nobody is at this computer anymore: locks when no other one uses it.
    Leave,
    ChangePin,
    /// Sets or removes the second passphrase, that has the board erase itself.
    WipeCode,
    List,
    Random,
    ChipKeyTest,
    Create,
    Read,
    Delete,
    Rename,
    /// The key for a file that somebody sends to this board.
    SendKey,
    SshList,
    SshGenerate,
    SshSign,
    RsaList,
    RsaImport,
    RsaGenerate,
    RsaSign,
    RsaExport,
    KeySetCert,
    KeySetSsh,
    DangerConfirm,
    PassphraseMode,
    ConfirmMode,
    HardenCheck,
    ChipKeyBurn,
    SecureBootBegin,
    SecureBootWrite,
    SecureBootEnd,
    SecureBootAbort,
    /// Erases everything on the board, for its next owner.
    FactoryReset,
    BackupExport,
    BackupImportBegin,
    BackupImportWrite,
    BackupImportEnd,
    PasskeyStatus,
    PasskeyList,
    PasskeyDelete,
    PasskeySetTouch,
    PasskeySetPin,
    PasskeyChangePin,
    PasskeyReset,
    PasskeyWink,
    PasskeyExport,
    PasskeyImport,
    PasskeyRename,
    /// Makes a passkey or signs in with one, for a website in the browser.
    PasskeyUse,
    RadioGet,
    RadioSet,
    RadioPair,
    RadioUnpair,
    RadioDevConfirm,
    RadioLoop,
    LedGet,
    LedSet,
    OtaBegin,
    OtaWrite,
    OtaAbort,
    OtaEnd,
    Recovery,
    Download,
    Restart,
    SetTime,
    SlotList,
    SlotWrite,
    SlotDelete,
    SlotExport,
    SlotImport,
    PwRead,
    PwWriteBegin,
    PwWrite,
    PwWriteEnd,
    /// Asks whoever is at a board with a screen whether something may happen
    /// on the computer.
    Ask,
    /// What vaults the computer has, answered with what somebody at a board
    /// with a screen wants with them.
    RemoteState,
    /// Files on the memory card of a board with a screen; `label` says what to
    /// do with them.
    Card,
    /// How a board with a screen reaches computers and servers that are not on
    /// its network; `label` says whether to tell or to change it.
    Tailnet,
}

impl Command {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "status" => Self::Status,
            "init_storage" => Self::InitStorage,
            "setup_pin" => Self::SetupPin,
            "unlock" => Self::Unlock,
            "lock" => Self::Lock,
            "leave" => Self::Leave,
            "change_pin" => Self::ChangePin,
            "wipe_code" => Self::WipeCode,
            "list" => Self::List,
            "random" => Self::Random,
            "chipkey_test" => Self::ChipKeyTest,
            "create" => Self::Create,
            "read" => Self::Read,
            "delete" => Self::Delete,
            "rename" => Self::Rename,
            "send_key" => Self::SendKey,
            "ssh_list" => Self::SshList,
            "ssh_generate" => Self::SshGenerate,
            "ssh_sign" => Self::SshSign,
            "rsa_list" => Self::RsaList,
            "rsa_import" => Self::RsaImport,
            "rsa_generate" => Self::RsaGenerate,
            "rsa_sign" => Self::RsaSign,
            "rsa_export" => Self::RsaExport,
            "key_set_cert" => Self::KeySetCert,
            "key_set_ssh" => Self::KeySetSsh,
            "danger_confirm" => Self::DangerConfirm,
            "passphrase_mode" => Self::PassphraseMode,
            "confirm_mode" => Self::ConfirmMode,
            "harden_check" => Self::HardenCheck,
            "chip_key_burn" => Self::ChipKeyBurn,
            "secure_boot_begin" => Self::SecureBootBegin,
            "secure_boot_write" => Self::SecureBootWrite,
            "secure_boot_end" => Self::SecureBootEnd,
            "secure_boot_abort" => Self::SecureBootAbort,
            "factory_reset" => Self::FactoryReset,
            "backup_export" => Self::BackupExport,
            "backup_import_begin" => Self::BackupImportBegin,
            "backup_import_write" => Self::BackupImportWrite,
            "backup_import_end" => Self::BackupImportEnd,
            "passkey_status" => Self::PasskeyStatus,
            "passkey_list" => Self::PasskeyList,
            "passkey_delete" => Self::PasskeyDelete,
            "passkey_set_touch" => Self::PasskeySetTouch,
            "passkey_set_pin" => Self::PasskeySetPin,
            "passkey_change_pin" => Self::PasskeyChangePin,
            "passkey_reset" => Self::PasskeyReset,
            "passkey_wink" => Self::PasskeyWink,
            "passkey_export" => Self::PasskeyExport,
            "passkey_import" => Self::PasskeyImport,
            "passkey_rename" => Self::PasskeyRename,
            "passkey_use" => Self::PasskeyUse,
            "radio_get" => Self::RadioGet,
            "radio_set" => Self::RadioSet,
            "radio_pair" => Self::RadioPair,
            "radio_unpair" => Self::RadioUnpair,
            "radio_devconfirm" => Self::RadioDevConfirm,
            "radio_loop" => Self::RadioLoop,
            "led_get" => Self::LedGet,
            "led_set" => Self::LedSet,
            "ota_begin" => Self::OtaBegin,
            "ota_write" => Self::OtaWrite,
            "ota_abort" => Self::OtaAbort,
            "ota_end" => Self::OtaEnd,
            "recovery" => Self::Recovery,
            "download" => Self::Download,
            "restart" => Self::Restart,
            "set_time" => Self::SetTime,
            "slot_list" => Self::SlotList,
            "slot_write" => Self::SlotWrite,
            "slot_delete" => Self::SlotDelete,
            "slot_export" => Self::SlotExport,
            "slot_import" => Self::SlotImport,
            "pw_read" => Self::PwRead,
            "pw_write_begin" => Self::PwWriteBegin,
            "pw_write" => Self::PwWrite,
            "pw_write_end" => Self::PwWriteEnd,
            "ask" => Self::Ask,
            "remote_state" => Self::RemoteState,
            "card" => Self::Card,
            "tailnet" => Self::Tailnet,
            _ => return None,
        })
    }
}
