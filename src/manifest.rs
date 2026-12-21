use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct EpollTarget {
    pub tfd: i32,
    pub events: u32,
    pub data: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Fd {
    pub fd: i32,
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub flags: u32,
    #[serde(default)]
    pub pos: u64,
    #[serde(default)]
    pub cloexec: bool,
    #[serde(default)]
    pub family: i32,
    #[serde(default)]
    pub sotype: i32,
    #[serde(default)]
    pub local: String,
    #[serde(default)]
    pub peer: String,
    #[serde(default)]
    pub backlog: i32,
    #[serde(default)]
    pub reuseaddr: bool,
    #[serde(default)]
    pub reuseport: bool,
    #[serde(default)]
    pub v6only: bool,
    #[serde(default)]
    pub nodelay: bool,
    #[serde(default)]
    pub keepalive: bool,
    #[serde(default)]
    pub inode: u64,
    #[serde(default)]
    pub peer_inode: u64,
    #[serde(default)]
    pub epoll: Vec<EpollTarget>,
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub clockid: i32,
    #[serde(default)]
    pub value_ns: u64,
    #[serde(default)]
    pub interval_ns: u64,
    #[serde(default)]
    pub sigmask: u64,
    #[serde(default)]
    pub semaphore: bool,
    #[serde(default, skip_serializing)]
    pub stolen: i32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SigAction {
    pub sig: i32,
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ThreadInfo {
    pub tid: i32,
    #[serde(default)]
    pub comm: String,
    #[serde(default)]
    pub sigblk: u64,
    #[serde(default)]
    pub altstack_sp: u64,
    #[serde(default)]
    pub altstack_size: u64,
    #[serde(default)]
    pub altstack_flags: i32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub offset: u64,
    pub path: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Rlimit {
    pub resource: i32,
    pub soft: u64,
    pub hard: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Manifest {
    pub version: u32,
    pub pid: i32,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub exe: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub umask: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    #[serde(default)]
    pub sigign: u64,
    #[serde(default)]
    pub sigcgt: u64,
    #[serde(default)]
    pub fds: Vec<Fd>,
    #[serde(default)]
    pub sigactions: Vec<SigAction>,
    #[serde(default)]
    pub threads: Vec<ThreadInfo>,
    #[serde(default)]
    pub maps: Vec<Mapping>,
    #[serde(default)]
    pub rlimits: Vec<Rlimit>,
    #[serde(default)]
    pub start_brk: u64,
    #[serde(default)]
    pub brk: u64,
}

impl Manifest {
    pub fn load(path: &str) -> Result<Manifest> {
        let s = std::fs::read_to_string(path).with_context(|| format!("read {path}"))?;
        serde_json::from_str(&s).with_context(|| format!("parse {path}"))
    }

    pub fn save(&self, path: &str) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let s = serde_json::to_string_pretty(self)?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("write {path}"))?;
        f.write_all(s.as_bytes())
            .with_context(|| format!("write {path}"))
    }

    pub fn mapping_at(&self, addr: u64) -> Option<&Mapping> {
        self.maps.iter().find(|m| addr >= m.start && addr < m.end)
    }
}
