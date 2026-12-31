use crate::config::CustomPaths;
use crate::win_env;
use regex::bytes::Regex;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const BAK_SUFFIX: &str = ".agybak";

const PROXY_ORIG: &[u8; 11] = b"https_proxy";
const PROXY_NEW: &[u8; 11] = b"AG_LS_PROXY";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Cli,
    Manager,
    Ide,
    Extension,
}

impl TargetKind {
    pub const ALL: [TargetKind; 4] = [
        TargetKind::Cli,
        TargetKind::Manager,
        TargetKind::Ide,
        TargetKind::Extension,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TargetKind::Cli => "Antigravity CLI (agy.exe)",
            TargetKind::Manager => "Antigravity Manager (language_server.exe)",
            TargetKind::Ide => "Antigravity IDE (main.js)",
            TargetKind::Extension => "Antigravity Extension (.gemini/bin/agy.exe)",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            TargetKind::Cli => "CLI",
            TargetKind::Manager => "Manager",
            TargetKind::Ide => "IDE",
            TargetKind::Extension => "Extension",
        }
    }

    pub fn supports_proxy_var(self) -> bool {
        matches!(
            self,
            TargetKind::Cli | TargetKind::Manager | TargetKind::Extension
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateState {
    Missing,
    Unpatched,
    Patched,
    Unknown,
    Ambiguous,
}

impl GateState {
    pub fn ru_label(self) -> &'static str {
        match self {
            GateState::Missing => "Не найден",
            GateState::Unpatched => "Оригинал",
            GateState::Patched => "Пропатчен",
            GateState::Unknown => "Неизвестная сборка",
            GateState::Ambiguous => "Неоднозначная сигнатура",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyVarState {
    NotApplicable,
    Missing,
    Unpatched,
    Patched,
    Mixed,
    NotFound,
}

impl ProxyVarState {
    pub fn ru_label(self) -> &'static str {
        match self {
            ProxyVarState::NotApplicable => "—",
            ProxyVarState::Missing => "—",
            ProxyVarState::Unpatched => "https_proxy",
            ProxyVarState::Patched => "AG_LS_PROXY",
            ProxyVarState::Mixed => "Смешано",
            ProxyVarState::NotFound => "Не найдено",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TargetStatus {
    pub kind: TargetKind,
    pub path: Option<PathBuf>,
    pub gate: GateState,
    pub proxy_var: ProxyVarState,
    pub has_backup: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    X64,
    Arm64,
    Other,
}

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub arch: PeArch,
    pub exec_ranges: Vec<(usize, usize)>,
    pub data_ranges: Vec<(usize, usize)>,
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let slice = data
        .get(off..off.checked_add(2).ok_or("offset overflow")?)
        .ok_or("truncated PE header")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data
        .get(off..off.checked_add(4).ok_or("offset overflow")?)
        .ok_or("truncated PE header")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn normalize_ranges(mut ranges: Vec<(usize, usize)>, file_size: usize) -> Vec<(usize, usize)> {
    ranges.retain_mut(|(s, e)| {
        *e = (*e).min(file_size);
        *s < *e
    });
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

pub fn parse_pe_info(data: &[u8]) -> Result<PeInfo, String> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return Err("not a PE executable (missing MZ)".into());
    }
    let pe_off = read_u32_le(data, 0x3c)? as usize;
    if data.get(pe_off..pe_off.checked_add(4).ok_or("PE overflow")?) != Some(b"PE\0\0") {
        return Err("invalid PE signature".into());
    }
    let coff_off = pe_off + 4;
    let machine = read_u16_le(data, coff_off)?;
    let arch = match machine {
        0x8664 => PeArch::X64,
        0xAA64 => PeArch::Arm64,
        _ => PeArch::Other,
    };
    let section_count = read_u16_le(data, coff_off + 2)? as usize;
    let optional_size = read_u16_le(data, coff_off + 16)? as usize;
    let section_table = pe_off + 24 + optional_size;

    let mut exec_ranges = Vec::new();
    let mut data_ranges = Vec::new();
    for i in 0..section_count {
        let sec_off = section_table
            .checked_add(i * 40)
            .ok_or("section table overflow")?;
        if sec_off + 40 > data.len() {
            return Err("truncated PE section table".into());
        }
        let raw_size = read_u32_le(data, sec_off + 16)? as usize;
        let raw_ptr = read_u32_le(data, sec_off + 20)? as usize;
        let characteristics = read_u32_le(data, sec_off + 36)?;
        if raw_size == 0 {
            continue;
        }
        let end = raw_ptr.saturating_add(raw_size);
        if (characteristics & 0x2000_0000) != 0 {
            exec_ranges.push((raw_ptr, end));
        } else {
            data_ranges.push((raw_ptr, end));
        }
    }

    let exec_ranges = normalize_ranges(exec_ranges, data.len());
    let data_ranges = normalize_ranges(data_ranges, data.len());
    if exec_ranges.is_empty() {
        return Err("no executable PE sections found".into());
    }
    Ok(PeInfo {
        arch,
        exec_ranges,
        data_ranges,
    })
}

struct BinaryGate {
    orig: Regex,
    patched: Regex,
    fix: &'static [u8],
    offset: usize,
    arch: PeArch,
    desc: &'static str,
}

fn cli_gate_x64() -> &'static BinaryGate {
    static GATE: OnceLock<BinaryGate> = OnceLock::new();
    GATE.get_or_init(|| {
        // CLI 1.6.0 x64 (*ServerBackend).handleAuthResult.func1:
        // test rcx,rcx ; je ; cmp byte[rcx+8],0 ; jne eligible ;
        // mov rax,rcx ; call IneligibilityFromResult ;
        // mov rcx,[rsp] ; mov [rsp+0xa0],rcx ; mov rcx,[rsp+8] ; mov [rsp+0x60],rcx.
        // Replacing cmp byte[rcx+8],0 with test rcx,rcx; nop keeps ZF=0 so jne always picks eligible.
        BinaryGate {
            orig: Regex::new(concat!(
                r"(?s-u)",
                r"\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....\x48\x89\xc8",
                r"\xe8....\x48\x8b\x0c\x24\x48\x89\x8c\x24\xa0\x00\x00\x00",
                r"\x48\x8b\x4c\x24\x08\x48\x89\x4c\x24\x60",
            ))
            .expect("valid CLI_GATE_X64 orig regex"),
            patched: Regex::new(concat!(
                r"(?s-u)",
                r"\x48\x85\xc9\x0f\x84....\x48\x85\xc9\x90\x0f\x85....\x48\x89\xc8",
                r"\xe8....\x48\x8b\x0c\x24\x48\x89\x8c\x24\xa0\x00\x00\x00",
                r"\x48\x8b\x4c\x24\x08\x48\x89\x4c\x24\x60",
            ))
            .expect("valid CLI_GATE_X64 patched regex"),
            fix: b"\x48\x85\xc9\x90",
            offset: 9,
            arch: PeArch::X64,
            desc: "eligibility screen off (x64)",
        }
    })
}

fn cli_plan_gate_x64() -> &'static BinaryGate {
    static GATE: OnceLock<BinaryGate> = OnceLock::new();
    GATE.get_or_init(|| {
        // CLI 1.6.0 x64 (*ServerBackend).checkConsumerPlanEligibility:
        // test rcx,rcx ; je ; cmp byte[rcx+8],0 ; jne return_nil ;
        // mov rdx,[rsp+0x170] ; mov rax,[rdx] ; call rax ; test al,al ; jne ;
        // mov rax,[rsp+0x110] ; call IneligibilityFromResult.
        // Replacing cmp byte[rcx+8],0 with test rcx,rcx; nop keeps ZF=0 so jne returns (nil, nil).
        BinaryGate {
            orig: Regex::new(concat!(
                r"(?s-u)",
                r"\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....",
                r"\x48\x8b\x94\x24\x70\x01\x00\x00\x48\x8b\x02\xff\xd0",
                r"\x84\xc0\x0f\x85....\x48\x8b\x84\x24\x10\x01\x00\x00\xe8....",
            ))
            .expect("valid CLI_PLAN_GATE_X64 orig regex"),
            patched: Regex::new(concat!(
                r"(?s-u)",
                r"\x48\x85\xc9\x0f\x84....\x48\x85\xc9\x90\x0f\x85....",
                r"\x48\x8b\x94\x24\x70\x01\x00\x00\x48\x8b\x02\xff\xd0",
                r"\x84\xc0\x0f\x85....\x48\x8b\x84\x24\x10\x01\x00\x00\xe8....",
            ))
            .expect("valid CLI_PLAN_GATE_X64 patched regex"),
            fix: b"\x48\x85\xc9\x90",
            offset: 9,
            arch: PeArch::X64,
            desc: "consumer plan gate off (x64)",
        }
    })
}

fn all_binary_gates() -> [&'static BinaryGate; 3] {
    [cli_gate_x64(), cli_plan_gate_x64(), manager_gate_x64()]
}

fn extra_gate_for(kind: TargetKind) -> Option<&'static BinaryGate> {
    match kind {
        TargetKind::Cli => Some(cli_plan_gate_x64()),
        _ => None,
    }
}

fn manager_gate_x64() -> &'static BinaryGate {
    static GATE: OnceLock<BinaryGate> = OnceLock::new();
    GATE.get_or_init(|| {
        // Manager 2.19.1 & Extension agy --hub x64 PersonalAuthValidator.Validate:
        // cmp byte[rax+8],0 ; je ; mov rdx,[rsp+0x70] ; mov [rax+0x60],rdx
        // Replaced with mov byte[rax+8],1 ; nop ; nop to force hasValidAuth=true.
        BinaryGate {
            orig: Regex::new(r"(?s-u)\x80\x78\x08\x00\x74.\x48\x8b\x54\x24\x70\x48\x89\x50\x60")
                .expect("valid MANAGER_GATE_X64 orig regex"),
            patched: Regex::new(
                r"(?s-u)\xc6\x40\x08\x01\x90\x90\x48\x8b\x54\x24\x70\x48\x89\x50\x60",
            )
            .expect("valid MANAGER_GATE_X64 patched regex"),
            fix: b"\xc6\x40\x08\x01\x90\x90",
            offset: 0,
            arch: PeArch::X64,
            desc: "hasValidAuth=true (x64)",
        }
    })
}

fn ide_orig_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u)(resetIsTierGCPTos\(\),)this\.[A-Za-z_$0-9]+\.isGoogleInternal")
            .expect("valid IDE orig regex")
    })
}

fn ide_done_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?-u)resetIsTierGCPTos\(\),true").expect("valid IDE done regex"))
}

fn unique_match_in_ranges(
    re: &Regex,
    data: &[u8],
    ranges: &[(usize, usize)],
) -> Result<Option<usize>, String> {
    let mut found: Option<usize> = None;
    for &(start, end) in ranges {
        let slice = &data[start..end];
        let mut pos = 0usize;
        while pos < slice.len() {
            let Some(m) = re.find_at(slice, pos) else {
                break;
            };
            if found.is_some() {
                return Err("signature is not unique — refusing to guess".into());
            }
            found = Some(start + m.start());
            pos = m.end().max(m.start() + 1);
        }
    }
    Ok(found)
}

fn resolve_binary_gate(
    data: &[u8],
    pe: &PeInfo,
    gate: &BinaryGate,
) -> Result<(GateState, Option<usize>), String> {
    if pe.arch != gate.arch {
        return Ok((GateState::Unknown, None));
    }
    let orig = match unique_match_in_ranges(&gate.orig, data, &pe.exec_ranges) {
        Ok(v) => v,
        Err(_) => return Ok((GateState::Ambiguous, None)),
    };
    let patched = match unique_match_in_ranges(&gate.patched, data, &pe.exec_ranges) {
        Ok(v) => v,
        Err(_) => return Ok((GateState::Ambiguous, None)),
    };
    match (orig, patched) {
        (Some(_), Some(_)) => Ok((GateState::Ambiguous, None)),
        (Some(off), None) => Ok((GateState::Unpatched, Some(off + gate.offset))),
        (None, Some(off)) => Ok((GateState::Patched, Some(off + gate.offset))),
        (None, None) => Ok((GateState::Unknown, None)),
    }
}

fn find_literal_offsets(data: &[u8], ranges: &[(usize, usize)], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() {
        return out;
    }
    for &(start, end) in ranges {
        let slice = &data[start..end];
        let mut pos = 0usize;
        while pos + needle.len() <= slice.len() {
            if let Some(rel) = slice[pos..]
                .windows(needle.len())
                .position(|w| w == needle)
            {
                let abs = start + pos + rel;
                out.push(abs);
                pos += rel + needle.len();
            } else {
                break;
            }
        }
    }
    out
}

fn scan_proxy_var(data: &[u8], pe: &PeInfo) -> (ProxyVarState, Vec<usize>) {
    let orig = find_literal_offsets(data, &pe.data_ranges, PROXY_ORIG);
    let patched = find_literal_offsets(data, &pe.data_ranges, PROXY_NEW);
    match (!orig.is_empty(), !patched.is_empty()) {
        (true, false) => (ProxyVarState::Unpatched, orig),
        (false, true) => (ProxyVarState::Patched, patched),
        (true, true) => (ProxyVarState::Mixed, orig),
        (false, false) => (ProxyVarState::NotFound, Vec::new()),
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(BAK_SUFFIX);
    PathBuf::from(os)
}

fn files_equal(a: &Path, b: &Path) -> Result<bool, String> {
    let meta_a = fs::metadata(a).map_err(|e| format!("stat {}: {e}", a.display()))?;
    let meta_b = fs::metadata(b).map_err(|e| format!("stat {}: {e}", b.display()))?;
    if meta_a.len() != meta_b.len() {
        return Ok(false);
    }
    let mut fa = fs::File::open(a).map_err(|e| format!("open {}: {e}", a.display()))?;
    let mut fb = fs::File::open(b).map_err(|e| format!("open {}: {e}", b.display()))?;
    let mut buf_a = vec![0u8; 1024 * 1024];
    let mut buf_b = vec![0u8; 1024 * 1024];
    loop {
        let na = fa.read(&mut buf_a).map_err(|e| format!("read: {e}"))?;
        if na == 0 {
            return Ok(true);
        }
        fb.read_exact(&mut buf_b[..na])
            .map_err(|e| format!("read backup: {e}"))?;
        if buf_a[..na] != buf_b[..na] {
            return Ok(false);
        }
    }
}

fn is_file_locked(path: &Path) -> Option<String> {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => None,
        Err(e) => Some(format!(
            "файл занят или нет прав на запись ({}) — закройте Antigravity и повторите",
            e
        )),
    }
}

fn gate_for(kind: TargetKind) -> Option<&'static BinaryGate> {
    match kind {
        TargetKind::Cli => Some(cli_gate_x64()),
        TargetKind::Manager | TargetKind::Extension => Some(manager_gate_x64()),
        TargetKind::Ide => None,
    }
}

/// Verifies whether `bak` is a pristine original that transforms into `current` using only our known patches.
fn binary_backup_matches_known_patches(current_path: &Path, bak_path: &Path) -> bool {
    let (Ok(cur), Ok(bak)) = (fs::read(current_path), fs::read(bak_path)) else {
        return false;
    };
    if cur.len() != bak.len() {
        return false;
    }
    let Ok(pe_bak) = parse_pe_info(&bak) else {
        return false;
    };
    let mut expected = bak.clone();
    // Allow CLI gate, Manager/Extension gate, and AG_LS_PROXY rename if currently patched.
    let Ok(pe_cur) = parse_pe_info(&cur) else {
        return false;
    };
    for gate in all_binary_gates() {
        if let (Ok((GateState::Unpatched, Some(off_b))), Ok((GateState::Patched, Some(off_c)))) = (
            resolve_binary_gate(&bak, &pe_bak, gate),
            resolve_binary_gate(&cur, &pe_cur, gate),
        ) {
            if off_b == off_c {
                expected[off_b..off_b + gate.fix.len()].copy_from_slice(gate.fix);
            }
        }
    }
    let (bak_pv, bak_offs) = scan_proxy_var(&bak, &pe_bak);
    let (cur_pv, _) = scan_proxy_var(&cur, &pe_cur);
    if bak_pv == ProxyVarState::Unpatched && cur_pv == ProxyVarState::Patched {
        for off in bak_offs {
            expected[off..off + PROXY_NEW.len()].copy_from_slice(PROXY_NEW);
        }
    }
    expected == cur
}

fn ensure_clean_backup(path: &Path, is_binary: bool) -> Result<PathBuf, String> {
    let bak = backup_path(path);
    if bak.exists() {
        if files_equal(path, &bak)? {
            if is_binary {
                let data = fs::read(&bak).map_err(|e| format!("read backup: {e}"))?;
                if let Ok(pe) = parse_pe_info(&data) {
                    for gate in all_binary_gates() {
                        if let Ok((GateState::Patched, _)) = resolve_binary_gate(&data, &pe, gate) {
                            return Err("бэкап .agybak уже содержит патч — сначала восстановите оригинал".into());
                        }
                    }
                    if scan_proxy_var(&data, &pe).0 == ProxyVarState::Patched {
                        return Err("бэкап .agybak уже содержит AG_LS_PROXY — сначала восстановите оригинал".into());
                    }
                }
            }
            return Ok(bak);
        }
        if is_binary && binary_backup_matches_known_patches(path, &bak) {
            return Ok(bak);
        }
    }

    if is_binary {
        let data = fs::read(path).map_err(|e| format!("read target: {e}"))?;
        if let Ok(pe) = parse_pe_info(&data) {
            let already_modified = all_binary_gates()
                .iter()
                .any(|g| matches!(resolve_binary_gate(&data, &pe, g), Ok((GateState::Patched, _))))
                || scan_proxy_var(&data, &pe).0 == ProxyVarState::Patched;
            if already_modified {
                return Err("целевой файл уже пропатчен, а чистый бэкап .agybak не совпадает — откатите или переустановите приложение".into());
            }
        }
    }

    fs::copy(path, &bak).map_err(|e| format!("не удалось создать бэкап {}: {e}", bak.display()))?;
    if !files_equal(path, &bak)? {
        return Err("проверка целостности бэкапа не пройдена".into());
    }
    Ok(bak)
}

// ---------------------------------------------------------------------------
// Windows target discovery (mirrors manager.py)
// ---------------------------------------------------------------------------

fn search_roots() -> Vec<PathBuf> {
    let mut raw = Vec::new();
    for var in [
        "LOCALAPPDATA",
        "ProgramW6432",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "ProgramData",
        "APPDATA",
    ] {
        if let Ok(val) = std::env::var(var) {
            let p = PathBuf::from(val);
            raw.push(p.clone());
            raw.push(p.join("Programs"));
        }
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        raw.push(PathBuf::from(up).join("scoop").join("apps"));
    }
    if let Ok(scoop) = std::env::var("SCOOP") {
        raw.push(PathBuf::from(scoop).join("apps"));
    }
    raw.extend(win_env::registry_antigravity_install_dirs());

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in raw {
        if !dir.is_dir() {
            continue;
        }
        let key = fs::canonicalize(&dir)
            .unwrap_or_else(|_| dir.clone())
            .to_string_lossy()
            .to_ascii_lowercase();
        if seen.insert(key) {
            out.push(dir);
        }
    }
    out
}

fn dedup_newest(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut existing: Vec<(PathBuf, std::time::SystemTime)> = paths
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| {
            let mtime = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (p, mtime)
        })
        .collect();
    existing.sort_by(|a, b| b.1.cmp(&a.1));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (p, _) in existing {
        let key = fs::canonicalize(&p)
            .unwrap_or_else(|_| p.clone())
            .to_string_lossy()
            .to_ascii_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

fn find_marker_below_roots(rel_parts: &[&str]) -> Vec<PathBuf> {
    let mut rel = PathBuf::new();
    for part in rel_parts {
        rel.push(part);
    }
    let mut hits = Vec::new();
    for root in search_roots() {
        let direct = root.join(&rel);
        if direct.is_file() {
            hits.push(direct);
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !name.contains("ntigravity") {
                continue;
            }
            let p1 = entry.path().join(&rel);
            if p1.is_file() {
                hits.push(p1);
            }
            if let Ok(sub_entries) = fs::read_dir(entry.path()) {
                for sub in sub_entries.flatten() {
                    let p2 = sub.path().join(&rel);
                    if p2.is_file() {
                        hits.push(p2);
                    }
                }
            }
        }
    }
    dedup_newest(hits)
}

fn find_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn discover_target(kind: TargetKind, custom: &CustomPaths) -> Option<PathBuf> {
    let custom_str = match kind {
        TargetKind::Cli => custom.cli.as_deref(),
        TargetKind::Manager => custom.manager.as_deref(),
        TargetKind::Ide => custom.ide.as_deref(),
        TargetKind::Extension => custom.extension.as_deref(),
    };
    if let Some(s) = custom_str {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    match kind {
        TargetKind::Cli => {
            let mut cands = Vec::new();
            if let Some(p) = find_in_path("agy.exe") {
                cands.push(p);
            }
            for root in search_roots() {
                cands.push(root.join("agy").join("bin").join("agy.exe"));
                cands.push(root.join("agy").join("current").join("bin").join("agy.exe"));
                if let Ok(entries) = fs::read_dir(&root) {
                    for e in entries.flatten() {
                        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.starts_with("agy") {
                            cands.push(e.path().join("agy.exe"));
                            cands.push(e.path().join("bin").join("agy.exe"));
                        }
                    }
                }
            }
            dedup_newest(cands).into_iter().next()
        }
        TargetKind::Manager => {
            find_marker_below_roots(&["resources", "bin", "language_server.exe"])
                .into_iter()
                .next()
        }
        TargetKind::Ide => find_marker_below_roots(&["resources", "app", "out", "main.js"])
            .into_iter()
            .next(),
        TargetKind::Extension => {
            let home = std::env::var("USERPROFILE").ok()?;
            let p = PathBuf::from(home)
                .join(".gemini")
                .join("bin")
                .join("agy.exe");
            p.is_file().then_some(p)
        }
    }
}

pub fn inspect_target(kind: TargetKind, custom: &CustomPaths) -> TargetStatus {
    let Some(path) = discover_target(kind, custom) else {
        return TargetStatus {
            kind,
            path: None,
            gate: GateState::Missing,
            proxy_var: if kind.supports_proxy_var() {
                ProxyVarState::Missing
            } else {
                ProxyVarState::NotApplicable
            },
            has_backup: false,
            detail: "Приложение не найдено (можно указать путь вручную)".into(),
        };
    };

    let has_backup = backup_path(&path).is_file();
    let Ok(data) = fs::read(&path) else {
        return TargetStatus {
            kind,
            path: Some(path),
            gate: GateState::Unknown,
            proxy_var: ProxyVarState::Missing,
            has_backup,
            detail: "Не удалось прочитать файл".into(),
        };
    };

    if kind == TargetKind::Ide {
        let orig = unique_match_in_ranges(ide_orig_re(), &data, &[(0, data.len())]);
        let done = unique_match_in_ranges(ide_done_re(), &data, &[(0, data.len())]);
        let (gate, detail) = match (orig, done) {
            (Err(e), _) | (_, Err(e)) => (GateState::Ambiguous, e),
            (Ok(Some(_)), Ok(Some(_))) => (
                GateState::Ambiguous,
                "Найдены обе сигнатуры main.js".into(),
            ),
            (Ok(Some(_)), Ok(None)) => (GateState::Unpatched, "Готов к патчу".into()),
            (Ok(None), Ok(Some(_))) => (GateState::Patched, "Локальный гейт отключён".into()),
            (Ok(None), Ok(None)) => (
                GateState::Unknown,
                "Сигнатура IDE не найдена (новая/неизвестная сборка)".into(),
            ),
        };
        return TargetStatus {
            kind,
            path: Some(path),
            gate,
            proxy_var: ProxyVarState::NotApplicable,
            has_backup,
            detail,
        };
    }

    let Ok(pe) = parse_pe_info(&data) else {
        return TargetStatus {
            kind,
            path: Some(path),
            gate: GateState::Unknown,
            proxy_var: ProxyVarState::NotFound,
            has_backup,
            detail: "Невалидный PE-файл".into(),
        };
    };

    let gate_spec = gate_for(kind).expect("binary gate");
    let (mut gate, _) = resolve_binary_gate(&data, &pe, gate_spec).unwrap_or((GateState::Unknown, None));
    if let Some(extra_spec) = extra_gate_for(kind) {
        let (extra_st, _) =
            resolve_binary_gate(&data, &pe, extra_spec).unwrap_or((GateState::Unknown, None));
        if extra_st == GateState::Ambiguous {
            gate = GateState::Ambiguous;
        } else if gate == GateState::Patched && extra_st == GateState::Unpatched {
            gate = GateState::Unpatched;
        }
    }
    let (proxy_var, pv_offs) = scan_proxy_var(&data, &pe);

    let detail = match (gate, proxy_var) {
        (GateState::Patched, ProxyVarState::Patched) => {
            format!("Гейт отключён + AG_LS_PROXY ({} вхожд.)", pv_offs.len())
        }
        (GateState::Patched, _) => "Гейт отключён (переменная прокси не переименована)".into(),
        (GateState::Unpatched, ProxyVarState::Unpatched) => {
            format!("Готов к патчу (https_proxy: {} вхожд.)", pv_offs.len())
        }
        (GateState::Unpatched, _) => "Готов к патчу гейта".into(),
        (GateState::Unknown, ProxyVarState::Patched) => {
            "AG_LS_PROXY активен; гейт eligibility не распознан (проверьте версию)".into()
        }
        (GateState::Unknown, ProxyVarState::Unpatched) => {
            "Гейт eligibility не распознан; доступен патч AG_LS_PROXY".into()
        }
        (GateState::Ambiguous, _) => "Неоднозначная сигнатура — безопасный отказ".into(),
        _ => "Неизвестное состояние".into(),
    };

    TargetStatus {
        kind,
        path: Some(path),
        gate,
        proxy_var,
        has_backup,
        detail,
    }
}

pub fn inspect_all(custom: &CustomPaths) -> Vec<TargetStatus> {
    TargetKind::ALL
        .iter()
        .map(|&k| inspect_target(k, custom))
        .collect()
}

/// Lightweight metadata stamp (`len`, `mtime`) for each discovered target.
/// Used by the background update watchdog without reading large binaries on every tick.
pub fn target_file_stamps(
    custom: &CustomPaths,
) -> Vec<(TargetKind, PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    for kind in TargetKind::ALL {
        if let Some(path) = discover_target(kind, custom) {
            if let Ok(meta) = fs::metadata(&path) {
                let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                out.push((kind, path, meta.len(), mtime));
            }
        }
    }
    out
}

/// True when a target exists and at least one of our patches is currently missing (e.g. after app update).
pub fn needs_repatch(status: &TargetStatus) -> bool {
    status.path.is_some()
        && (status.gate == GateState::Unpatched
            || (status.kind.supports_proxy_var() && status.proxy_var == ProxyVarState::Unpatched))
}

fn ide_cache_dirs() -> Vec<PathBuf> {
    let mut bases = Vec::new();
    if let Ok(up) = std::env::var("USERPROFILE") {
        bases.push(
            PathBuf::from(up)
                .join("scoop")
                .join("persist")
                .join("antigravity-ide")
                .join("data")
                .join("user-data"),
        );
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        bases.push(PathBuf::from(appdata).join("Antigravity IDE"));
    }
    let mut dirs = Vec::new();
    for b in bases {
        dirs.push(b.join("CachedData"));
        dirs.push(b.join("Code Cache").join("js"));
    }
    dirs
}

pub fn patch_target(kind: TargetKind, custom: &CustomPaths) -> Result<String, String> {
    let path = discover_target(kind, custom)
        .ok_or_else(|| format!("{}: не найден", kind.short_name()))?;
    if let Some(err) = is_file_locked(&path) {
        return Err(format!("{}: {err}", kind.short_name()));
    }

    if kind == TargetKind::Ide {
        return patch_ide_file(&path);
    }

    let gate_spec = gate_for(kind).expect("binary gate");
    let extra_spec = extra_gate_for(kind);
    let before = fs::read(&path).map_err(|e| format!("не удалось прочитать {}: {e}", path.display()))?;
    let pe = parse_pe_info(&before)?;

    let (gate_state, gate_off) = resolve_binary_gate(&before, &pe, gate_spec)?;
    let (extra_state, extra_off) = match extra_spec {
        Some(spec) => resolve_binary_gate(&before, &pe, spec)?,
        None => (GateState::Unknown, None),
    };
    let (pv_state, pv_offs) = scan_proxy_var(&before, &pe);

    let want_gate = gate_state == GateState::Unpatched;
    let want_extra = extra_state == GateState::Unpatched;
    let want_pv = pv_state == ProxyVarState::Unpatched && pv_offs.len() <= 16;

    if gate_state == GateState::Ambiguous || extra_state == GateState::Ambiguous {
        return Err(format!(
            "{}: неоднозначная сигнатура гейта — файл не изменён",
            kind.short_name()
        ));
    }
    if pv_state == ProxyVarState::Mixed {
        return Err(format!(
            "{}: смешанное состояние https_proxy/AG_LS_PROXY — сначала выполните откат",
            kind.short_name()
        ));
    }
    if !want_gate && !want_extra && !want_pv {
        if gate_state == GateState::Patched || pv_state == ProxyVarState::Patched {
            return Ok(format!("{}: уже пропатчен", kind.short_name()));
        }
        return Err(format!(
            "{}: сигнатуры не найдены (неподдерживаемая сборка?) — файл не изменён",
            kind.short_name()
        ));
    }

    let _bak = ensure_clean_backup(&path, true)?;

    // Rescan from disk right before writing, then write + fsync + verify, with full rollback only if modified.
    let mut dirty_write = false;
    let res = (|| -> Result<String, String> {
        let current = fs::read(&path).map_err(|e| format!("rescan read: {e}"))?;
        if current != before {
            return Err("файл изменился после создания бэкапа".into());
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("open for write: {e}"))?;

        let mut notes = Vec::new();
        if want_gate {
            let off = gate_off.ok_or("отсутствует смещение гейта")?;
            f.seek(SeekFrom::Start(off as u64))
                .map_err(|e| format!("seek gate: {e}"))?;
            dirty_write = true;
            f.write_all(gate_spec.fix)
                .map_err(|e| format!("write gate: {e}"))?;
            notes.push(format!("{} @ 0x{:x}", gate_spec.desc, off));
        }
        if want_extra {
            if let Some(spec) = extra_spec {
                let off = extra_off.ok_or("отсутствует смещение доп. гейта")?;
                f.seek(SeekFrom::Start(off as u64))
                    .map_err(|e| format!("seek extra gate: {e}"))?;
                dirty_write = true;
                f.write_all(spec.fix)
                    .map_err(|e| format!("write extra gate: {e}"))?;
                notes.push(format!("{} @ 0x{:x}", spec.desc, off));
            }
        }
        if want_pv {
            for &off in &pv_offs {
                f.seek(SeekFrom::Start(off as u64))
                    .map_err(|e| format!("seek proxy_var: {e}"))?;
                dirty_write = true;
                f.write_all(PROXY_NEW)
                    .map_err(|e| format!("write proxy_var: {e}"))?;
            }
            notes.push(format!("AG_LS_PROXY ({}x)", pv_offs.len()));
        }
        f.flush().map_err(|e| format!("flush: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync: {e}"))?;
        drop(f);

        // Post-write verification
        let after = fs::read(&path).map_err(|e| format!("post-write read: {e}"))?;
        let pe_after = parse_pe_info(&after)?;
        if want_gate {
            let (st, off_after) = resolve_binary_gate(&after, &pe_after, gate_spec)?;
            if st != GateState::Patched || off_after != gate_off {
                return Err("после записи сигнатура гейта не прошла верификацию".into());
            }
        }
        if want_extra {
            if let Some(spec) = extra_spec {
                let (st, off_after) = resolve_binary_gate(&after, &pe_after, spec)?;
                if st != GateState::Patched || off_after != extra_off {
                    return Err("после записи доп. сигнатура гейта не прошла верификацию".into());
                }
            }
        }
        if want_pv {
            let (st_pv, _) = scan_proxy_var(&after, &pe_after);
            if st_pv != ProxyVarState::Patched {
                return Err("после записи AG_LS_PROXY не прошёл верификацию".into());
            }
        }
        Ok(format!("{}: пропатчен ({})", kind.short_name(), notes.join(", ")))
    })();

    if let Err(err) = res {
        if !dirty_write {
            return Err(format!("{}: ошибка патча ({err}); файл не изменён", kind.short_name()));
        }
        let rb = fs::write(&path, &before)
            .and_then(|_| fs::File::open(&path)?.sync_all())
            .is_ok();
        let rb_msg = if rb {
            "изменения автоматически откатились"
        } else {
            "автооткат не удался — восстановите .agybak вручную"
        };
        return Err(format!("{}: ошибка патча ({err}); {rb_msg}", kind.short_name()));
    }
    res
}

fn patch_ide_file(path: &Path) -> Result<String, String> {
    let before = fs::read(path).map_err(|e| format!("IDE read: {e}"))?;
    let orig = unique_match_in_ranges(ide_orig_re(), &before, &[(0, before.len())])?;
    let done = unique_match_in_ranges(ide_done_re(), &before, &[(0, before.len())])?;
    match (orig, done) {
        (Some(_), Some(_)) => return Err("IDE: найдены обе сигнатуры — отказ".into()),
        (None, Some(_)) => return Ok("IDE: уже пропатчен".into()),
        (None, None) => return Err("IDE: сигнатура не найдена (неизвестная сборка)".into()),
        (Some(_), None) => {}
    }

    let _bak = ensure_clean_backup(path, false)?;
    let replaced = ide_orig_re().replace(&before, &b"${1}true"[..]).into_owned();
    if replaced == before {
        return Err("IDE: замена не изменила файл".into());
    }

    let res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("IDE open: {e}"))?;
        f.write_all(&replaced).map_err(|e| format!("IDE write: {e}"))?;
        f.flush().map_err(|e| format!("IDE flush: {e}"))?;
        f.sync_all().map_err(|e| format!("IDE fsync: {e}"))?;
        drop(f);

        let verify = fs::read(path).map_err(|e| format!("IDE verify read: {e}"))?;
        if unique_match_in_ranges(ide_orig_re(), &verify, &[(0, verify.len())])?.is_some()
            || unique_match_in_ranges(ide_done_re(), &verify, &[(0, verify.len())])?.is_none()
        {
            return Err("IDE: верификация после записи не пройдена".into());
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = fs::write(path, &before);
        return Err(format!("IDE: ошибка патча ({err}); исходник восстановлен"));
    }

    for cache_dir in ide_cache_dirs() {
        if cache_dir.is_dir() {
            let _ = fs::remove_dir_all(&cache_dir);
        }
    }
    Ok("IDE: пропатчен (main.js + очищен кэш JS)".into())
}

pub fn restore_target(kind: TargetKind, custom: &CustomPaths) -> Result<String, String> {
    let path = discover_target(kind, custom)
        .ok_or_else(|| format!("{}: не найден", kind.short_name()))?;
    let bak = backup_path(&path);
    if !bak.is_file() {
        return Ok(format!("{}: бэкап .agybak не найден (нечего откатывать)", kind.short_name()));
    }
    if let Some(err) = is_file_locked(&path) {
        return Err(format!("{}: {err}", kind.short_name()));
    }

    // Validate backup is not already patched
    let bak_data = fs::read(&bak).map_err(|e| format!("read backup: {e}"))?;
    if kind == TargetKind::Ide {
        if unique_match_in_ranges(ide_done_re(), &bak_data, &[(0, bak_data.len())])?.is_some() {
            return Err("IDE: бэкап уже пропатчен — отказ от восстановления".into());
        }
    } else if let Ok(pe) = parse_pe_info(&bak_data) {
        for gate in all_binary_gates() {
            if matches!(resolve_binary_gate(&bak_data, &pe, gate), Ok((GateState::Patched, _))) {
                return Err(format!(
                    "{}: бэкап уже содержит патч — отказ",
                    kind.short_name()
                ));
            }
        }
        if scan_proxy_var(&bak_data, &pe).0 == ProxyVarState::Patched {
            return Err(format!(
                "{}: бэкап уже содержит AG_LS_PROXY — отказ",
                kind.short_name()
            ));
        }
    }

    fs::copy(&bak, &path).map_err(|e| format!("{}: ошибка восстановления: {e}", kind.short_name()))?;
    if !files_equal(&bak, &path)? {
        return Err(format!("{}: проверка после отката не пройдена", kind.short_name()));
    }
    if kind == TargetKind::Ide {
        for cache_dir in ide_cache_dirs() {
            if cache_dir.is_dir() {
                let _ = fs::remove_dir_all(&cache_dir);
            }
        }
    }
    Ok(format!("{}: восстановлен из {}", kind.short_name(), bak.file_name().unwrap_or_default().to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid x64 PE image with one `.text` (executable) and one `.rdata` (non-executable) section.
    fn make_test_pe(text: &[u8], rdata: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];
        buf[0..2].copy_from_slice(b"MZ");
        let pe_off: u32 = 0x80;
        buf[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF header at 0x84 (20 bytes): Machine=AMD64, NumberOfSections=2, SizeOfOptionalHeader=0
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0u16.to_le_bytes());

        let text_off = 0x200usize;
        let rdata_off = text_off + text.len();

        // Section 0 (.text, IMAGE_SCN_MEM_EXECUTE = 0x20000000)
        let s0 = 0x98usize;
        buf[s0..s0 + 5].copy_from_slice(b".text");
        buf[s0 + 16..s0 + 20].copy_from_slice(&(text.len() as u32).to_le_bytes());
        buf[s0 + 20..s0 + 24].copy_from_slice(&(text_off as u32).to_le_bytes());
        buf[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        // Section 1 (.rdata, non-executable)
        let s1 = s0 + 40;
        buf[s1..s1 + 6].copy_from_slice(b".rdata");
        buf[s1 + 16..s1 + 20].copy_from_slice(&(rdata.len() as u32).to_le_bytes());
        buf[s1 + 20..s1 + 24].copy_from_slice(&(rdata_off as u32).to_le_bytes());
        buf[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        buf.extend_from_slice(text);
        buf.extend_from_slice(rdata);
        buf
    }

    #[test]
    fn binary_gate_and_proxy_var_patch_restore_roundtrip() {
        // Non-UTF8 0xFF/0xFE displacement bytes verify `(?s-u)` matches arbitrary raw bytes.
        let mut text = vec![0x90; 16];
        text.extend_from_slice(&[
            0x80, 0x78, 0x08, 0x00, 0x74, 0xff, 0x48, 0x8b, 0x54, 0x24, 0x70, 0x48, 0x89, 0x50,
            0x60,
        ]);
        text.extend_from_slice(&[0x90; 16]);
        // Duplicate the manager signature inside .rdata to verify PE exec-section filtering ignores data!
        let mut rdata = b"HTTPS_PROXYhttps_proxyNO_PROXY".to_vec();
        rdata.extend_from_slice(&[
            0x80, 0x78, 0x08, 0x00, 0x74, 0xfe, 0x48, 0x8b, 0x54, 0x24, 0x70, 0x48, 0x89, 0x50,
            0x60,
        ]);

        let pe_bytes = make_test_pe(&text, &rdata);
        let tmp = std::env::temp_dir().join(format!("agylink_test_{}.exe", std::process::id()));
        let bak = backup_path(&tmp);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);
        fs::write(&tmp, &pe_bytes).unwrap();

        let custom = CustomPaths {
            manager: Some(tmp.to_string_lossy().into_owned()),
            ..Default::default()
        };

        let st0 = inspect_target(TargetKind::Manager, &custom);
        assert_eq!(st0.gate, GateState::Unpatched);
        assert_eq!(st0.proxy_var, ProxyVarState::Unpatched);

        let msg = patch_target(TargetKind::Manager, &custom).unwrap();
        assert!(msg.contains("hasValidAuth=true") && msg.contains("AG_LS_PROXY"));

        let st1 = inspect_target(TargetKind::Manager, &custom);
        assert_eq!(st1.gate, GateState::Patched);
        assert_eq!(st1.proxy_var, ProxyVarState::Patched);
        assert!(st1.has_backup);

        // Idempotent second patch
        let msg2 = patch_target(TargetKind::Manager, &custom).unwrap();
        assert!(msg2.contains("уже пропатчен"));

        // Full restore matches original bytes 1:1
        restore_target(TargetKind::Manager, &custom).unwrap();
        assert_eq!(fs::read(&tmp).unwrap(), pe_bytes);

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);
    }

    #[test]
    fn cli_gate_x64_matches_non_utf8_displacements_and_rejects_duplicates() {
        // Real CLI 1.6.0 handleAuthResult.func1 + checkConsumerPlanEligibility bytes with non-UTF8 displacements.
        let mut sig = Vec::new();
        sig.extend_from_slice(b"\x48\x85\xc9\x0f\x84\xd0\x01\x00\x00");
        sig.extend_from_slice(b"\x80\x79\x08\x00\x0f\x85\xc6\x01\x00\x00");
        sig.extend_from_slice(b"\x48\x89\xc8\xe8\x1a\x4b\xf9\xff");
        sig.extend_from_slice(b"\x48\x8b\x0c\x24\x48\x89\x8c\x24\xa0\x00\x00\x00");
        sig.extend_from_slice(b"\x48\x8b\x4c\x24\x08\x48\x89\x4c\x24\x60");

        let mut plan_sig = Vec::new();
        plan_sig.extend_from_slice(b"\x48\x85\xc9\x0f\x84\xeb\x02\x00\x00");
        plan_sig.extend_from_slice(b"\x80\x79\x08\x00\x0f\x85\xe1\x02\x00\x00");
        plan_sig.extend_from_slice(b"\x48\x8b\x94\x24\x70\x01\x00\x00\x48\x8b\x02\xff\xd0");
        plan_sig.extend_from_slice(b"\x84\xc0\x0f\x85\x96\x02\x00\x00");
        plan_sig.extend_from_slice(b"\x48\x8b\x84\x24\x10\x01\x00\x00\xe8\x82\xac\xfa\xff");

        let mut both = sig.clone();
        both.extend_from_slice(&[0x90; 16]);
        let plan_start = both.len();
        both.extend_from_slice(&plan_sig);

        let pe_one = make_test_pe(&both, b"https_proxy");
        let info_one = parse_pe_info(&pe_one).unwrap();
        let (st, off) = resolve_binary_gate(&pe_one, &info_one, cli_gate_x64()).unwrap();
        assert_eq!(st, GateState::Unpatched);
        assert_eq!(off, Some(0x200 + 9));

        let (st_plan, off_plan) =
            resolve_binary_gate(&pe_one, &info_one, cli_plan_gate_x64()).unwrap();
        assert_eq!(st_plan, GateState::Unpatched);
        assert_eq!(off_plan, Some(0x200 + plan_start + 9));

        let tmp = std::env::temp_dir().join(format!("agylink_cli160_{}.exe", std::process::id()));
        let bak = backup_path(&tmp);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);
        fs::write(&tmp, &pe_one).unwrap();
        let custom = CustomPaths {
            cli: Some(tmp.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let msg = patch_target(TargetKind::Cli, &custom).unwrap();
        assert!(msg.contains("eligibility screen off") && msg.contains("consumer plan gate off"));
        assert_eq!(inspect_target(TargetKind::Cli, &custom).gate, GateState::Patched);
        restore_target(TargetKind::Cli, &custom).unwrap();
        assert_eq!(fs::read(&tmp).unwrap(), pe_one);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);

        let mut dup = sig.clone();
        dup.extend_from_slice(&sig);
        let pe_dup = make_test_pe(&dup, b"https_proxy");
        let info_dup = parse_pe_info(&pe_dup).unwrap();
        let (st_dup, _) = resolve_binary_gate(&pe_dup, &info_dup, cli_gate_x64()).unwrap();
        assert_eq!(st_dup, GateState::Ambiguous);
    }

    #[test]
    fn ide_main_js_patch_and_restore_roundtrip() {
        let orig = b"function x(){resetIsTierGCPTos(),this.foo$1.isGoogleInternal&&ok()}";
        let tmp = std::env::temp_dir().join(format!("agylink_ide_{}.js", std::process::id()));
        let bak = backup_path(&tmp);
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);
        fs::write(&tmp, orig).unwrap();

        let custom = CustomPaths {
            ide: Some(tmp.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert_eq!(inspect_target(TargetKind::Ide, &custom).gate, GateState::Unpatched);
        patch_target(TargetKind::Ide, &custom).unwrap();
        assert_eq!(inspect_target(TargetKind::Ide, &custom).gate, GateState::Patched);
        assert_eq!(
            fs::read(&tmp).unwrap(),
            b"function x(){resetIsTierGCPTos(),true&&ok()}"
        );
        restore_target(TargetKind::Ide, &custom).unwrap();
        assert_eq!(fs::read(&tmp).unwrap(), orig);

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);
    }
}
