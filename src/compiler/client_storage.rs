//! Share immutable client outputs across compiler revisions. This path only
//! compares fresh outputs with disk hints. The same-launch retry in
//! client_graph uses the previous pass's in-memory digests separately.
use crate::jdk;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

pub(super) struct SharedFiles {
    previous: PathBuf,
    stage: tempfile::TempDir,
    objects: OnceLock<BTreeMap<u64, Vec<PathBuf>>>,
}

// An interrupted build can leave usable data without a receipt. Never
// admit that generation for execution. Only compare closed files against
// fresh output, exactly as for a published generation.
fn previous_code(cache: &Path, current: &Path) -> Option<PathBuf> {
    fs::read_dir(cache)
        .ok()?
        .filter_map(|e| {
            let entry = e.ok()?;
            let path = entry.path();
            let name = path.file_name()?.to_str()?.strip_prefix("entry-")?;
            if name.len() != 6
                || !name.bytes().all(|b| b.is_ascii_alphanumeric())
                || path == current
                || !entry.file_type().ok()?.is_dir()
            {
                return None;
            }
            let code = path.join("code");
            let first = code.join("deps-0.obj");
            jdk::plain_chain(&first).ok()?;
            if !first.is_file() {
                return None;
            }
            Some((entry.metadata().ok()?.modified().ok()?, code))
        })
        .max()
        .map(|(_, path)| path)
}

impl SharedFiles {
    pub(super) fn for_code(code: &Path) -> Option<Self> {
        let entry = code.parent()?;
        let cache = entry.parent()?;
        if !cache.ends_with(".boom/cache/client-entry") || !code.ends_with("code") {
            return None;
        }
        let previous = previous_code(cache, entry)?;
        Some(Self {
            previous,
            objects: OnceLock::new(),
            stage: tempfile::Builder::new()
                .prefix("share-")
                .tempdir_in(code)
                .ok()?,
        })
    }

    pub(super) fn for_group(dir: &Path) -> Option<Self> {
        let mut shared = Self::for_code(dir.parent()?)?;
        shared.previous.push(dir.file_name()?);
        Some(shared)
    }

    // An earlier pack can have the same machine code at a different
    // position. Length only narrows the search. Always compare the fresh
    // COFF before sharing and keep the new position-specific source ZIP.
    fn dependency(path: &Path) -> bool {
        path.file_name()
            .and_then(|s| s.to_str())
            .and_then(|n| n.strip_prefix("deps-")?.strip_suffix(".obj"))
            .is_some_and(|i| {
                !i.is_empty() && i.len() <= 10 && i.bytes().all(|b| b.is_ascii_digit())
            })
    }
    fn objects_by_size(&self) -> BTreeMap<u64, Vec<PathBuf>> {
        let mut objects = BTreeMap::<_, Vec<_>>::new();
        if let Ok(entries) = fs::read_dir(&self.previous) {
            for entry in entries.flatten() {
                let old = entry.path();
                if Self::dependency(&old)
                    && let Ok(metadata) = entry.metadata()
                    && metadata.is_file()
                    && metadata.len() > 0
                {
                    objects.entry(metadata.len()).or_default().push(old);
                }
            }
        }
        objects
    }

    pub(super) fn share(&self, fresh: &Path) -> bool {
        let Some(name) = fresh.file_name() else {
            return false;
        };
        let old = self.previous.join(name);
        if self.share_from(fresh, &old) {
            return true;
        }
        if !Self::dependency(fresh) {
            return false;
        }
        let Ok(meta) = fs::metadata(fresh) else {
            return false;
        };
        self.objects
            .get_or_init(|| self.objects_by_size())
            .get(&meta.len())
            .is_some_and(|paths| {
                paths
                    .iter()
                    .filter(|p| **p != old)
                    .take(8)
                    .any(|p| self.share_from(fresh, p))
            })
    }

    // Called exclusively on fresh files inside the private generation.
    // Make the link first so validation and publication refer to the same
    // file. Failed comparisons leave the new artifact untouched.
    fn share_from(&self, fresh: &Path, old: &Path) -> bool {
        let Some(name) = fresh.file_name() else {
            return false;
        };
        let temp = self.stage.path().join(name);
        let eligible = || -> std::io::Result<bool> {
            let a = fs::metadata(fresh)?;
            let b = fs::metadata(old)?;
            Ok(a.is_file() && b.is_file() && a.len() > 0 && a.len() == b.len())
        };
        if jdk::plain_chain(old).is_err()
            || !matches!(eligible(), Ok(true))
            || fs::hard_link(old, &temp).is_err()
        {
            return false;
        }
        let publish = || -> std::io::Result<bool> {
            let a = fs::read(fresh)?;
            let b = fs::read(&temp)?;
            if a == b || (fresh.extension().is_some_and(|e| e == "obj") && same_coff(&a, &b)) {
                fs::rename(&temp, fresh)?;
                return Ok(true);
            }
            Ok(false)
        };
        let shared = publish().unwrap_or(false);
        // A rejected link is private to the temporary staging directory.
        if temp.exists() {
            let _ = fs::remove_file(temp);
        }
        shared
    }
}

// ml64 emits an image timestamp and a CodeView S_OBJNAME containing the
// random temporary output name. Compare every other byte, including all
// section headers, code, data, relocations, symbols and string tables.
fn same_coff(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len()
        || a.len() < 20
        || a[..2] != [0x64, 0x86]
        || a[16..18] != [0, 0]
        || a[..4] != b[..4]
    {
        return false;
    }
    let end = 20 + usize::from(u16::from_le_bytes([a[2], a[3]])) * 40;
    if end > a.len() || a[8..end] != b[8..end] {
        return false;
    }
    let mut sections = a[20..end].chunks_exact(40);
    let Some(section) = sections.find(|s| &s[..8] == b".debug$S") else {
        return false;
    };
    let length = u32::from_le_bytes(section[16..20].try_into().unwrap()) as usize;
    let offset = u32::from_le_bytes(section[20..24].try_into().unwrap()) as usize;
    if offset < end || length < 22 || offset.saturating_add(length) > a.len() {
        return false;
    }
    let header = &a[offset..offset + 20];
    // C13, DEBUG_S_SYMBOLS, S_OBJNAME, signature zero.
    if header[..8] != [4, 0, 0, 0, 0xf1, 0, 0, 0] || header[14..] != [1, 0x11, 0, 0, 0, 0] {
        return false;
    }
    let size = usize::from(u16::from_le_bytes([header[12], header[13]]));
    if size < 8 || 14 + size > length {
        return false;
    }
    let start = offset + 20;
    let stop = offset + 14 + size - 1;
    if a[stop] != 0 || a[8..start] != b[8..start] || a[stop..] != b[stop..] {
        return false;
    }
    let from = &a[start..stop];
    let to = &b[start..stop];
    // Allow only the six ASCII characters in each generated name to vary.
    let Some(pos) = from.windows(7).rposition(|w| w == b"\\entry-") else {
        return false;
    };
    if pos + 13 + 5 + 11 > from.len()
        || &from[pos + 13..pos + 19] != b"\\code\\"
        || &from[from.len() - 11..from.len() - 6] != b"\\.tmp"
    {
        return false;
    }
    from.iter().zip(to).enumerate().all(|(i, (&x, &y))| {
        if (pos + 7..pos + 13).contains(&i) || i >= from.len() - 6 {
            x.is_ascii_alphanumeric() && y.is_ascii_alphanumeric()
        } else {
            x == y
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coff(entry: &str, tmp: &str) -> Vec<u8> {
        let path = format!("F:\\project\\entry-{entry}\\code\\.tmp{tmp}");
        let mut b = vec![0; 60];
        b[..4].copy_from_slice(&[0x64, 0x86, 1, 0]);
        b[20..28].copy_from_slice(b".debug$S");
        b[36..40].copy_from_slice(&((21 + path.len()) as u32).to_le_bytes());
        b[40..44].copy_from_slice(&72u32.to_le_bytes());
        b.extend_from_slice(&[0x55; 12]);
        b.extend_from_slice(&[4, 0, 0, 0, 0xf1, 0, 0, 0]);
        b.extend_from_slice(&((9 + path.len()) as u32).to_le_bytes());
        b.extend_from_slice(&((7 + path.len()) as u16).to_le_bytes());
        b.extend_from_slice(&[1, 0x11, 0, 0, 0, 0]);
        b.extend_from_slice(path.as_bytes());
        b.extend_from_slice(&[0, 1, 2, 3, 4]);
        b
    }

    #[test]
    fn coff_only_ignores_build_time_and_generated_path_suffixes() {
        let a = coff("123abc", "def456");
        let mut b = coff("987XYZ", "Tuv456");
        b[5] = 44;
        assert!(same_coff(&a, &b));
        for i in [1, 2, 8, 20, 36, 40, 61, 72, 86, 93, a.len() - 2] {
            let mut bad = b.clone();
            bad[i] ^= 1;
            assert!(!same_coff(&a, &bad), "{i}");
        }
        assert!(!same_coff(&a, &coff("12/abc", "def456")));
        assert!(!same_coff(&a, &b[..b.len() - 1]));
    }

    #[test]
    fn interrupted_generation_is_a_hint_only() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let d = root.path();
        let current = d.join("entry-Curr01");
        for name in ["entry-Curr01", "entry-bad", "entry-abc-xy", "other-Abc123"] {
            let code = d.join(name).join("code");
            fs::create_dir_all(&code)?;
            fs::write(code.join("deps-0.obj"), b"bogus")?;
        }
        assert!(previous_code(d, &current).is_none());
        let previous = d.join("entry-Prev02/code");
        fs::create_dir_all(&previous)?;
        assert!(previous_code(d, &current).is_none());
        fs::write(previous.join("deps-0.obj"), b"hint")?;
        assert_eq!(previous_code(d, &current), Some(previous));
        Ok(())
    }

    #[test]
    fn shifted_object_requires_full_equivalence_and_never_relabels_its_zip() -> std::io::Result<()>
    {
        let d = tempfile::tempdir()?;
        let old = d.path().join("old");
        fs::create_dir(&old)?;
        let a = coff("123abc", "def456");
        let b = coff("987XYZ", "Tuv456");
        let mut changed = b.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(old.join("deps-8.obj"), &a)?;
        fs::write(old.join("deps-0.obj"), &changed)?;
        fs::write(old.join("deps-8.zip"), b"old source")?;
        let s = SharedFiles {
            previous: old,
            objects: OnceLock::new(),
            stage: tempfile::tempdir_in(d.path())?,
        };
        let fresh = d.path().join("deps-0.obj");
        fs::write(&fresh, &b)?;
        assert!(s.share(&fresh));
        assert_eq!(fs::read(&fresh)?, a);
        let wrong = d.path().join("deps-1.obj");
        changed[62] ^= 1;
        fs::write(&wrong, &changed)?;
        assert!(!s.share(&wrong));
        assert_eq!(fs::read(wrong)?, changed);
        let zip = fresh.with_extension("zip");
        fs::write(&zip, b"old source")?;
        assert!(!s.share(&zip));
        assert!(!SharedFiles::dependency(Path::new("deps-x.obj")));
        Ok(())
    }

    #[test]
    fn mismatched_sources_stay_private() -> std::io::Result<()> {
        let d = tempfile::tempdir()?;
        let old = d.path().join("old");
        fs::create_dir(&old)?;
        let fresh = d.path().join("module.asm");
        fs::write(old.join("module.asm"), b"old")?;
        fs::write(&fresh, b"new")?;
        let s = SharedFiles {
            previous: old.clone(),
            objects: OnceLock::new(),
            stage: tempfile::tempdir_in(d.path())?,
        };
        assert!(!s.share(&fresh));
        assert_eq!(fs::read(&fresh)?, b"new");
        assert_eq!(fs::read(old.join("module.asm"))?, b"old");
        Ok(())
    }
}
