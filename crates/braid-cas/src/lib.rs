use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use braid_proto::ArtifactRef;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;

/// BLAKE3 Content-Addressed Artifact Store with deflate compression and Git Thin-Patch sync.
/// Designed so WAN transfers ship KB-sized git deltas instead of multi-GB directories.
#[derive(Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    pub fn open(root: &Path) -> Result<Self> {
        fs::create_dir_all(root).with_context(|| format!("create CAS root {}", root.display()))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, blake3_hex: &str) -> PathBuf {
        let prefix = blake3_hex.get(0..2).unwrap_or("00");
        self.root.join(prefix).join(format!("{blake3_hex}.z"))
    }

    pub fn put_bytes(
        &self,
        data: &[u8],
        filename: impl Into<String>,
        media_type: impl Into<String>,
        zone_hint: Option<String>,
    ) -> Result<ArtifactRef> {
        let hash = blake3::hash(data).to_hex().to_string();
        let path = self.blob_path(&hash);
        if !path.exists() {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(data)?;
            let compressed = encoder.finish()?;
            fs::write(&path, compressed)?;
        }

        Ok(ArtifactRef {
            blake3_hex: hash,
            size_bytes: data.len() as u64,
            filename: filename.into(),
            media_type: media_type.into(),
            zone_hints: zone_hint.into_iter().collect(),
        })
    }

    pub fn put_compressed_blob(&self, blake3_hex: &str, compressed: &[u8]) -> Result<Vec<u8>> {
        let mut decoder = DeflateDecoder::new(compressed);
        let mut raw = Vec::new();
        decoder.read_to_end(&mut raw)?;
        let actual = blake3::hash(&raw).to_hex().to_string();
        if actual != blake3_hex {
            bail!("CAS integrity violation: expected {blake3_hex}, got {actual}");
        }
        let path = self.blob_path(blake3_hex);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, compressed)?;
        Ok(raw)
    }

    pub fn has_blob(&self, blake3_hex: &str) -> bool {
        self.blob_path(blake3_hex).is_file()
    }

    pub fn get_compressed_blob(&self, blake3_hex: &str) -> Result<Vec<u8>> {
        let path = self.blob_path(blake3_hex);
        fs::read(&path).with_context(|| format!("read CAS blob {blake3_hex}"))
    }

    pub fn get_bytes(&self, blake3_hex: &str) -> Result<Vec<u8>> {
        let compressed = self.get_compressed_blob(blake3_hex)?;
        let mut decoder = DeflateDecoder::new(&compressed[..]);
        let mut raw = Vec::new();
        decoder.read_to_end(&mut raw)?;
        let actual = blake3::hash(&raw).to_hex().to_string();
        if actual != blake3_hex {
            bail!("corrupt CAS blob {blake3_hex}: actual hash {actual}");
        }
        Ok(raw)
    }

    /// Evicts oldest blobs when total compressed disk usage exceeds `max_bytes`.
    pub fn evict_lru(&self, max_bytes: u64) -> Result<usize> {
        let mut entries: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
        let mut total = 0u64;
        for dir in fs::read_dir(&self.root)? {
            let dir = dir?;
            if !dir.file_type()?.is_dir() {
                continue;
            }
            for file in fs::read_dir(dir.path())? {
                let file = file?;
                if let Ok(meta) = file.metadata() {
                    if meta.is_file() {
                        let len = meta.len();
                        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                        total += len;
                        entries.push((file.path(), len, mtime));
                    }
                }
            }
        }
        if total <= max_bytes {
            return Ok(0);
        }
        entries.sort_by_key(|e| e.2);
        let mut removed = 0usize;
        for (p, len, _) in entries {
            if total <= max_bytes {
                break;
            }
            if fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(len);
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Captures uncommitted working-tree changes as a compact Git patch in CAS
    /// (typically a few KB) for fast WAN dispatch without copying full repos.
    pub fn capture_git_diff(
        &self,
        repo_dir: &Path,
        zone_hint: Option<String>,
    ) -> Result<(String, ArtifactRef)> {
        let head_out = Command::new("git")
            .current_dir(repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .context("run git rev-parse HEAD")?;
        if !head_out.status.success() {
            bail!(
                "git rev-parse HEAD failed: {}",
                String::from_utf8_lossy(&head_out.stderr)
            );
        }
        let base_commit = String::from_utf8_lossy(&head_out.stdout).trim().to_string();

        let diff_out = Command::new("git")
            .current_dir(repo_dir)
            .args(["diff", "HEAD"])
            .output()
            .context("run git diff HEAD")?;
        let artifact = self.put_bytes(
            &diff_out.stdout,
            format!("{}.patch", &base_commit[..8.min(base_commit.len())]),
            "text/x-diff",
            zone_hint,
        )?;
        Ok((base_commit, artifact))
    }

    /// Applies a stored Git diff patch cleanly inside a worker directory.
    pub fn apply_git_diff(&self, workdir: &Path, artifact: &ArtifactRef) -> Result<()> {
        let patch = self.get_bytes(&artifact.blake3_hex)?;
        if patch.is_empty() {
            return Ok(());
        }
        let tmp_patch = workdir.join(".braid_incoming.patch");
        fs::write(&tmp_patch, &patch)?;
        let out = Command::new("git")
            .current_dir(workdir)
            .args(["apply", "--allow-empty", tmp_patch.to_str().unwrap_or(".braid_incoming.patch")])
            .output()
            .context("run git apply")?;
        let _ = fs::remove_file(&tmp_patch);
        if !out.status.success() {
            bail!(
                "git apply failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_put_get_and_integrity_check() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let payload = b"Braid content-addressed artifact payload repeated repeated repeated!";
        let art = cas
            .put_bytes(payload, "out.txt", "text/plain", Some("home".into()))
            .unwrap();
        assert!(cas.has_blob(&art.blake3_hex));
        assert_eq!(cas.get_bytes(&art.blake3_hex).unwrap(), payload);

        // Tampered hash fails integrity check
        let compressed = cas.get_compressed_blob(&art.blake3_hex).unwrap();
        assert!(cas.put_compressed_blob("0000000000000000", &compressed).is_err());
    }
}
