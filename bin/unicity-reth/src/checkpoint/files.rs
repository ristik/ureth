//! Checkpoint framing and atomic publication.

use alloy_primitives::{Bytes, B256};
use eyre::{ensure, eyre, WrapErr};
use serde::{
    de::{DeserializeOwned, Error, IgnoredAny, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Cursor, Read, Write},
    marker::PhantomData,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

pub(super) const FORMAT: &str = "unicity-checkpoint-2";
const MANIFEST: &str = "manifest.json";
const BASE: &str = "base.json";
const CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHUNKS: usize = 65_536;
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BASE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_ADMISSION_BYTES: u64 = 9 * 1024 * 1024;
pub(super) const MAX_HEADER_BYTES: usize = 64 * 1024;
pub(super) const DEFAULT_INPUT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub(super) const STAGING_PREFIX: &str = ".unicity-checkpoint-staging-";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Manifest {
    pub format: String,
    pub chain_id: u64,
    pub genesis_hash: B256,
    pub number: u64,
    #[serde(deserialize_with = "header_bytes")]
    pub anchor: Bytes,
    pub accounts: u64,
    pub slots: u64,
    pub codes: u64,
    pub base: FileDigest,
    #[serde(deserialize_with = "chunk_list")]
    pub state_chunks: Vec<Chunk>,
    #[serde(deserialize_with = "chunk_list")]
    pub code_chunks: Vec<Chunk>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct FileDigest {
    bytes: u64,
    sha256: B256,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Chunk {
    index: u32,
    file: FileDigest,
}

#[derive(Clone, Copy)]
pub(super) enum Stream {
    State,
    Code,
}

impl Stream {
    fn name(self, index: usize) -> String {
        let prefix = match self {
            Self::State => "state",
            Self::Code => "code",
        };
        format!("{prefix}-{index:08}.bin")
    }
}

fn chunk_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Chunk>, D::Error> {
    bounded_vec::<_, _, MAX_CHUNKS>(d)
}

pub(super) fn header_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
    bounded_bytes::<_, MAX_HEADER_BYTES>(d)
}

pub(super) fn bounded_bytes<'de, D: Deserializer<'de>, const MAX: usize>(
    d: D,
) -> Result<Bytes, D::Error> {
    struct HexBytes<const MAX: usize>;

    impl<const MAX: usize> Visitor<'_> for HexBytes<MAX> {
        type Value = Bytes;

        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(out, "prefixed hex of at most {MAX} bytes")
        }

        fn visit_str<E: Error>(self, value: &str) -> Result<Bytes, E> {
            if !value.starts_with("0x") || value.len() > MAX * 2 + 2 {
                return Err(E::invalid_value(
                    serde::de::Unexpected::Str("invalid hex length"),
                    &self,
                ));
            }
            value.parse().map_err(E::custom)
        }
    }

    d.deserialize_str(HexBytes::<MAX>)
}

pub(super) fn bounded_vec<'de, D, T, const MAX: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Bounded<T, const MAX: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Bounded<T, MAX> {
        type Value = Vec<T>;

        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(out, "an array with at most {MAX} elements")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut rows = Vec::new();
            while rows.len() < MAX {
                let Some(row) = seq.next_element()? else { return Ok(rows) };
                rows.push(row);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(A::Error::invalid_length(MAX + 1, &self));
            }
            Ok(rows)
        }
    }

    d.deserialize_seq(Bounded::<T, MAX>(PhantomData))
}

pub(super) fn read_admission<T: DeserializeOwned>(path: &Path) -> eyre::Result<T> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{open, Mode, OFlags};
        File::from(open(path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK, Mode::empty())?)
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && (1..=MAX_ADMISSION_BYTES).contains(&metadata.len()),
        "invalid local admission file length or type"
    );
    let mut reader = BufReader::new(file.take(MAX_ADMISSION_BYTES + 1));
    let admission =
        serde_json::from_reader(&mut reader).wrap_err("decode local checkpoint admission")?;
    ensure!(
        reader.get_ref().limit() == MAX_ADMISSION_BYTES + 1 - metadata.len(),
        "admission file length changed"
    );
    Ok(admission)
}

fn bytes_in(chunks: &[Chunk]) -> eyre::Result<u64> {
    ensure!(chunks.len() <= MAX_CHUNKS, "too many chunks");
    let mut total = 0;
    for (index, chunk) in chunks.iter().enumerate() {
        ensure!(chunk.index as usize == index, "missing, duplicate or reordered chunk {index}");
        ensure!(
            (1..=CHUNK_BYTES as u64).contains(&chunk.file.bytes) &&
                (index + 1 == chunks.len() || chunk.file.bytes == CHUNK_BYTES as u64),
            "invalid length for chunk {index}"
        );
        total += chunk.file.bytes;
    }
    Ok(total)
}

impl Manifest {
    fn validate(&self) -> eyre::Result<()> {
        ensure!(self.format == FORMAT, "unsupported checkpoint format");
        let state = bytes_in(&self.state_chunks)?;
        let code = bytes_in(&self.code_chunks)?;
        // Minimum and exact widths come from the stream encodings in checkpoint.rs.
        let state_bytes = u128::from(self.accounts) * 105 + u128::from(self.slots) * 65;
        ensure!(state_bytes == u128::from(state), "state size does not match the row counts");
        ensure!(
            self.codes <= code / 5 && (self.codes != 0 || code == 0),
            "code size does not match the object count"
        );
        ensure!((1..=MAX_BASE_BYTES).contains(&self.base.bytes), "invalid base length");
        Ok(())
    }
}

/// Read from an open directory. Only filenames generated here are passed to openat.
pub(super) struct Input {
    path: PathBuf,
    #[cfg(unix)]
    dir: File,
}

impl Input {
    pub(super) fn open(path: &Path) -> eyre::Result<Self> {
        #[cfg(unix)]
        {
            use rustix::fs::{open, Mode, OFlags};
            let dir =
                open(path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW, Mode::empty())
                    .wrap_err_with(|| format!("open checkpoint directory {}", path.display()))?;
            Ok(Self { path: path.into(), dir: dir.into() })
        }
        #[cfg(not(unix))]
        eyre::bail!("checkpoint import is unsupported on this platform")
    }

    fn file(&self, name: &str) -> eyre::Result<File> {
        #[cfg(unix)]
        {
            use rustix::fs::{openat, Mode, OFlags};
            let file = openat(
                &self.dir,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .wrap_err_with(|| format!("open checkpoint file {name}"))?;
            let file = File::from(file);
            ensure!(file.metadata()?.is_file(), "{name} must be a regular file");
            Ok(file)
        }
        #[cfg(not(unix))]
        eyre::bail!("checkpoint import is unsupported on this platform")
    }

    pub(super) fn manifest(&self, max_input_bytes: u64) -> eyre::Result<Manifest> {
        let file = self.file(MANIFEST)?;
        let len = file.metadata()?.len();
        let max_manifest = MAX_MANIFEST_BYTES.min(max_input_bytes);
        ensure!((1..=max_manifest).contains(&len), "invalid manifest length");
        let mut reader = BufReader::new(file.take(max_manifest + 1));
        let manifest: Manifest =
            serde_json::from_reader(&mut reader).wrap_err("decode manifest")?;
        ensure!(reader.get_ref().limit() == max_manifest + 1 - len, "manifest length changed");
        manifest.validate()?;
        let total = len +
            manifest.base.bytes +
            bytes_in(&manifest.state_chunks)? +
            bytes_in(&manifest.code_chunks)?;
        ensure!(
            total <= max_input_bytes,
            "checkpoint declares {total} bytes, above the {max_input_bytes} byte import budget"
        );
        let expected = 2 + manifest.state_chunks.len() + manifest.code_chunks.len();
        let actual = fs::read_dir(&self.path)?
            .take(expected + 1)
            .try_fold(0, |n, entry| entry.map(|_| n + 1))?;
        ensure!(actual == expected, "checkpoint file count does not match manifest");
        Ok(manifest)
    }

    pub(super) fn base<T: DeserializeOwned>(&self, manifest: &Manifest) -> eyre::Result<T> {
        let bytes = self.checked_bytes(BASE, &manifest.base)?;
        serde_json::from_slice(&bytes).wrap_err("decode base")
    }

    fn checked_bytes(&self, name: &str, digest: &FileDigest) -> eyre::Result<Vec<u8>> {
        let file = self.file(name)?;
        ensure!(file.metadata()?.len() == digest.bytes, "incorrect length for {name}");
        let mut bytes = Vec::with_capacity(digest.bytes as usize);
        file.take(digest.bytes + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == digest.bytes, "incorrect length for {name}");
        ensure!(
            B256::from_slice(&Sha256::digest(&bytes)) == digest.sha256,
            "SHA-256 mismatch for {name}"
        );
        Ok(bytes)
    }

    pub(super) fn stream<'a>(&'a self, stream: Stream, chunks: &'a [Chunk]) -> ChunkReader<'a> {
        ChunkReader { input: self, stream, chunks: chunks.iter(), current: Cursor::new(Vec::new()) }
    }
}

pub(super) struct ChunkReader<'a> {
    input: &'a Input,
    stream: Stream,
    chunks: std::slice::Iter<'a, Chunk>,
    current: Cursor<Vec<u8>>,
}

impl Read for ChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.current.position() == self.current.get_ref().len() as u64 {
            let Some(chunk) = self.chunks.next() else { return Ok(0) };
            let name = self.stream.name(chunk.index as usize);
            let bytes = self
                .input
                .checked_bytes(&name, &chunk.file)
                .map_err(|err| io::Error::other(format!("{err:#}")))?;
            self.current = Cursor::new(bytes);
        }
        self.current.read(buf)
    }
}

pub(super) struct ChunkWriter<'a> {
    path: &'a Path,
    stream: Stream,
    buffer: Vec<u8>,
    chunks: Vec<Chunk>,
}

impl<'a> ChunkWriter<'a> {
    pub(super) const fn new(path: &'a Path, stream: Stream) -> Self {
        Self { path, stream, buffer: Vec::new(), chunks: Vec::new() }
    }

    fn write_chunk(&mut self) -> io::Result<()> {
        let index = self.chunks.len();
        if index == MAX_CHUNKS {
            return Err(io::Error::other("checkpoint stream exceeds maximum chunk count"));
        }
        let name = self.stream.name(index);
        let mut file = File::create_new(self.path.join(name))?;
        file.write_all(&self.buffer)?;
        file.sync_all()?;
        self.chunks.push(Chunk {
            index: index as u32,
            file: FileDigest {
                bytes: self.buffer.len() as u64,
                sha256: B256::from_slice(&Sha256::digest(&self.buffer)),
            },
        });
        self.buffer.clear();
        Ok(())
    }

    pub(super) fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let count = bytes.len().min(CHUNK_BYTES - self.buffer.len());
            let (part, remaining) = bytes.split_at(count);
            self.buffer.extend_from_slice(part);
            bytes = remaining;
            if self.buffer.len() == CHUNK_BYTES {
                self.write_chunk()?;
            }
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> io::Result<Vec<Chunk>> {
        if !self.buffer.is_empty() {
            self.write_chunk()?;
        }
        Ok(self.chunks)
    }
}

pub(super) fn write_base(path: &Path, base: &impl Serialize) -> eyre::Result<FileDigest> {
    let path = path.join(BASE);
    write_json(&path, base, MAX_BASE_BYTES)?;
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let bytes = io::copy(&mut file, &mut hash)?;
    Ok(FileDigest { bytes, sha256: B256::from_slice(&hash.finalize()) })
}

pub(super) fn write_manifest(path: &Path, manifest: &Manifest) -> eyre::Result<()> {
    manifest.validate()?;
    write_json(&path.join(MANIFEST), manifest, MAX_MANIFEST_BYTES)
}

fn write_json(path: &Path, value: &impl Serialize, limit: u64) -> eyre::Result<()> {
    let mut out = BufWriter::new(File::create_new(path)?);
    serde_json::to_writer(&mut out, value)?;
    out.flush()?;
    ensure!(out.get_ref().metadata()?.len() <= limit, "{} exceeds its byte limit", path.display());
    Ok(out.get_ref().sync_all()?)
}

pub(super) struct Staging {
    owner: TempDir,
    pub path: PathBuf,
    parent: PathBuf,
}

impl Staging {
    pub(super) fn new(target: &Path) -> eyre::Result<Self> {
        match fs::symlink_metadata(target) {
            Ok(_) => return Err(eyre!("{} already exists", target.display())),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        let parent =
            target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let owner = tempfile::Builder::new().prefix(STAGING_PREFIX).tempdir_in(parent)?;
        let path = owner.path().join("data");
        fs::create_dir(&path)?;
        Ok(Self { owner, path, parent: parent.into() })
    }

    pub(super) fn publish(&self, target: &Path) -> eyre::Result<()> {
        sync_tree(&self.path)?;
        let source_parent = File::open(self.owner.path())?;
        source_parent.sync_all()?;
        rename_exclusive(&self.path, target)
            .wrap_err_with(|| format!("publish checkpoint at {}", target.display()))?;
        source_parent.sync_all()?;
        File::open(&self.parent)?.sync_all()?;
        Ok(())
    }
}

fn sync_tree(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            File::open(entry.path())?.sync_all()?;
        }
    }
    File::open(path)?.sync_all()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_exclusive(source: &Path, target: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, source, CWD, target, RenameFlags::NOREPLACE).map_err(Into::into)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_exclusive(_source: &Path, _target: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "checkpoint publication requires Linux or macOS",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom};

    #[test]
    fn streams_split_and_check_each_chunk() -> eyre::Result<()> {
        let root = tempfile::tempdir()?;
        let mut writer = ChunkWriter::new(root.path(), Stream::State);
        writer.write_all(&vec![42; CHUNK_BYTES - 2])?;
        writer.write_all(b"across the boundary")?;
        let chunks = writer.finish()?;
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].file.bytes, CHUNK_BYTES as u64);
        assert_eq!(chunks[1].file.bytes, 17);

        let input = Input::open(root.path())?;
        let mut actual = Vec::new();
        input.stream(Stream::State, &chunks).read_to_end(&mut actual)?;
        assert_eq!(&actual[CHUNK_BYTES - 2..], b"across the boundary");

        let path = root.path().join(Stream::State.name(1));
        let mut second = File::options().write(true).open(path)?;
        second.seek(SeekFrom::Start(0))?;
        second.write_all(b"X")?;
        let err = input.stream(Stream::State, &chunks).read_to_end(&mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch for state-00000001.bin"));
        Ok(())
    }
}
