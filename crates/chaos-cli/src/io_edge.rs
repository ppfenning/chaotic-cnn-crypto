use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use chaos_core::{
    AeadSession, CHUNK_SIZE, CoreError, EncryptedChunk, MapRegistry, MemHardParams, TAG_LEN,
};
use chaos_kem::{
    KemMode, decode_encrypted_secret_key, decode_public_key, decode_secret_key,
    decode_symmetric_key, encode_encrypted_secret_key, encode_public_key, encode_secret_key,
    encode_symmetric_key, is_encrypted_secret_key_pem, keygen_from_seed,
    peek_encrypted_secret_key_kdf_params,
};
use chaos_shield::{
    QuadSecretKey, ShieldAeadSession, ShieldError, ShieldStreamProfile,
    decode_encrypted_quad_secret_key, decode_quad_public_key, decode_quad_secret_key,
    encode_encrypted_quad_secret_key, encode_quad_public_key, encode_quad_secret_key,
    is_encrypted_quad_secret_key_pem, is_quad_public_key_pem, is_quad_secret_key_pem,
    peek_encrypted_quad_secret_key_kdf_params, quad_keygen_from_seed,
};
use zeroize::{Zeroize, Zeroizing};

use crate::wire::{
    CliError, DecryptKey, EncryptKey, KdfLimits, MAX_RECIPE_LEN, MIN_RECIPE_LEN, NONCE_LEN,
    WIRE_MAGIC, WireHeader, WireMode, derive_decrypt_key_with_limits, inspect_header,
    prepare_encrypt_header,
};

/// Keygen mode selector for the CLI edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeygenMode {
    Symmetric,
    Kem(KemMode),
    ShieldedPq,
}

/// Passphrase input source for the thin CLI edge.
#[derive(Clone, Copy, Debug)]
pub enum PassphraseSource<'a> {
    File(&'a Path),
    Env(&'a str),
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), CliError> {
    // FP bend: thin imperative OS entropy edge via getrandom.
    getrandom::getrandom(buf).map_err(|err| CliError::Entropy(err.to_string()))
}

fn io_err(err: io::Error) -> CliError {
    CliError::Io(err.to_string())
}

fn read_passphrase(source: PassphraseSource<'_>) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let bytes = match source {
        PassphraseSource::File(path) => {
            let mut raw = Zeroizing::new(fs::read(path).map_err(io_err)?);
            if raw.ends_with(b"\n") {
                let _ = raw.pop();
            }
            if raw.ends_with(b"\r") {
                let _ = raw.pop();
            }
            raw
        }
        PassphraseSource::Env(var) => {
            // FP bend: thin imperative environment variable read at CLI edge.
            let val = Zeroizing::new(std::env::var(var).map_err(|_| {
                CliError::InvalidArguments(format!(
                    "passphrase environment variable '{var}' is not set or invalid UTF-8"
                ))
            })?);
            Zeroizing::new(val.as_bytes().to_vec())
        }
    };

    if bytes.is_empty() {
        return Err(CliError::InvalidArguments(
            "passphrase must not be empty".to_string(),
        ));
    }
    Ok(bytes)
}

fn append_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn write_secret_file(path: &Path, contents: &str) -> Result<(), CliError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path).map_err(io_err)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        file.set_permissions(perms).map_err(io_err)?;
    }

    file.write_all(contents.as_bytes()).map_err(io_err)?;
    file.flush().map_err(io_err)?;
    Ok(())
}

/// Generate a keypair (or symmetric key) using OS entropy and write armored key files.
pub fn run_keygen(
    mode: KeygenMode,
    out_base: &Path,
    passphrase: Option<PassphraseSource<'_>>,
    kdf_params: MemHardParams,
) -> Result<(), CliError> {
    let key_path = append_suffix(out_base, ".key");
    match mode {
        KeygenMode::Symmetric => {
            if passphrase.is_some() {
                return Err(CliError::InvalidArguments(
                    "passphrase protection is only supported for asymmetric keygen modes"
                        .to_string(),
                ));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            fill_os_random(&mut *key)?;
            let pem = Zeroizing::new(encode_symmetric_key(&key));
            write_secret_file(&key_path, &pem)?;
        }
        KeygenMode::Kem(kem_mode) => {
            let mut seed = Zeroizing::new([0u8; 64]);
            fill_os_random(&mut *seed)?;
            let (pk, sk) = keygen_from_seed(kem_mode, &seed);
            let sk_pem = match passphrase {
                Some(pass_src) => {
                    let pass_bytes = read_passphrase(pass_src)?;
                    let mut salt = [0u8; 32];
                    fill_os_random(&mut salt)?;
                    let mut nonce = [0u8; NONCE_LEN];
                    fill_os_random(&mut nonce)?;
                    Zeroizing::new(encode_encrypted_secret_key(
                        &sk,
                        &pass_bytes,
                        &salt,
                        &nonce,
                        kdf_params,
                    )?)
                }
                None => Zeroizing::new(encode_secret_key(&sk)),
            };
            let pk_pem = encode_public_key(&pk);
            write_secret_file(&key_path, &sk_pem)?;
            let pub_path = append_suffix(out_base, ".pub");
            fs::write(&pub_path, pk_pem.as_bytes()).map_err(io_err)?;
        }
        KeygenMode::ShieldedPq => {
            let mut seed = Zeroizing::new([0u8; 64]);
            fill_os_random(&mut *seed)?;
            let (pk, sk) = quad_keygen_from_seed(&seed);
            let sk_pem = match passphrase {
                Some(pass_src) => {
                    let pass_bytes = read_passphrase(pass_src)?;
                    let mut salt = [0u8; 32];
                    fill_os_random(&mut salt)?;
                    let mut nonce = [0u8; NONCE_LEN];
                    fill_os_random(&mut nonce)?;
                    Zeroizing::new(encode_encrypted_quad_secret_key(
                        &sk,
                        &pass_bytes,
                        &salt,
                        &nonce,
                        kdf_params,
                    )?)
                }
                None => Zeroizing::new(encode_quad_secret_key(&sk)),
            };
            let pk_pem = encode_quad_public_key(&pk);
            write_secret_file(&key_path, &sk_pem)?;
            let pub_path = append_suffix(out_base, ".pub");
            fs::write(&pub_path, pk_pem.as_bytes()).map_err(io_err)?;
        }
    }
    Ok(())
}

/// Sibling temporary file guard that removes the temp file on drop unless committed.
struct AtomicOutput {
    tmp_path: PathBuf,
    final_path: PathBuf,
    writer: Option<BufWriter<File>>,
    committed: bool,
}

impl AtomicOutput {
    fn create(final_path: &Path) -> Result<Self, CliError> {
        let mut rand_bytes = [0u8; 8];
        fill_os_random(&mut rand_bytes)?;
        let suffix = u64::from_le_bytes(rand_bytes);
        let parent = final_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_name = format!(".ergodic-tmp-{}-{suffix:016x}", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(io_err)?;

        Ok(Self {
            tmp_path,
            final_path: final_path.to_path_buf(),
            writer: Some(BufWriter::new(file)),
            committed: false,
        })
    }

    fn writer_mut(&mut self) -> Result<&mut BufWriter<File>, CliError> {
        self.writer
            .as_mut()
            .ok_or_else(|| CliError::Io("output already closed".to_string()))
    }

    fn commit(mut self) -> Result<(), CliError> {
        if let Some(mut w) = self.writer.take() {
            w.flush().map_err(io_err)?;
            drop(w);
        }
        fs::rename(&self.tmp_path, &self.final_path).map_err(io_err)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicOutput {
    fn drop(&mut self) {
        let _ = self.writer.take();
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Read up to `buf.len()` bytes, looping over short reads and `EINTR` until full or EOF.
fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, CliError> {
    let mut total = 0usize;
    while total < buf.len() {
        let Some(slice) = buf.get_mut(total..) else {
            break;
        };
        match reader.read(slice) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_err(err)),
        }
    }
    Ok(total)
}

fn read_exact_header_bytes<R: Read>(reader: &mut R) -> Result<(WireHeader, Vec<u8>), CliError> {
    let mut prefix = [0u8; 7];
    let n = read_full(reader, &mut prefix)?;
    if n < 7 {
        return Err(CliError::InvalidHeader);
    }
    if prefix.get(..5) != Some(WIRE_MAGIC.as_slice()) {
        return Err(CliError::InvalidHeader);
    }
    let mode = WireMode::from_byte(prefix[5])?;
    let map_count = prefix[6] as usize;
    if !(MIN_RECIPE_LEN..=MAX_RECIPE_LEN).contains(&map_count) {
        return Err(CliError::InvalidRecipe);
    }

    let mut recipe_and_cap_len = vec![0u8; map_count + 2];
    if read_full(reader, &mut recipe_and_cap_len)? < recipe_and_cap_len.len() {
        return Err(CliError::InvalidHeader);
    }

    let cap_len_bytes: [u8; 2] = recipe_and_cap_len
        .get(map_count..map_count + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or(CliError::InvalidHeader)?;
    let cap_len = u16::from_le_bytes(cap_len_bytes) as usize;
    if cap_len != mode.expected_capsule_len() {
        return Err(CliError::InvalidHeader);
    }

    let mut cap_and_nonce = vec![0u8; cap_len + NONCE_LEN];
    if read_full(reader, &mut cap_and_nonce)? < cap_and_nonce.len() {
        return Err(CliError::InvalidHeader);
    }

    let mut raw = Vec::with_capacity(7 + recipe_and_cap_len.len() + cap_and_nonce.len());
    raw.extend_from_slice(&prefix);
    raw.extend_from_slice(&recipe_and_cap_len);
    raw.extend_from_slice(&cap_and_nonce);

    let (header, consumed) = WireHeader::decode_prefix(&raw)?;
    if consumed != raw.len() {
        return Err(CliError::InvalidHeader);
    }
    Ok((header, raw))
}

fn stream_encrypt<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    header_bytes: &[u8],
    mut session: AeadSession,
) -> Result<(), CliError> {
    writer.write_all(header_bytes).map_err(io_err)?;

    // FP bend: thin imperative 64 KiB streaming read/seal/write loop with 1-byte EOF lookahead
    // so exact 65,536-byte inputs emit a single final chunk without a spurious empty trailer.
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE + 1]);
    let mut pending = 0usize;
    let mut chunk_index = 0u64;

    loop {
        let filled = {
            let tail = buf
                .get_mut(pending..)
                .ok_or_else(|| CliError::Io("buffer slice error".to_string()))?;
            pending + read_full(reader, tail)?
        };

        let is_final = filled <= CHUNK_SIZE;
        let chunk_len = if is_final { filled } else { CHUNK_SIZE };
        let plaintext = buf
            .get(..chunk_len)
            .ok_or_else(|| CliError::Io("buffer slice error".to_string()))?;

        let (next_session, chunk) = session.seal_chunk(chunk_index, is_final, plaintext)?;
        session = next_session;

        let len_le = (chunk.ciphertext.len() as u32).to_le_bytes();
        writer.write_all(&len_le).map_err(io_err)?;
        writer.write_all(&[u8::from(chunk.is_final)]).map_err(io_err)?;
        writer.write_all(&chunk.ciphertext).map_err(io_err)?;
        writer.write_all(&chunk.tag).map_err(io_err)?;

        if is_final {
            buf.zeroize();
            writer.flush().map_err(io_err)?;
            return Ok(());
        }

        if let Some(&lookahead) = buf.get(CHUNK_SIZE) {
            if let Some(first) = buf.first_mut() {
                *first = lookahead;
            }
            pending = 1;
        } else {
            pending = 0;
        }
        chunk_index = chunk_index.wrapping_add(1);
    }
}

fn stream_decrypt<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut session: AeadSession,
) -> Result<(), CliError> {
    // FP bend: thin imperative 64 KiB streaming read/verify/write loop.
    // Every chunk is authenticated via AeadSession::open_chunk before any byte is written.
    let mut chunk_index = 0u64;
    let mut frame_hdr = [0u8; 5];

    loop {
        let hdr_read = read_full(reader, &mut frame_hdr)?;
        if hdr_read < 5 {
            return Err(CliError::Core(CoreError::TruncatedStream));
        }

        let len_bytes: [u8; 4] = frame_hdr
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(CliError::InvalidHeader)?;
        let chunk_len = u32::from_le_bytes(len_bytes) as usize;
        if chunk_len > CHUNK_SIZE {
            return Err(CliError::Core(CoreError::InvalidChunkLength));
        }

        let is_final = match frame_hdr[4] {
            0 => false,
            1 => true,
            _ => return Err(CliError::Core(CoreError::InvalidHeader)),
        };

        let mut ct = vec![0u8; chunk_len];
        if read_full(reader, &mut ct)? < chunk_len {
            return Err(CliError::Core(CoreError::TruncatedStream));
        }

        let mut tag = [0u8; TAG_LEN];
        if read_full(reader, &mut tag)? < TAG_LEN {
            return Err(CliError::Core(CoreError::TruncatedStream));
        }

        let chunk = EncryptedChunk {
            is_final,
            ciphertext: ct,
            tag,
        };
        let (next_session, mut plaintext) = session.open_chunk(chunk_index, &chunk)?;
        session = next_session;

        let write_res = writer.write_all(&plaintext);
        plaintext.zeroize();
        write_res.map_err(io_err)?;

        if is_final {
            let mut trailing = [0u8; 1];
            let extra = read_full(reader, &mut trailing)?;
            if extra > 0 {
                return Err(CliError::Core(CoreError::TrailingBytes));
            }
            writer.flush().map_err(io_err)?;
            return Ok(());
        }

        chunk_index = chunk_index.wrapping_add(1);
    }
}

fn stream_encrypt_shielded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    header_bytes: &[u8],
    mut session: ShieldAeadSession,
) -> Result<(), CliError> {
    writer.write_all(header_bytes).map_err(io_err)?;

    // FP bend: thin imperative 64 KiB streaming read/seal/write loop with 1-byte EOF lookahead
    // matching `shield_seal_payload` chunk framing `[len_le: u32, is_final: u8, frame_body]`.
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE + 1]);
    let mut pending = 0usize;
    let mut chunk_index = 0u64;

    loop {
        let filled = {
            let tail = buf
                .get_mut(pending..)
                .ok_or_else(|| CliError::Io("buffer slice error".to_string()))?;
            pending + read_full(reader, tail)?
        };

        let is_final = filled <= CHUNK_SIZE;
        let chunk_len = if is_final { filled } else { CHUNK_SIZE };
        let plaintext = buf
            .get(..chunk_len)
            .ok_or_else(|| CliError::Io("buffer slice error".to_string()))?;

        let (next_session, frame_body) = session.seal_chunk(chunk_index, is_final, plaintext)?;
        session = next_session;

        let len_le = (chunk_len as u32).to_le_bytes();
        writer.write_all(&len_le).map_err(io_err)?;
        writer.write_all(&[u8::from(is_final)]).map_err(io_err)?;
        writer.write_all(&frame_body).map_err(io_err)?;

        if is_final {
            buf.zeroize();
            writer.flush().map_err(io_err)?;
            return Ok(());
        }

        if let Some(&lookahead) = buf.get(CHUNK_SIZE) {
            if let Some(first) = buf.first_mut() {
                *first = lookahead;
            }
            pending = 1;
        } else {
            pending = 0;
        }
        chunk_index = chunk_index.wrapping_add(1);
    }
}

fn stream_decrypt_shielded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    profile: ShieldStreamProfile,
    mut session: ShieldAeadSession,
) -> Result<(), CliError> {
    // FP bend: thin imperative 64 KiB streaming read/verify/write loop for shielded AEAD.
    // Every chunk is authenticated via ShieldAeadSession::open_chunk (outer Poly1305 first)
    // before any plaintext byte is written.
    let extra = profile.extra_len();
    let mut chunk_index = 0u64;
    let mut frame_hdr = [0u8; 5];

    loop {
        let hdr_read = read_full(reader, &mut frame_hdr)?;
        if hdr_read < 5 {
            return Err(CliError::Shield(ShieldError::TruncatedStream));
        }

        let len_bytes: [u8; 4] = frame_hdr
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(CliError::InvalidHeader)?;
        let pt_len = u32::from_le_bytes(len_bytes) as usize;
        if pt_len > CHUNK_SIZE {
            return Err(CliError::Shield(ShieldError::InvalidChunkLength));
        }

        let is_final = match frame_hdr[4] {
            0 => false,
            1 => true,
            _ => return Err(CliError::Shield(ShieldError::InvalidHeader)),
        };

        let body_len = pt_len
            .checked_add(extra)
            .ok_or(CliError::Shield(ShieldError::InvalidChunkLength))?;
        let mut frame_body = vec![0u8; body_len];
        if read_full(reader, &mut frame_body)? < body_len {
            return Err(CliError::Shield(ShieldError::TruncatedStream));
        }

        let (next_session, mut plaintext) =
            session.open_chunk(chunk_index, is_final, &frame_body)?;
        session = next_session;

        let write_res = writer.write_all(&plaintext);
        plaintext.zeroize();
        write_res.map_err(io_err)?;

        if is_final {
            let mut trailing = [0u8; 1];
            let extra_bytes = read_full(reader, &mut trailing)?;
            if extra_bytes > 0 {
                return Err(CliError::Shield(ShieldError::TrailingBytes));
            }
            writer.flush().map_err(io_err)?;
            return Ok(());
        }

        chunk_index = chunk_index.wrapping_add(1);
    }
}

/// Key source for CLI encryption.
pub enum EncryptKeySource<'a> {
    RecipientPath {
        path: &'a Path,
        shielded: bool,
        pure_chaos: bool,
        fast_stream: bool,
    },
    SymmetricPath {
        path: &'a Path,
        shielded: bool,
        fast_stream: bool,
    },
    Passphrase {
        source: PassphraseSource<'a>,
        params: MemHardParams,
        shielded: bool,
        fast_stream: bool,
    },
}

/// Key source for CLI decryption.
pub enum DecryptKeySource<'a> {
    IdentityPath {
        path: &'a Path,
        passphrase: Option<PassphraseSource<'a>>,
    },
    SymmetricPath(&'a Path),
    Passphrase(PassphraseSource<'a>),
}

/// Stream-encrypt from `input` (or stdin) to `output` (or stdout).
pub fn run_encrypt(
    key_source: EncryptKeySource<'_>,
    recipe: &[u8],
    input: Option<&Path>,
    output: Option<&Path>,
) -> Result<(), CliError> {
    let registry = MapRegistry::default();
    let mut nonce = [0u8; NONCE_LEN];
    fill_os_random(&mut nonce)?;
    let mut eph_seed = Zeroizing::new([0u8; 64]);
    fill_os_random(&mut *eph_seed)?;

    let (header, payload_key) = match key_source {
        EncryptKeySource::RecipientPath {
            path,
            shielded,
            pure_chaos,
            fast_stream,
        } => {
            let pem = fs::read_to_string(path).map_err(io_err)?;
            if is_quad_public_key_pem(&pem) {
                if pure_chaos {
                    return Err(CliError::InvalidArguments(
                        "--pure-chaos cannot be used with a shielded-pq recipient public key"
                            .to_string(),
                    ));
                }
                let pk = decode_quad_public_key(&pem)?;
                let profile = if fast_stream {
                    ShieldStreamProfile::FastChaCha
                } else {
                    ShieldStreamProfile::Cascade
                };
                prepare_encrypt_header(
                    EncryptKey::ShieldedRecipient { pk: &pk, profile },
                    recipe,
                    nonce,
                    &eph_seed,
                )?
            } else {
                if fast_stream {
                    return Err(CliError::InvalidArguments(
                        "--fast-stream is only supported with shielded modes (shielded-pq recipient or shielded passphrase)"
                            .to_string(),
                    ));
                }
                if shielded {
                    return Err(CliError::InvalidArguments(
                        "--shielded with --recipient requires a shielded-pq public key (generate with `ergodic keygen`)"
                            .to_string(),
                    ));
                }
                let pk = decode_public_key(&pem)?;
                prepare_encrypt_header(EncryptKey::Recipient(&pk), recipe, nonce, &eph_seed)?
            }
        }
        EncryptKeySource::SymmetricPath {
            path,
            shielded,
            fast_stream,
        } => {
            if fast_stream {
                return Err(CliError::InvalidArguments(
                    "--fast-stream is not supported with --symmetric; use --shielded without --fast-stream for shielded symmetric cascade"
                        .to_string(),
                ));
            }
            let pem = Zeroizing::new(fs::read_to_string(path).map_err(io_err)?);
            let sym = Zeroizing::new(decode_symmetric_key(&pem)?);
            let key = if shielded {
                EncryptKey::ShieldedSymmetric(&sym)
            } else {
                EncryptKey::Symmetric(&sym)
            };
            prepare_encrypt_header(key, recipe, nonce, &eph_seed)?
        }
        EncryptKeySource::Passphrase {
            source,
            params,
            shielded,
            fast_stream,
        } => {
            if fast_stream && !shielded {
                return Err(CliError::InvalidArguments(
                    "--fast-stream requires --shielded for passphrase encryption".to_string(),
                ));
            }
            let passphrase = read_passphrase(source)?;
            let mut salt = [0u8; 32];
            fill_os_random(&mut salt)?;
            let key = if shielded {
                let profile = if fast_stream {
                    ShieldStreamProfile::FastChaCha
                } else {
                    ShieldStreamProfile::Cascade
                };
                EncryptKey::ShieldedPassphrase {
                    passphrase,
                    salt,
                    params,
                    profile,
                }
            } else {
                EncryptKey::Passphrase {
                    passphrase,
                    salt,
                    params,
                }
            };
            prepare_encrypt_header(key, recipe, nonce, &eph_seed)?
        }
    };

    let header_bytes = header.encode()?;

    enum EncryptSession {
        PureChaos(AeadSession),
        Shielded(ShieldAeadSession),
    }

    let session = match header.mode.shield_profile() {
        None => EncryptSession::PureChaos(AeadSession::new(
            &payload_key,
            &nonce,
            &header_bytes,
            &header.recipe,
            &registry,
        )?),
        Some(profile) => EncryptSession::Shielded(ShieldAeadSession::new(
            profile,
            &payload_key,
            &nonce,
            &header_bytes,
            &header.recipe,
            &registry,
        )?),
    };

    fn run_stream<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        header_bytes: &[u8],
        session: EncryptSession,
    ) -> Result<(), CliError> {
        match session {
            EncryptSession::PureChaos(s) => stream_encrypt(reader, writer, header_bytes, s),
            EncryptSession::Shielded(s) => stream_encrypt_shielded(reader, writer, header_bytes, s),
        }
    }

    match (input, output) {
        (Some(in_path), Some(out_path)) => {
            let mut reader = BufReader::new(File::open(in_path).map_err(io_err)?);
            let mut atomic = AtomicOutput::create(out_path)?;
            run_stream(&mut reader, atomic.writer_mut()?, &header_bytes, session)?;
            atomic.commit()
        }
        (Some(in_path), None) => {
            let mut reader = BufReader::new(File::open(in_path).map_err(io_err)?);
            let stdout = io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            run_stream(&mut reader, &mut writer, &header_bytes, session)
        }
        (None, Some(out_path)) => {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            let mut atomic = AtomicOutput::create(out_path)?;
            run_stream(&mut reader, atomic.writer_mut()?, &header_bytes, session)?;
            atomic.commit()
        }
        (None, None) => {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            let stdout = io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            run_stream(&mut reader, &mut writer, &header_bytes, session)
        }
    }
}

/// Stream-decrypt from `input` (or stdin) to `output` (or stdout) under `kdf_limits`.
///
/// Validates header, KDF DoS bounds, key/mode compatibility, and AEAD initialization before creating
/// any output file, and writes file output atomically via a sibling temp file so failures never leave
/// partial plaintext at `output`.
pub fn run_decrypt(
    key_source: DecryptKeySource<'_>,
    kdf_limits: KdfLimits,
    input: Option<&Path>,
    output: Option<&Path>,
) -> Result<(), CliError> {
    let registry = MapRegistry::default();

    enum LoadedDecryptKey {
        Symmetric(Zeroizing<[u8; 32]>),
        Identity(Box<chaos_kem::SecretKey>),
        ShieldedIdentity(Box<QuadSecretKey>),
        Passphrase(Zeroizing<Vec<u8>>),
    }

    let loaded_key = match key_source {
        DecryptKeySource::IdentityPath { path, passphrase } => {
            let pem = Zeroizing::new(fs::read_to_string(path).map_err(io_err)?);
            if is_encrypted_quad_secret_key_pem(&pem) {
                let pass_src = passphrase.ok_or(CliError::PassphraseRequired)?;
                let params = peek_encrypted_quad_secret_key_kdf_params(&pem)?;
                kdf_limits.check(params)?;
                let pass_bytes = read_passphrase(pass_src)?;
                let sk = decode_encrypted_quad_secret_key(&pem, &pass_bytes)?;
                LoadedDecryptKey::ShieldedIdentity(Box::new(sk))
            } else if is_quad_secret_key_pem(&pem) {
                let sk = decode_quad_secret_key(&pem)?;
                LoadedDecryptKey::ShieldedIdentity(Box::new(sk))
            } else if is_encrypted_secret_key_pem(&pem) {
                let pass_src = passphrase.ok_or(CliError::PassphraseRequired)?;
                let params = peek_encrypted_secret_key_kdf_params(&pem)?;
                kdf_limits.check(params)?;
                let pass_bytes = read_passphrase(pass_src)?;
                let sk = decode_encrypted_secret_key(&pem, &pass_bytes)?;
                LoadedDecryptKey::Identity(Box::new(sk))
            } else {
                let sk = decode_secret_key(&pem)?;
                LoadedDecryptKey::Identity(Box::new(sk))
            }
        }
        DecryptKeySource::SymmetricPath(path) => {
            let pem = Zeroizing::new(fs::read_to_string(path).map_err(io_err)?);
            LoadedDecryptKey::Symmetric(Zeroizing::new(decode_symmetric_key(&pem)?))
        }
        DecryptKeySource::Passphrase(pass_src) => {
            LoadedDecryptKey::Passphrase(read_passphrase(pass_src)?)
        }
    };

    let key_ref = match &loaded_key {
        LoadedDecryptKey::Symmetric(sym) => DecryptKey::Symmetric(sym),
        LoadedDecryptKey::Identity(sk) => DecryptKey::Identity(sk),
        LoadedDecryptKey::ShieldedIdentity(sk) => DecryptKey::ShieldedIdentity(sk),
        LoadedDecryptKey::Passphrase(pass) => DecryptKey::Passphrase(pass.clone()),
    };

    fn decrypt_from_reader<R: Read>(
        reader: &mut R,
        key_ref: DecryptKey<'_>,
        kdf_limits: KdfLimits,
        registry: &MapRegistry,
        output: Option<&Path>,
    ) -> Result<(), CliError> {
        let (header, header_bytes) = read_exact_header_bytes(reader)?;
        let payload_key = derive_decrypt_key_with_limits(&header, key_ref, kdf_limits)?;

        enum DecryptSession {
            PureChaos(AeadSession),
            Shielded(ShieldStreamProfile, ShieldAeadSession),
        }

        let session = match header.mode.shield_profile() {
            None => DecryptSession::PureChaos(AeadSession::new(
                &payload_key,
                &header.nonce,
                &header_bytes,
                &header.recipe,
                registry,
            )?),
            Some(profile) => DecryptSession::Shielded(
                profile,
                ShieldAeadSession::new(
                    profile,
                    &payload_key,
                    &header.nonce,
                    &header_bytes,
                    &header.recipe,
                    registry,
                )?,
            ),
        };

        fn run_stream<R: Read, W: Write>(
            reader: &mut R,
            writer: &mut W,
            session: DecryptSession,
        ) -> Result<(), CliError> {
            match session {
                DecryptSession::PureChaos(s) => stream_decrypt(reader, writer, s),
                DecryptSession::Shielded(profile, s) => {
                    stream_decrypt_shielded(reader, writer, profile, s)
                }
            }
        }

        match output {
            Some(out_path) => {
                let mut atomic = AtomicOutput::create(out_path)?;
                run_stream(reader, atomic.writer_mut()?, session)?;
                atomic.commit()
            }
            None => {
                let stdout = io::stdout();
                let mut writer = BufWriter::new(stdout.lock());
                run_stream(reader, &mut writer, session)
            }
        }
    }

    match input {
        Some(in_path) => {
            let mut reader = BufReader::new(File::open(in_path).map_err(io_err)?);
            decrypt_from_reader(&mut reader, key_ref, kdf_limits, &registry, output)
        }
        None => {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            decrypt_from_reader(&mut reader, key_ref, kdf_limits, &registry, output)
        }
    }
}

/// Inspect a `CCNN\x01` ciphertext header from `input` (or stdin) and return formatted metadata.
pub fn run_inspect(input: Option<&Path>) -> Result<String, CliError> {
    let header = match input {
        Some(in_path) => {
            let mut reader = BufReader::new(File::open(in_path).map_err(io_err)?);
            let (hdr, _) = read_exact_header_bytes(&mut reader)?;
            hdr
        }
        None => {
            let stdin = io::stdin();
            let mut reader = BufReader::new(stdin.lock());
            let (hdr, _) = read_exact_header_bytes(&mut reader)?;
            hdr
        }
    };
    Ok(inspect_header(&header))
}
