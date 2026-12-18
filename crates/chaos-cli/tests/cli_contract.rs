use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use chaos_cli::wire::{
    CliError, DecryptKey, EncryptKey, PASSPHRASE_CAPSULE_LEN, WireHeader, WireMode, decrypt_bytes,
    encrypt_bytes_with_entropy, inspect_header, kdf_params_from_mib, parse_map_recipe,
    resolve_decrypt_key,
};
use chaos_core::{CHUNK_SIZE, CoreError, MapRegistry, MemHardParams, TAG_LEN};
use chaos_kem::{KemMode, keygen_from_seed};
use zeroize::Zeroizing;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "chaos-cli-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn pure_wire_roundtrip_all_four_modes_and_custom_recipe() {
    let recipe = parse_map_recipe("henon,tinkerbell,chirikov").expect("valid custom recipe");
    assert_eq!(recipe, vec![0x01, 0x04, 0x06]);

    let registry = MapRegistry::default();
    let nonce = [0x42u8; 24];
    let eph_seed = [0x99u8; 64];
    let sym_key = [0x11u8; 32];
    let payload = b"pure-chaos wire contract payload across all 4 modes";

    // 1. Symmetric
    let sym_ct = encrypt_bytes_with_entropy(
        EncryptKey::Symmetric(&sym_key),
        &recipe,
        &registry,
        nonce,
        &eph_seed,
        payload,
    )
    .expect("symmetric encrypt");
    let (sym_hdr, _) = WireHeader::decode_prefix(&sym_ct).expect("decode symmetric header");
    assert_eq!(sym_hdr.mode, WireMode::Symmetric);
    assert_eq!(sym_hdr.recipe, recipe);
    assert!(sym_hdr.capsule.is_empty());
    assert_eq!(sym_hdr.nonce, nonce);
    let sym_info = inspect_header(&sym_hdr);
    assert!(sym_info.contains("symmetric"));
    assert!(sym_info.contains("henon,tinkerbell,chirikov"));
    let sym_pt = decrypt_bytes(DecryptKey::Symmetric(&sym_key), &registry, &sym_ct)
        .expect("symmetric decrypt");
    assert_eq!(sym_pt, payload);

    // 2. Chebyshev, 3. Lattes, 4. HybridChaos
    let modes = [
        (KemMode::Chebyshev, WireMode::Chebyshev, "chebyshev"),
        (KemMode::Lattes, WireMode::Lattes, "lattes"),
        (KemMode::HybridChaos, WireMode::HybridChaos, "hybrid-chaos"),
    ];
    for (idx, (kem_mode, wire_mode, label)) in modes.into_iter().enumerate() {
        let mut seed = [0x33u8; 64];
        seed[0] = idx as u8 + 1;
        let (pk, sk) = keygen_from_seed(kem_mode, &seed);

        let ct = encrypt_bytes_with_entropy(
            EncryptKey::Recipient(&pk),
            &recipe,
            &registry,
            nonce,
            &eph_seed,
            payload,
        )
        .expect("asymmetric encrypt");

        let (hdr, hdr_len) = WireHeader::decode_prefix(&ct).expect("decode header");
        assert_eq!(hdr.mode, wire_mode);
        assert_eq!(hdr.recipe, recipe);
        assert_eq!(hdr.nonce, nonce);
        assert_eq!(hdr.encode().expect("re-encode header").len(), hdr_len);

        let info = inspect_header(&hdr);
        assert!(info.contains(label));
        assert!(info.contains("henon,tinkerbell,chirikov"));

        let pt = decrypt_bytes(DecryptKey::Identity(&sk), &registry, &ct)
            .expect("asymmetric decrypt");
        assert_eq!(pt, payload);
    }
}

#[test]
fn pure_wire_mode_mismatch_returns_typed_error() {
    let recipe = parse_map_recipe("henon,chirikov").expect("valid recipe");
    let registry = MapRegistry::default();
    let nonce = [0x24u8; 24];
    let eph_seed = [0x55u8; 64];
    let sym_key = [0x77u8; 32];

    let (hybrid_pk, _hybrid_sk) = keygen_from_seed(KemMode::HybridChaos, &[0x10u8; 64]);
    let (_cheb_pk, cheb_sk) = keygen_from_seed(KemMode::Chebyshev, &[0x20u8; 64]);

    let hybrid_ct = encrypt_bytes_with_entropy(
        EncryptKey::Recipient(&hybrid_pk),
        &recipe,
        &registry,
        nonce,
        &eph_seed,
        b"mode mismatch test",
    )
    .expect("hybrid encrypt");

    // Passing a Chebyshev secret key to decrypt a HybridChaos ciphertext -> ModeMismatch
    assert_eq!(
        decrypt_bytes(DecryptKey::Identity(&cheb_sk), &registry, &hybrid_ct),
        Err(CliError::ModeMismatch)
    );

    // Passing a symmetric key to decrypt an asymmetric ciphertext -> ModeMismatch
    assert_eq!(
        decrypt_bytes(DecryptKey::Symmetric(&sym_key), &registry, &hybrid_ct),
        Err(CliError::ModeMismatch)
    );

    // Passing an asymmetric secret key to decrypt a symmetric ciphertext -> ModeMismatch
    let sym_ct = encrypt_bytes_with_entropy(
        EncryptKey::Symmetric(&sym_key),
        &recipe,
        &registry,
        nonce,
        &eph_seed,
        b"symmetric payload",
    )
    .expect("symmetric encrypt");
    assert_eq!(
        decrypt_bytes(DecryptKey::Identity(&cheb_sk), &registry, &sym_ct),
        Err(CliError::ModeMismatch)
    );
}

#[test]
fn cli_keygen_encrypt_inspect_decrypt_150kib_and_pipes() {
    let dir = TempDir::new("e2e");
    let bin = env!("CARGO_BIN_EXE_ergodic");
    let id_base = dir.path.join("id");
    let key_path = dir.path.join("id.key");
    let pub_path = dir.path.join("id.pub");

    // 1. Keygen (hybrid-chaos)
    let status = Command::new(bin)
        .args(["keygen", "--kem", "hybrid-chaos", "-o"])
        .arg(&id_base)
        .status()
        .expect("run ergodic keygen");
    assert!(status.success(), "keygen failed");
    assert!(key_path.exists(), "id.key missing");
    assert!(pub_path.exists(), "id.pub missing");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).expect("stat id.key").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "id.key must have 0o600 permissions");
    }

    // 2. 150 KiB binary payload (> 2 chunks)
    let payload: Vec<u8> = (0_usize..(150 * 1024))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let in_path = dir.path.join("plain.bin");
    let ct_path = dir.path.join("cipher.erg");
    let out_path = dir.path.join("recovered.bin");
    fs::write(&in_path, &payload).expect("write input");

    // 3. Encrypt with custom --maps
    let status = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(&pub_path)
        .args(["--maps", "henon,ikeda,chirikov", "-i"])
        .arg(&in_path)
        .arg("-o")
        .arg(&ct_path)
        .status()
        .expect("run ergodic encrypt");
    assert!(status.success(), "encrypt failed");

    // 4. Inspect
    let inspect_out = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&ct_path)
        .output()
        .expect("run ergodic inspect");
    assert!(inspect_out.status.success(), "inspect failed");
    let inspect_text = String::from_utf8(inspect_out.stdout).expect("utf8 inspect output");
    assert!(inspect_text.contains("hybrid-chaos"));
    assert!(inspect_text.contains("henon,ikeda,chirikov"));

    // 5. Decrypt to file
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("-i")
        .arg(&ct_path)
        .arg("-o")
        .arg(&out_path)
        .status()
        .expect("run ergodic decrypt");
    assert!(status.success(), "decrypt failed");
    assert_eq!(fs::read(&out_path).expect("read decrypted"), payload);

    // 6. Stdin/stdout pipe round-trip (exact 64 KiB boundary + extra)
    let pipe_payload = vec![0xABu8; CHUNK_SIZE];
    let mut enc_child = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(&pub_path)
        .args(["--maps", "henon,chirikov"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn pipe encrypt");
    enc_child
        .stdin
        .take()
        .expect("enc stdin")
        .write_all(&pipe_payload)
        .expect("write pipe plaintext");
    let enc_out = enc_child.wait_with_output().expect("wait pipe encrypt");
    assert!(enc_out.status.success(), "pipe encrypt failed");

    let mut dec_child = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn pipe decrypt");
    dec_child
        .stdin
        .take()
        .expect("dec stdin")
        .write_all(&enc_out.stdout)
        .expect("write pipe ciphertext");
    let dec_out = dec_child.wait_with_output().expect("wait pipe decrypt");
    assert!(dec_out.status.success(), "pipe decrypt failed");
    assert_eq!(dec_out.stdout, pipe_payload);
}

#[test]
fn cli_rejects_tamper_truncation_trailing_and_mode_mismatch_without_creating_output() {
    let dir = TempDir::new("neg");
    let bin = env!("CARGO_BIN_EXE_ergodic");

    let hybrid_base = dir.path.join("hybrid");
    let cheb_base = dir.path.join("cheb");
    let sym_base = dir.path.join("sym");

    assert!(
        Command::new(bin)
            .args(["keygen", "--kem", "hybrid-chaos", "-o"])
            .arg(&hybrid_base)
            .status()
            .expect("hybrid keygen")
            .success()
    );
    assert!(
        Command::new(bin)
            .args(["keygen", "--kem", "chebyshev", "-o"])
            .arg(&cheb_base)
            .status()
            .expect("cheb keygen")
            .success()
    );
    assert!(
        Command::new(bin)
            .args(["keygen", "--kem", "symmetric", "-o"])
            .arg(&sym_base)
            .status()
            .expect("sym keygen")
            .success()
    );

    // Multi-chunk plaintext (150 KiB -> 3 chunks)
    let payload = vec![0x5Au8; 150 * 1024];
    let in_path = dir.path.join("in.bin");
    let ct_path = dir.path.join("valid.erg");
    fs::write(&in_path, &payload).expect("write input");

    assert!(
        Command::new(bin)
            .args(["encrypt", "--recipient"])
            .arg(dir.path.join("hybrid.pub"))
            .args(["--maps", "henon,chirikov", "-i"])
            .arg(&in_path)
            .arg("-o")
            .arg(&ct_path)
            .status()
            .expect("encrypt")
            .success()
    );

    let valid_ct = fs::read(&ct_path).expect("read ciphertext");
    let (_hdr, hdr_len) = WireHeader::decode_prefix(&valid_ct).expect("decode valid header");

    // 1. Tampered ciphertext body
    let mut tampered = valid_ct.clone();
    let mid = hdr_len + 100;
    tampered[mid] ^= 0x01;
    let tampered_path = dir.path.join("tampered.erg");
    let tampered_out = dir.path.join("tampered.out");
    fs::write(&tampered_path, &tampered).expect("write tampered");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(dir.path.join("hybrid.key"))
        .arg("-i")
        .arg(&tampered_path)
        .arg("-o")
        .arg(&tampered_out)
        .status()
        .expect("decrypt tampered");
    assert!(!status.success(), "tampered ciphertext must fail");
    assert!(
        !tampered_out.exists(),
        "tampered decrypt must leave no output file at -o"
    );

    // 2. Truncated multi-chunk file (cut right after chunk 0's valid non-final frame)
    let first_chunk_end = hdr_len + 5 + CHUNK_SIZE + TAG_LEN;
    let truncated = &valid_ct[..first_chunk_end];
    let trunc_path = dir.path.join("truncated.erg");
    let trunc_out = dir.path.join("truncated.out");
    fs::write(&trunc_path, truncated).expect("write truncated");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(dir.path.join("hybrid.key"))
        .arg("-i")
        .arg(&trunc_path)
        .arg("-o")
        .arg(&trunc_out)
        .status()
        .expect("decrypt truncated");
    assert!(!status.success(), "truncated multi-chunk file must fail");
    assert!(
        !trunc_out.exists(),
        "truncated decrypt must leave no output file at -o"
    );

    // 3. Trailing byte appended after valid final chunk
    let mut trailing = valid_ct.clone();
    trailing.push(0x00);
    let trailing_path = dir.path.join("trailing.erg");
    let trailing_out = dir.path.join("trailing.out");
    fs::write(&trailing_path, &trailing).expect("write trailing");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(dir.path.join("hybrid.key"))
        .arg("-i")
        .arg(&trailing_path)
        .arg("-o")
        .arg(&trailing_out)
        .status()
        .expect("decrypt trailing");
    assert!(!status.success(), "trailing-byte file must fail");
    assert!(
        !trailing_out.exists(),
        "trailing-byte decrypt must leave no output file at -o"
    );

    // 4. Mode mismatch: Chebyshev identity on HybridChaos ciphertext
    let mismatch_out = dir.path.join("mismatch.out");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(dir.path.join("cheb.key"))
        .arg("-i")
        .arg(&ct_path)
        .arg("-o")
        .arg(&mismatch_out)
        .status()
        .expect("decrypt mismatch");
    assert!(!status.success(), "mode mismatch must fail");
    assert!(
        !mismatch_out.exists(),
        "mode mismatch must leave no output file at -o"
    );

    // 5. Mode mismatch: Symmetric key on HybridChaos ciphertext
    let sym_mismatch_out = dir.path.join("sym_mismatch.out");
    let status = Command::new(bin)
        .args(["decrypt", "--symmetric", "--key-file"])
        .arg(dir.path.join("sym.key"))
        .arg("-i")
        .arg(&ct_path)
        .arg("-o")
        .arg(&sym_mismatch_out)
        .status()
        .expect("decrypt sym mismatch");
    assert!(!status.success(), "symmetric key on asymmetric file must fail");
    assert!(
        !sym_mismatch_out.exists(),
        "symmetric mode mismatch must leave no output file at -o"
    );
}

#[test]
fn pure_wire_roundtrip_cnn_lwe_pq_hybrid_and_passphrase() {
    let recipe = parse_map_recipe("henon,ikeda,chirikov").expect("valid recipe");
    let registry = MapRegistry::default();
    let nonce = [0x51u8; 24];
    let eph_seed = [0x73u8; 64];
    let payload = b"post-quantum and memory-hard passphrase wire contract payload";

    // 1. CnnLwe & PqHybridChaos
    let pq_modes = [
        (KemMode::CnnLwe, WireMode::CnnLwe, 1536usize, "cnn-lwe"),
        (
            KemMode::PqHybridChaos,
            WireMode::PqHybridChaos,
            1952usize,
            "pq-hybrid-chaos",
        ),
    ];
    for (idx, (kem_mode, wire_mode, cap_len, label)) in pq_modes.into_iter().enumerate() {
        let mut seed = [0x88u8; 64];
        seed[0] = idx as u8 + 10;
        let (pk, sk) = keygen_from_seed(kem_mode, &seed);

        let ct = encrypt_bytes_with_entropy(
            EncryptKey::Recipient(&pk),
            &recipe,
            &registry,
            nonce,
            &eph_seed,
            payload,
        )
        .expect("pq encrypt");

        let (hdr, hdr_len) = WireHeader::decode_prefix(&ct).expect("decode pq header");
        assert_eq!(hdr.mode, wire_mode);
        assert_eq!(hdr.capsule.len(), cap_len);
        assert_eq!(hdr.mode.expected_capsule_len(), cap_len);
        assert_eq!(hdr.encode().expect("re-encode pq header").len(), hdr_len);

        let info = inspect_header(&hdr);
        assert!(info.contains(label));

        let derived = resolve_decrypt_key(&hdr, DecryptKey::Identity(&sk))
            .expect("resolve pq decrypt key");
        assert_eq!(derived.len(), 32);

        let pt = decrypt_bytes(DecryptKey::Identity(&sk), &registry, &ct).expect("pq decrypt");
        assert_eq!(pt, payload);
    }

    // 2. Passphrase mode
    let salt = [0xA5u8; 32];
    let params = MemHardParams::MIN_TEST;
    let pass_ct = encrypt_bytes_with_entropy(
        EncryptKey::Passphrase {
            passphrase: Zeroizing::new(b"correct horse battery staple".to_vec()),
            salt,
            params,
        },
        &recipe,
        &registry,
        nonce,
        &eph_seed,
        payload,
    )
    .expect("passphrase encrypt");

    let (pass_hdr, pass_hdr_len) =
        WireHeader::decode_prefix(&pass_ct).expect("decode passphrase header");
    assert_eq!(pass_hdr.mode, WireMode::Passphrase);
    assert_eq!(pass_hdr.capsule.len(), PASSPHRASE_CAPSULE_LEN);
    assert_eq!(pass_hdr.capsule.len(), 40);
    assert_eq!(
        pass_hdr.encode().expect("re-encode passphrase header").len(),
        pass_hdr_len
    );

    let pass_info = inspect_header(&pass_hdr);
    assert!(pass_info.contains("passphrase"));
    assert!(pass_info.contains("64 KiB"));
    assert!(pass_info.contains("1 pass"));

    let pass_pt = decrypt_bytes(
        DecryptKey::Passphrase(Zeroizing::new(b"correct horse battery staple".to_vec())),
        &registry,
        &pass_ct,
    )
    .expect("passphrase decrypt");
    assert_eq!(pass_pt, payload);

    // Wrong passphrase -> AuthFailed
    let wrong = decrypt_bytes(
        DecryptKey::Passphrase(Zeroizing::new(b"wrong passphrase".to_vec())),
        &registry,
        &pass_ct,
    );
    assert_eq!(wrong, Err(CliError::Core(CoreError::AuthFailed)));

    // Mode mismatch: Symmetric key against Passphrase ciphertext
    let sym_key = [0x22u8; 32];
    assert_eq!(
        decrypt_bytes(DecryptKey::Symmetric(&sym_key), &registry, &pass_ct),
        Err(CliError::ModeMismatch)
    );

    // kdf_params_from_mib validation
    assert_eq!(
        kdf_params_from_mib(1),
        Ok(MemHardParams {
            m_cost_kib: 1024,
            t_cost: 2
        })
    );
    assert_eq!(
        kdf_params_from_mib(64),
        Ok(MemHardParams {
            m_cost_kib: 65_536,
            t_cost: 2
        })
    );
    assert_eq!(
        kdf_params_from_mib(0),
        Err(CliError::Core(CoreError::InvalidKdfParams))
    );
    assert_eq!(
        kdf_params_from_mib(3),
        Err(CliError::Core(CoreError::InvalidKdfParams))
    );
}

#[test]
fn cli_default_pq_hybrid_encrypted_keygen_and_passphrase_errors() {
    let dir = TempDir::new("pq-enc-key");
    let bin = env!("CARGO_BIN_EXE_ergodic");
    let id_base = dir.path.join("pqid");
    let key_path = dir.path.join("pqid.key");
    let pub_path = dir.path.join("pqid.pub");
    let pass_file = dir.path.join("pass.txt");
    let wrong_pass_file = dir.path.join("wrong-pass.txt");

    // Trailing CRLF must be trimmed when reading --passphrase-file
    fs::write(&pass_file, b"top-secret-passphrase\r\n").expect("write pass file");
    fs::write(&wrong_pass_file, b"not-the-right-passphrase\n").expect("write wrong pass file");

    // 1. Keygen with default --kem (must default to pq-hybrid-chaos) + --passphrase-file + --kdf-mib 1
    let status = Command::new(bin)
        .args(["keygen", "--kdf-mib", "1", "--passphrase-file"])
        .arg(&pass_file)
        .arg("-o")
        .arg(&id_base)
        .status()
        .expect("run default pq keygen");
    assert!(status.success(), "encrypted pq-hybrid-chaos keygen failed");
    assert!(key_path.exists());
    assert!(pub_path.exists());

    let key_pem = fs::read_to_string(&key_path).expect("read encrypted key");
    assert!(
        key_pem.contains("-----BEGIN CHAOS ENCRYPTED SECRET KEY-----"),
        "expected CHAOS ENCRYPTED SECRET KEY header"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).expect("stat pqid.key").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "encrypted key must have 0o600 permissions");
    }

    // 2. Encrypt to pqid.pub
    let payload: Vec<u8> = (0_usize..(80 * 1024))
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 3)) & 0xFF) as u8)
        .collect();
    let in_path = dir.path.join("in.bin");
    let ct_path = dir.path.join("out.erg");
    fs::write(&in_path, &payload).expect("write input");

    let status = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(&pub_path)
        .arg("-i")
        .arg(&in_path)
        .arg("-o")
        .arg(&ct_path)
        .status()
        .expect("encrypt to pq-hybrid-chaos");
    assert!(status.success(), "encrypt to pq-hybrid-chaos failed");

    // 3. Inspect verifies pq-hybrid-chaos mode and 1952-byte capsule
    let inspect_out = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&ct_path)
        .output()
        .expect("inspect pq ciphertext");
    assert!(inspect_out.status.success());
    let inspect_text = String::from_utf8(inspect_out.stdout).expect("utf8 inspect");
    assert!(inspect_text.contains("Mode: pq-hybrid-chaos"));
    assert!(inspect_text.contains("Capsule: 1952 bytes"));

    // 4. Decrypt without passphrase -> fails with clear error and leaves no output file
    let missing_out = dir.path.join("missing.out");
    let missing_res = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("-i")
        .arg(&ct_path)
        .arg("-o")
        .arg(&missing_out)
        .output()
        .expect("decrypt without passphrase");
    assert!(!missing_res.status.success());
    let missing_stderr = String::from_utf8(missing_res.stderr).expect("utf8 stderr");
    assert!(
        missing_stderr.contains("secret key is passphrase-encrypted; supply --passphrase-file or --passphrase-env"),
        "unexpected stderr: {missing_stderr}"
    );
    assert!(!missing_out.exists(), "missing passphrase must leave no output file");

    // 5. Decrypt with wrong passphrase -> fails and leaves no output file
    let wrong_out = dir.path.join("wrong.out");
    let wrong_res = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("--passphrase-file")
        .arg(&wrong_pass_file)
        .arg("-i")
        .arg(&ct_path)
        .arg("-o")
        .arg(&wrong_out)
        .output()
        .expect("decrypt with wrong passphrase");
    assert!(!wrong_res.status.success());
    assert!(!wrong_out.exists(), "wrong passphrase must leave no output file");

    // 6. Decrypt with --passphrase-file -> succeeds
    let dec_file_out = dir.path.join("dec_file.bin");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .arg("-i")
        .arg(&ct_path)
        .arg("-o")
        .arg(&dec_file_out)
        .status()
        .expect("decrypt with passphrase file");
    assert!(status.success());
    assert_eq!(fs::read(&dec_file_out).expect("read dec_file"), payload);

    // 7. Decrypt with --passphrase-env -> succeeds (proves CRLF was trimmed from pass.txt)
    let dec_env_out = dir.path.join("dec_env.bin");
    let status = Command::new(bin)
        .env("ERGODIC_TEST_PASS", "top-secret-passphrase")
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .args(["--passphrase-env", "ERGODIC_TEST_PASS", "-i"])
        .arg(&ct_path)
        .arg("-o")
        .arg(&dec_env_out)
        .status()
        .expect("decrypt with passphrase env");
    assert!(status.success());
    assert_eq!(fs::read(&dec_env_out).expect("read dec_env"), payload);
}

#[test]
fn cli_keyfile_free_passphrase_encrypt_inspect_decrypt_and_pipes() {
    let dir = TempDir::new("passphrase-mode");
    let bin = env!("CARGO_BIN_EXE_ergodic");
    let pass_file = dir.path.join("pw.txt");
    fs::write(&pass_file, b"keyfile-free-passphrase\n").expect("write pw.txt");

    let payload: Vec<u8> = (0_usize..(70 * 1024))
        .map(|i| ((i.wrapping_mul(53) ^ (i >> 4)) & 0xFF) as u8)
        .collect();
    let in_path = dir.path.join("plain.bin");
    let ct_path = dir.path.join("pass.erg");
    let out_path = dir.path.join("recovered.bin");
    fs::write(&in_path, &payload).expect("write plain.bin");

    // 1. Encrypt with --passphrase-file and --kdf-mib 1
    let status = Command::new(bin)
        .args(["encrypt", "--kdf-mib", "1", "--passphrase-file"])
        .arg(&pass_file)
        .arg("-i")
        .arg(&in_path)
        .arg("-o")
        .arg(&ct_path)
        .status()
        .expect("encrypt with passphrase-file");
    assert!(status.success(), "passphrase-file encrypt failed");

    // 2. Inspect shows passphrase mode + KDF MiB & passes
    let inspect_out = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&ct_path)
        .output()
        .expect("inspect passphrase ciphertext");
    assert!(inspect_out.status.success());
    let inspect_text = String::from_utf8(inspect_out.stdout).expect("utf8 inspect");
    assert!(inspect_text.contains("Mode: passphrase"));
    assert!(inspect_text.contains("Capsule: 40 bytes"));
    assert!(inspect_text.contains("1 MiB"));
    assert!(inspect_text.contains("2 passes"));

    // 3. Decrypt with --passphrase-env (matching trimmed passphrase)
    let status = Command::new(bin)
        .env("ERGODIC_FREE_PASS", "keyfile-free-passphrase")
        .args(["decrypt", "--passphrase-env", "ERGODIC_FREE_PASS", "-i"])
        .arg(&ct_path)
        .arg("-o")
        .arg(&out_path)
        .status()
        .expect("decrypt with passphrase-env");
    assert!(status.success(), "passphrase-env decrypt failed");
    assert_eq!(fs::read(&out_path).expect("read recovered"), payload);

    // 4. Wrong passphrase on standalone passphrase ciphertext leaves no output file
    let bad_out = dir.path.join("bad.out");
    let bad_status = Command::new(bin)
        .env("ERGODIC_FREE_PASS", "wrong-pass")
        .args(["decrypt", "--passphrase-env", "ERGODIC_FREE_PASS", "-i"])
        .arg(&ct_path)
        .arg("-o")
        .arg(&bad_out)
        .status()
        .expect("decrypt with wrong passphrase-env");
    assert!(!bad_status.success());
    assert!(!bad_out.exists(), "failed passphrase decrypt must leave no output file");

    // 5. Stdin/stdout pipe round-trip with --passphrase-env
    let pipe_payload = vec![0xCDu8; CHUNK_SIZE + 123];
    let mut enc_child = Command::new(bin)
        .env("ERGODIC_PIPE_PASS", "stream-secret-42")
        .args([
            "encrypt",
            "--kdf-mib",
            "1",
            "--passphrase-env",
            "ERGODIC_PIPE_PASS",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn passphrase pipe encrypt");
    enc_child
        .stdin
        .take()
        .expect("enc stdin")
        .write_all(&pipe_payload)
        .expect("write pipe plaintext");
    let enc_out = enc_child.wait_with_output().expect("wait pipe encrypt");
    assert!(enc_out.status.success(), "passphrase pipe encrypt failed");

    let mut dec_child = Command::new(bin)
        .env("ERGODIC_PIPE_PASS", "stream-secret-42")
        .args(["decrypt", "--passphrase-env", "ERGODIC_PIPE_PASS"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn passphrase pipe decrypt");
    dec_child
        .stdin
        .take()
        .expect("dec stdin")
        .write_all(&enc_out.stdout)
        .expect("write pipe ciphertext");
    let dec_out = dec_child.wait_with_output().expect("wait pipe decrypt");
    assert!(dec_out.status.success(), "passphrase pipe decrypt failed");
    assert_eq!(dec_out.stdout, pipe_payload);

    // 6. Invalid --kdf-mib (non-power-of-two) is rejected cleanly
    let invalid_kdf = Command::new(bin)
        .env("ERGODIC_PIPE_PASS", "stream-secret-42")
        .args([
            "encrypt",
            "--kdf-mib",
            "3",
            "--passphrase-env",
            "ERGODIC_PIPE_PASS",
            "-i",
        ])
        .arg(&in_path)
        .arg("-o")
        .arg(dir.path.join("never.erg"))
        .status()
        .expect("encrypt with invalid kdf-mib");
    assert!(!invalid_kdf.success(), "non-power-of-two --kdf-mib must fail");
    assert!(!dir.path.join("never.erg").exists());
}
