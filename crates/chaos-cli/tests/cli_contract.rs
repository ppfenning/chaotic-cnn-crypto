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
use chaos_shield::{
    CASCADE_EXTRA_LEN, FAST_CHACHA_TAG_LEN, QUAD_CAPSULE_LEN, ShieldError, ShieldStreamProfile,
    quad_keygen_from_seed,
};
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

    // 1. Keygen with default --kem (must default to shielded-pq) + --passphrase-file + --kdf-mib 1
    let status = Command::new(bin)
        .args(["keygen", "--kdf-mib", "1", "--passphrase-file"])
        .arg(&pass_file)
        .arg("-o")
        .arg(&id_base)
        .status()
        .expect("run default shielded-pq keygen");
    assert!(status.success(), "encrypted shielded-pq keygen failed");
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

    // 2. Encrypt to default shielded-pq pqid.pub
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
        .expect("encrypt to default shielded-pq");
    assert!(status.success(), "encrypt to default shielded-pq failed");

    // 3. Inspect verifies shielded-pq-kem mode and 2688-byte capsule
    let inspect_out = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&ct_path)
        .output()
        .expect("inspect shielded pq ciphertext");
    assert!(inspect_out.status.success());
    let inspect_text = String::from_utf8(inspect_out.stdout).expect("utf8 inspect");
    assert!(inspect_text.contains("Mode: shielded-pq-kem"), "{inspect_text}");
    assert!(inspect_text.contains("Capsule: 2688 bytes"), "{inspect_text}");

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

    // 1. Encrypt with --pure-chaos --passphrase-file and --kdf-mib 1
    let status = Command::new(bin)
        .args(["encrypt", "--pure-chaos", "--kdf-mib", "1", "--passphrase-file"])
        .arg(&pass_file)
        .arg("-i")
        .arg(&in_path)
        .arg("-o")
        .arg(&ct_path)
        .status()
        .expect("encrypt with pure-chaos passphrase-file");
    assert!(status.success(), "pure-chaos passphrase-file encrypt failed");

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

#[test]
fn pure_wire_roundtrip_all_five_shielded_modes_and_errors() {
    let recipe = parse_map_recipe("henon,tinkerbell,chirikov").expect("valid recipe");
    let registry = MapRegistry::default();
    let nonce = [0x6Au8; 24];
    let eph_seed = [0xC3u8; 64];
    let sym_key = [0x3Bu8; 32];
    let salt = [0x5Cu8; 32];
    let params = MemHardParams::MIN_TEST;
    let payload: Vec<u8> = (0_usize..(CHUNK_SIZE + 513))
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 3)) & 0xFF) as u8)
        .collect();

    let (quad_pk, quad_sk) = quad_keygen_from_seed(&[0x44u8; 64]);
    let (_pure_pk, pure_sk) = keygen_from_seed(KemMode::PqHybridChaos, &[0x45u8; 64]);

    // 1. ShieldedPqKem (0x07, Cascade) & ShieldedPqKemFast (0x08, FastChaCha)
    for (profile, expected_mode, expected_byte, expected_label, expected_stream) in [
        (
            ShieldStreamProfile::Cascade,
            WireMode::ShieldedPqKem,
            0x07u8,
            "shielded-pq-kem",
            "cascade",
        ),
        (
            ShieldStreamProfile::FastChaCha,
            WireMode::ShieldedPqKemFast,
            0x08u8,
            "shielded-pq-kem-fast",
            "fast-chacha",
        ),
    ] {
        assert_eq!(WireMode::from_byte(expected_byte), Ok(expected_mode));
        assert_eq!(expected_mode.expected_capsule_len(), QUAD_CAPSULE_LEN);
        assert_eq!(expected_mode.expected_capsule_len(), 2688);

        let ct = encrypt_bytes_with_entropy(
            EncryptKey::ShieldedRecipient {
                pk: &quad_pk,
                profile,
            },
            &recipe,
            &registry,
            nonce,
            &eph_seed,
            &payload,
        )
        .expect("shielded pq encrypt");

        let (hdr, hdr_len) = WireHeader::decode_prefix(&ct).expect("decode shielded pq header");
        assert_eq!(hdr.mode, expected_mode);
        assert_eq!(hdr.capsule.len(), QUAD_CAPSULE_LEN);
        assert_eq!(hdr.encode().expect("re-encode header").len(), hdr_len);

        let info = inspect_header(&hdr);
        assert!(info.contains(expected_label), "inspect: {info}");
        assert!(info.contains(expected_stream), "inspect: {info}");

        let pt = decrypt_bytes(DecryptKey::ShieldedIdentity(&quad_sk), &registry, &ct)
            .expect("shielded pq decrypt");
        assert_eq!(pt, payload);

        // ModeMismatch with pure-chaos key or symmetric key
        assert_eq!(
            decrypt_bytes(DecryptKey::Identity(&pure_sk), &registry, &ct),
            Err(CliError::ModeMismatch)
        );
        assert_eq!(
            decrypt_bytes(DecryptKey::Symmetric(&sym_key), &registry, &ct),
            Err(CliError::ModeMismatch)
        );

        // Tamper in ciphertext body fails authentication
        let mut tampered = ct.clone();
        tampered[hdr_len + 16] ^= 0x80;
        assert_eq!(
            decrypt_bytes(DecryptKey::ShieldedIdentity(&quad_sk), &registry, &tampered),
            Err(CliError::Shield(ShieldError::AuthFailed))
        );
    }

    // 2. ShieldedPassphrase (0x09, Cascade) & ShieldedPassphraseFast (0x0A, FastChaCha)
    for (profile, expected_mode, expected_byte, expected_label, expected_stream) in [
        (
            ShieldStreamProfile::Cascade,
            WireMode::ShieldedPassphrase,
            0x09u8,
            "shielded-passphrase",
            "cascade",
        ),
        (
            ShieldStreamProfile::FastChaCha,
            WireMode::ShieldedPassphraseFast,
            0x0Au8,
            "shielded-passphrase-fast",
            "fast-chacha",
        ),
    ] {
        assert_eq!(WireMode::from_byte(expected_byte), Ok(expected_mode));
        assert_eq!(expected_mode.expected_capsule_len(), PASSPHRASE_CAPSULE_LEN);

        let ct = encrypt_bytes_with_entropy(
            EncryptKey::ShieldedPassphrase {
                passphrase: Zeroizing::new(b"shielded dual-kdf passphrase".to_vec()),
                salt,
                params,
                profile,
            },
            &recipe,
            &registry,
            nonce,
            &eph_seed,
            &payload,
        )
        .expect("shielded passphrase encrypt");

        let (hdr, _hdr_len) = WireHeader::decode_prefix(&ct).expect("decode shielded pass header");
        assert_eq!(hdr.mode, expected_mode);
        assert_eq!(hdr.capsule.len(), 40);

        let info = inspect_header(&hdr);
        assert!(info.contains(expected_label), "inspect: {info}");
        assert!(info.contains(expected_stream), "inspect: {info}");
        assert!(info.contains("argon2id + cnn-kdf-memhard"), "inspect: {info}");

        let pt = decrypt_bytes(
            DecryptKey::Passphrase(Zeroizing::new(b"shielded dual-kdf passphrase".to_vec())),
            &registry,
            &ct,
        )
        .expect("shielded passphrase decrypt");
        assert_eq!(pt, payload);

        // Wrong passphrase -> Shield(AuthFailed)
        assert_eq!(
            decrypt_bytes(
                DecryptKey::Passphrase(Zeroizing::new(b"wrong passphrase".to_vec())),
                &registry,
                &ct,
            ),
            Err(CliError::Shield(ShieldError::AuthFailed))
        );
    }

    // 3. ShieldedSymmetric (0x0B, Cascade)
    assert_eq!(WireMode::from_byte(0x0B), Ok(WireMode::ShieldedSymmetric));
    assert_eq!(WireMode::ShieldedSymmetric.expected_capsule_len(), 0);
    let sym_ct = encrypt_bytes_with_entropy(
        EncryptKey::ShieldedSymmetric(&sym_key),
        &recipe,
        &registry,
        nonce,
        &eph_seed,
        &payload,
    )
    .expect("shielded symmetric encrypt");
    let (sym_hdr, sym_hdr_len) =
        WireHeader::decode_prefix(&sym_ct).expect("decode shielded sym header");
    assert_eq!(sym_hdr.mode, WireMode::ShieldedSymmetric);
    assert!(sym_hdr.capsule.is_empty());
    let sym_info = inspect_header(&sym_hdr);
    assert!(sym_info.contains("shielded-symmetric"), "inspect: {sym_info}");
    assert!(sym_info.contains("cascade"), "inspect: {sym_info}");

    let sym_pt = decrypt_bytes(DecryptKey::Symmetric(&sym_key), &registry, &sym_ct)
        .expect("shielded symmetric decrypt");
    assert_eq!(sym_pt, payload);

    let mut tampered_sym = sym_ct.clone();
    tampered_sym[sym_hdr_len + 10] ^= 0x01;
    assert_eq!(
        decrypt_bytes(DecryptKey::Symmetric(&sym_key), &registry, &tampered_sym),
        Err(CliError::Shield(ShieldError::AuthFailed))
    );
    assert_eq!(
        decrypt_bytes(DecryptKey::ShieldedIdentity(&quad_sk), &registry, &sym_ct),
        Err(CliError::ModeMismatch)
    );
}

#[test]
fn cli_shielded_pq_keygen_encrypt_fast_stream_inspect_decrypt_and_negatives() {
    let dir = TempDir::new("shielded-pq");
    let bin = env!("CARGO_BIN_EXE_ergodic");
    let id_base = dir.path.join("quad");
    let key_path = dir.path.join("quad.key");
    let pub_path = dir.path.join("quad.pub");
    let pass_file = dir.path.join("quad-pass.txt");
    let wrong_pass_file = dir.path.join("wrong-pass.txt");

    fs::write(&pass_file, b"quad-shield-secret\r\n").expect("write pass file");
    fs::write(&wrong_pass_file, b"not-quad-secret\n").expect("write wrong pass file");

    // 1. Keygen shielded-pq with passphrase encryption (--kdf-mib 1)
    let status = Command::new(bin)
        .args([
            "keygen",
            "--kem",
            "shielded-pq",
            "--kdf-mib",
            "1",
            "--passphrase-file",
        ])
        .arg(&pass_file)
        .arg("-o")
        .arg(&id_base)
        .status()
        .expect("run shielded-pq keygen");
    assert!(status.success(), "shielded-pq keygen failed");
    assert!(key_path.exists());
    assert!(pub_path.exists());

    let sk_pem = fs::read_to_string(&key_path).expect("read quad.key");
    assert!(sk_pem.contains("-----BEGIN CHAOS ENCRYPTED SECRET KEY-----"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).expect("stat quad.key").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "quad.key must have 0o600 permissions");
    }

    // Multi-chunk payload (150 KiB -> 3 chunks)
    let payload: Vec<u8> = (0_usize..(150 * 1024))
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 4)) & 0xFF) as u8)
        .collect();
    let in_path = dir.path.join("plain.bin");
    fs::write(&in_path, &payload).expect("write plain.bin");

    // 2. Encrypt auto-detects QuadPublicKey -> ShieldedPqKem (Cascade, 0x07)
    let ct_cascade = dir.path.join("cascade.erg");
    let status = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(&pub_path)
        .args(["--maps", "henon,chirikov", "-i"])
        .arg(&in_path)
        .arg("-o")
        .arg(&ct_cascade)
        .status()
        .expect("encrypt shielded-pq cascade");
    assert!(status.success(), "shielded-pq cascade encrypt failed");

    let inspect_cascade = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&ct_cascade)
        .output()
        .expect("inspect cascade");
    assert!(inspect_cascade.status.success());
    let cascade_text = String::from_utf8(inspect_cascade.stdout).expect("utf8");
    assert!(cascade_text.contains("Mode: shielded-pq-kem"), "{cascade_text}");
    assert!(cascade_text.contains("Capsule: 2688 bytes"), "{cascade_text}");
    assert!(cascade_text.contains("cascade"), "{cascade_text}");

    // 3. Encrypt with --fast-stream -> ShieldedPqKemFast (FastChaCha, 0x08)
    let ct_fast = dir.path.join("fast.erg");
    let status = Command::new(bin)
        .args(["encrypt", "--recipient"])
        .arg(&pub_path)
        .args(["--fast-stream", "-i"])
        .arg(&in_path)
        .arg("-o")
        .arg(&ct_fast)
        .status()
        .expect("encrypt shielded-pq fast");
    assert!(status.success(), "shielded-pq fast encrypt failed");

    let inspect_fast = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&ct_fast)
        .output()
        .expect("inspect fast");
    assert!(inspect_fast.status.success());
    let fast_text = String::from_utf8(inspect_fast.stdout).expect("utf8");
    assert!(fast_text.contains("Mode: shielded-pq-kem-fast"), "{fast_text}");
    assert!(fast_text.contains("Capsule: 2688 bytes"), "{fast_text}");
    assert!(fast_text.contains("fast-chacha"), "{fast_text}");

    // 4. Decrypt both Cascade and FastChaCha with encrypted TAG_ENC_SK_QUAD key
    for (ct_path, out_name) in [(&ct_cascade, "dec_cascade.bin"), (&ct_fast, "dec_fast.bin")] {
        let out_path = dir.path.join(out_name);
        let status = Command::new(bin)
            .env("ERGODIC_QUAD_PASS", "quad-shield-secret")
            .args(["decrypt", "--identity"])
            .arg(&key_path)
            .args(["--passphrase-env", "ERGODIC_QUAD_PASS", "-i"])
            .arg(ct_path)
            .arg("-o")
            .arg(&out_path)
            .status()
            .expect("decrypt shielded-pq");
        assert!(status.success(), "decrypt failed for {out_name}");
        assert_eq!(fs::read(&out_path).expect("read decrypted"), payload);
    }

    // 5. Missing passphrase / wrong passphrase / tamper / truncation / trailing bytes leave no output file
    let missing_out = dir.path.join("missing.out");
    let missing_status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("-i")
        .arg(&ct_cascade)
        .arg("-o")
        .arg(&missing_out)
        .status()
        .expect("decrypt missing pass");
    assert!(!missing_status.success());
    assert!(!missing_out.exists());

    let wrong_out = dir.path.join("wrong.out");
    let wrong_status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("--passphrase-file")
        .arg(&wrong_pass_file)
        .arg("-i")
        .arg(&ct_cascade)
        .arg("-o")
        .arg(&wrong_out)
        .status()
        .expect("decrypt wrong pass");
    assert!(!wrong_status.success());
    assert!(!wrong_out.exists());

    let valid_cascade = fs::read(&ct_cascade).expect("read cascade ct");
    let (_hdr, hdr_len) = WireHeader::decode_prefix(&valid_cascade).expect("decode header");

    // Tamper
    let mut tampered = valid_cascade.clone();
    tampered[hdr_len + 64] ^= 0x01;
    let tampered_path = dir.path.join("tampered.erg");
    let tampered_out = dir.path.join("tampered.out");
    fs::write(&tampered_path, &tampered).expect("write tampered");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .arg("-i")
        .arg(&tampered_path)
        .arg("-o")
        .arg(&tampered_out)
        .status()
        .expect("decrypt tampered");
    assert!(!status.success());
    assert!(!tampered_out.exists());

    // Truncated after chunk 0 (5 B header + CHUNK_SIZE + CASCADE_EXTRA_LEN)
    let first_chunk_end = hdr_len + 5 + CHUNK_SIZE + CASCADE_EXTRA_LEN;
    let trunc_path = dir.path.join("trunc.erg");
    let trunc_out = dir.path.join("trunc.out");
    fs::write(&trunc_path, &valid_cascade[..first_chunk_end]).expect("write trunc");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .arg("-i")
        .arg(&trunc_path)
        .arg("-o")
        .arg(&trunc_out)
        .status()
        .expect("decrypt trunc");
    assert!(!status.success());
    assert!(!trunc_out.exists());

    // Trailing byte on FastChaCha stream
    let mut valid_fast = fs::read(&ct_fast).expect("read fast ct");
    let (_fhdr, fhdr_len) = WireHeader::decode_prefix(&valid_fast).expect("decode fast header");
    assert!(valid_fast.len() > fhdr_len + 5 + CHUNK_SIZE + FAST_CHACHA_TAG_LEN);
    valid_fast.push(0xFF);
    let trail_path = dir.path.join("trail.erg");
    let trail_out = dir.path.join("trail.out");
    fs::write(&trail_path, &valid_fast).expect("write trail");
    let status = Command::new(bin)
        .args(["decrypt", "--identity"])
        .arg(&key_path)
        .arg("--passphrase-file")
        .arg(&pass_file)
        .arg("-i")
        .arg(&trail_path)
        .arg("-o")
        .arg(&trail_out)
        .status()
        .expect("decrypt trail");
    assert!(!status.success());
    assert!(!trail_out.exists());
}

#[test]
fn cli_shielded_passphrase_symmetric_and_invalid_fast_stream_rejection() {
    let dir = TempDir::new("shielded-pass-sym");
    let bin = env!("CARGO_BIN_EXE_ergodic");
    let payload: Vec<u8> = (0_usize..(70 * 1024))
        .map(|i| ((i.wrapping_mul(41) ^ (i >> 2)) & 0xFF) as u8)
        .collect();
    let in_path = dir.path.join("plain.bin");
    fs::write(&in_path, &payload).expect("write plain.bin");

    // 1. --shielded passphrase (Cascade, 0x09)
    let pass_ct = dir.path.join("shield_pass.erg");
    let pass_out = dir.path.join("shield_pass.bin");
    let status = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "dual-kdf-secret")
        .args([
            "encrypt",
            "--shielded",
            "--kdf-mib",
            "1",
            "--passphrase-env",
            "ERGODIC_SHIELD_PW",
            "-i",
        ])
        .arg(&in_path)
        .arg("-o")
        .arg(&pass_ct)
        .status()
        .expect("shielded passphrase encrypt");
    assert!(status.success(), "shielded passphrase encrypt failed");

    let inspect_pass = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&pass_ct)
        .output()
        .expect("inspect shielded pass");
    assert!(inspect_pass.status.success());
    let inspect_pass_text = String::from_utf8(inspect_pass.stdout).expect("utf8");
    assert!(inspect_pass_text.contains("Mode: shielded-passphrase"), "{inspect_pass_text}");
    assert!(inspect_pass_text.contains("argon2id + cnn-kdf-memhard"), "{inspect_pass_text}");
    assert!(inspect_pass_text.contains("cascade"), "{inspect_pass_text}");

    let status = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "dual-kdf-secret")
        .args(["decrypt", "--passphrase-env", "ERGODIC_SHIELD_PW", "-i"])
        .arg(&pass_ct)
        .arg("-o")
        .arg(&pass_out)
        .status()
        .expect("shielded passphrase decrypt");
    assert!(status.success(), "shielded passphrase decrypt failed");
    assert_eq!(fs::read(&pass_out).expect("read pass_out"), payload);

    // Wrong passphrase leaves no output file
    let bad_pass_out = dir.path.join("bad_pass.out");
    let status = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "wrong-secret")
        .args(["decrypt", "--passphrase-env", "ERGODIC_SHIELD_PW", "-i"])
        .arg(&pass_ct)
        .arg("-o")
        .arg(&bad_pass_out)
        .status()
        .expect("wrong shielded passphrase decrypt");
    assert!(!status.success());
    assert!(!bad_pass_out.exists());

    // 2. --shielded --fast-stream passphrase (FastChaCha, 0x0A)
    let pass_fast_ct = dir.path.join("shield_pass_fast.erg");
    let pass_fast_out = dir.path.join("shield_pass_fast.bin");
    let status = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "dual-kdf-fast")
        .args([
            "encrypt",
            "--shielded",
            "--fast-stream",
            "--kdf-mib",
            "1",
            "--passphrase-env",
            "ERGODIC_SHIELD_PW",
            "-i",
        ])
        .arg(&in_path)
        .arg("-o")
        .arg(&pass_fast_ct)
        .status()
        .expect("shielded fast passphrase encrypt");
    assert!(status.success());

    let status = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "dual-kdf-fast")
        .args(["decrypt", "--passphrase-env", "ERGODIC_SHIELD_PW", "-i"])
        .arg(&pass_fast_ct)
        .arg("-o")
        .arg(&pass_fast_out)
        .status()
        .expect("shielded fast passphrase decrypt");
    assert!(status.success());
    assert_eq!(fs::read(&pass_fast_out).expect("read pass_fast_out"), payload);

    // 3. --shielded --symmetric (Cascade, 0x0B)
    let sym_base = dir.path.join("sym");
    let sym_key = dir.path.join("sym.key");
    assert!(
        Command::new(bin)
            .args(["keygen", "--kem", "symmetric", "-o"])
            .arg(&sym_base)
            .status()
            .expect("sym keygen")
            .success()
    );

    let sym_ct = dir.path.join("shield_sym.erg");
    let sym_out = dir.path.join("shield_sym.bin");
    let status = Command::new(bin)
        .args(["encrypt", "--shielded", "--symmetric", "--key-file"])
        .arg(&sym_key)
        .arg("-i")
        .arg(&in_path)
        .arg("-o")
        .arg(&sym_ct)
        .status()
        .expect("shielded symmetric encrypt");
    assert!(status.success(), "shielded symmetric encrypt failed");

    let inspect_sym = Command::new(bin)
        .args(["inspect", "-i"])
        .arg(&sym_ct)
        .output()
        .expect("inspect shielded sym");
    assert!(inspect_sym.status.success());
    let inspect_sym_text = String::from_utf8(inspect_sym.stdout).expect("utf8");
    assert!(inspect_sym_text.contains("Mode: shielded-symmetric"), "{inspect_sym_text}");
    assert!(inspect_sym_text.contains("cascade"), "{inspect_sym_text}");

    let status = Command::new(bin)
        .args(["decrypt", "--symmetric", "--key-file"])
        .arg(&sym_key)
        .arg("-i")
        .arg(&sym_ct)
        .arg("-o")
        .arg(&sym_out)
        .status()
        .expect("shielded symmetric decrypt");
    assert!(status.success(), "shielded symmetric decrypt failed");
    assert_eq!(fs::read(&sym_out).expect("read sym_out"), payload);

    // 4. Reject --fast-stream with non-shielded pure-chaos modes cleanly
    let pure_base = dir.path.join("pure");
    assert!(
        Command::new(bin)
            .args(["keygen", "--kem", "pq-hybrid-chaos", "-o"])
            .arg(&pure_base)
            .status()
            .expect("pure keygen")
            .success()
    );
    let rej_recipient = Command::new(bin)
        .args(["encrypt", "--fast-stream", "--recipient"])
        .arg(dir.path.join("pure.pub"))
        .arg("-i")
        .arg(&in_path)
        .arg("-o")
        .arg(dir.path.join("rej1.erg"))
        .output()
        .expect("reject fast-stream with pure recipient");
    assert!(!rej_recipient.status.success());
    assert!(!dir.path.join("rej1.erg").exists());

    let rej_pass = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "pure-pass")
        .args([
            "encrypt",
            "--pure-chaos",
            "--fast-stream",
            "--kdf-mib",
            "1",
            "--passphrase-env",
            "ERGODIC_SHIELD_PW",
            "-i",
        ])
        .arg(&in_path)
        .arg("-o")
        .arg(dir.path.join("rej2.erg"))
        .output()
        .expect("reject fast-stream with --pure-chaos pass");
    assert!(!rej_pass.status.success());
    assert!(!dir.path.join("rej2.erg").exists());

    let rej_sym = Command::new(bin)
        .args([
            "encrypt",
            "--fast-stream",
            "--symmetric",
            "--key-file",
        ])
        .arg(&sym_key)
        .arg("-i")
        .arg(&in_path)
        .arg("-o")
        .arg(dir.path.join("rej3.erg"))
        .output()
        .expect("reject fast-stream with symmetric");
    assert!(!rej_sym.status.success());
    assert!(!dir.path.join("rej3.erg").exists());

    // 5. Reject 1-map CLI recipe (coupled map minimum is 2)
    assert_eq!(parse_map_recipe("henon"), Err(CliError::InvalidRecipe));
    let rej_single_map = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "single-map-test")
        .args([
            "encrypt",
            "--kdf-mib",
            "1",
            "--passphrase-env",
            "ERGODIC_SHIELD_PW",
            "--maps",
            "henon",
            "-i",
        ])
        .arg(&in_path)
        .arg("-o")
        .arg(dir.path.join("rej_map.erg"))
        .output()
        .expect("reject single map");
    assert!(!rej_single_map.status.success());
    assert!(!dir.path.join("rej_map.erg").exists());

    // 6. Reject unauthenticated 1024 MiB / 16 pass KDF header DoS immediately under default 256 MiB / 4 pass cap
    let dos_header = WireHeader {
        mode: WireMode::ShieldedPassphrase,
        recipe: vec![0x01, 0x06],
        capsule: {
            let mut cap = Vec::with_capacity(PASSPHRASE_CAPSULE_LEN);
            cap.extend_from_slice(&(1024u32 * 1024).to_le_bytes()); // 1 GiB
            cap.extend_from_slice(&16u32.to_le_bytes()); // 16 passes
            cap.extend_from_slice(&[0xAAu8; 32]);
            cap
        },
        nonce: [0x11u8; 24],
    };
    let dos_path = dir.path.join("dos_kdf.erg");
    let dos_out = dir.path.join("dos_kdf.out");
    fs::write(&dos_path, dos_header.encode().expect("encode dos header")).expect("write dos");
    let dos_res = Command::new(bin)
        .env("ERGODIC_SHIELD_PW", "any-pass")
        .args(["decrypt", "--passphrase-env", "ERGODIC_SHIELD_PW", "-i"])
        .arg(&dos_path)
        .arg("-o")
        .arg(&dos_out)
        .output()
        .expect("decrypt dos header");
    assert!(!dos_res.status.success());
    let dos_stderr = String::from_utf8(dos_res.stderr).expect("utf8 stderr");
    assert!(dos_stderr.contains("exceeds decrypt limit"), "{dos_stderr}");
    assert!(!dos_out.exists());
}
