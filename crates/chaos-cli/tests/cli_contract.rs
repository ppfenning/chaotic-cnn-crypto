use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use chaos_cli::wire::{
    CliError, DecryptKey, EncryptKey, WireHeader, WireMode, decrypt_bytes,
    encrypt_bytes_with_entropy, inspect_header, parse_map_recipe,
};
use chaos_core::{CHUNK_SIZE, MapRegistry, TAG_LEN};
use chaos_kem::{KemMode, keygen_from_seed};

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
