#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use chaos_cli::io_edge::{
    DecryptKeySource, EncryptKeySource, KeygenMode, PassphraseSource, run_decrypt, run_encrypt,
    run_inspect, run_keygen,
};
use chaos_cli::wire::{
    CliError, DEFAULT_MAX_DECRYPT_KDF_MIB, DEFAULT_MAX_DECRYPT_KDF_PASSES, KdfLimits,
    kdf_params_from_mib, parse_map_recipe,
};
use chaos_core::DEFAULT_RECIPE;
use chaos_kem::KemMode;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "ergodic",
    version,
    about = "Chaotic Neural Network (CNN) & post-quantum hybrid authenticated file encryption (Shielded v3 default)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliKem {
    #[value(name = "pq-hybrid-chaos")]
    PqHybridChaos,
    #[value(name = "shielded-pq")]
    ShieldedPq,
    #[value(name = "cnn-lwe")]
    CnnLwe,
    #[value(name = "hybrid-chaos")]
    HybridChaos,
    #[value(name = "chebyshev")]
    Chebyshev,
    #[value(name = "lattes")]
    Lattes,
    #[value(name = "symmetric")]
    Symmetric,
}

impl From<CliKem> for KeygenMode {
    fn from(value: CliKem) -> Self {
        match value {
            CliKem::PqHybridChaos => Self::Kem(KemMode::PqHybridChaos),
            CliKem::ShieldedPq => Self::ShieldedPq,
            CliKem::CnnLwe => Self::Kem(KemMode::CnnLwe),
            CliKem::HybridChaos => Self::Kem(KemMode::HybridChaos),
            CliKem::Chebyshev => Self::Kem(KemMode::Chebyshev),
            CliKem::Lattes => Self::Kem(KemMode::Lattes),
            CliKem::Symmetric => Self::Symmetric,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate Shielded v3 (default) or Pure-Chaos v2 key files.
    Keygen {
        /// Key mode to generate (default: shielded-pq).
        #[arg(long = "kem", value_enum, default_value_t = CliKem::ShieldedPq)]
        kem: CliKem,

        /// Base output path (writes <path>.key and, for asymmetric modes, <path>.pub).
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Protect the generated secret key with a passphrase read from a file (preferred on multi-user systems).
        #[arg(long = "passphrase-file", conflicts_with = "passphrase_env")]
        passphrase_file: Option<PathBuf>,

        /// Protect the generated secret key with a passphrase read from an environment variable (prefer --passphrase-file on multi-user systems).
        #[arg(long = "passphrase-env", conflicts_with = "passphrase_file")]
        passphrase_env: Option<String>,

        /// Memory-hard KDF arena size in MiB (power of two, min 1, default 64).
        #[arg(long = "kdf-mib", default_value_t = 64)]
        kdf_mib: u32,
    },

    /// Encrypt a file or stdin into CCNN v1 authenticated ciphertext.
    Encrypt {
        /// Recipient armored public key file.
        #[arg(
            long = "recipient",
            conflicts_with_all = ["symmetric", "key_file", "passphrase_file", "passphrase_env"]
        )]
        recipient: Option<PathBuf>,

        /// Encrypt in standalone symmetric mode.
        #[arg(
            long = "symmetric",
            requires = "key_file",
            conflicts_with_all = ["recipient", "passphrase_file", "passphrase_env"]
        )]
        symmetric: bool,

        /// Armored symmetric key file (used with --symmetric).
        #[arg(
            long = "key-file",
            requires = "symmetric",
            conflicts_with_all = ["recipient", "passphrase_file", "passphrase_env"]
        )]
        key_file: Option<PathBuf>,

        /// Encrypt in keyfile-free passphrase mode using a passphrase file (preferred on multi-user systems).
        #[arg(
            long = "passphrase-file",
            conflicts_with_all = ["recipient", "symmetric", "key_file", "passphrase_env"]
        )]
        passphrase_file: Option<PathBuf>,

        /// Encrypt in keyfile-free passphrase mode using an environment variable (prefer --passphrase-file on multi-user systems).
        #[arg(
            long = "passphrase-env",
            conflicts_with_all = ["recipient", "symmetric", "key_file", "passphrase_file"]
        )]
        passphrase_env: Option<String>,

        /// Memory-hard KDF arena size in MiB (power of two, min 1, default 64).
        #[arg(long = "kdf-mib", default_value_t = 64)]
        kdf_mib: u32,

        /// Explicitly select Shielded v3 defense-in-depth (now default for passphrase and symmetric modes).
        #[arg(long = "shielded", conflicts_with = "pure_chaos")]
        shielded: bool,

        /// Opt into standalone Pure-Chaos v2 mode (research / secondary layer only; no external crypto primitives).
        #[arg(long = "pure-chaos", conflicts_with_all = ["shielded", "fast_stream"])]
        pure_chaos: bool,

        /// Use per-chunk chaos-ratcheted ChaCha20-Poly1305 streaming for shielded modes.
        #[arg(long = "fast-stream")]
        fast_stream: bool,

        /// Comma-separated chaotic map recipe (default: henon,ikeda,lorenz,tinkerbell,logistic,chirikov).
        #[arg(long = "maps")]
        maps: Option<String>,

        /// Input file path (defaults to stdin).
        #[arg(short = 'i', long = "input")]
        input: Option<PathBuf>,

        /// Output file path (defaults to stdout).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },

    /// Decrypt and authenticate a CCNN v1 ciphertext file or stdin.
    Decrypt {
        /// Recipient armored secret key file.
        #[arg(long = "identity", conflicts_with_all = ["symmetric", "key_file"])]
        identity: Option<PathBuf>,

        /// Decrypt in standalone symmetric mode.
        #[arg(
            long = "symmetric",
            requires = "key_file",
            conflicts_with_all = ["identity", "passphrase_file", "passphrase_env"]
        )]
        symmetric: bool,

        /// Armored symmetric key file (used with --symmetric).
        #[arg(
            long = "key-file",
            requires = "symmetric",
            conflicts_with_all = ["identity", "passphrase_file", "passphrase_env"]
        )]
        key_file: Option<PathBuf>,

        /// Passphrase file (for keyfile-free passphrase mode or unlocking an encrypted --identity).
        #[arg(
            long = "passphrase-file",
            conflicts_with_all = ["symmetric", "key_file", "passphrase_env"]
        )]
        passphrase_file: Option<PathBuf>,

        /// Passphrase environment variable (prefer --passphrase-file on multi-user systems).
        #[arg(
            long = "passphrase-env",
            conflicts_with_all = ["symmetric", "key_file", "passphrase_file"]
        )]
        passphrase_env: Option<String>,

        /// Maximum KDF memory cost in MiB permitted for unauthenticated headers/keyfiles (DoS ceiling).
        #[arg(long = "max-kdf-mib", default_value_t = DEFAULT_MAX_DECRYPT_KDF_MIB)]
        max_kdf_mib: u32,

        /// Maximum KDF pass count permitted for unauthenticated headers/keyfiles (DoS ceiling).
        #[arg(long = "max-kdf-passes", default_value_t = DEFAULT_MAX_DECRYPT_KDF_PASSES)]
        max_kdf_passes: u32,

        /// Input ciphertext file path (defaults to stdin).
        #[arg(short = 'i', long = "input")]
        input: Option<PathBuf>,

        /// Output plaintext file path (defaults to stdout).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },

    /// Inspect a CCNN v1 ciphertext header without decrypting.
    Inspect {
        /// Input ciphertext file path (defaults to stdin).
        #[arg(short = 'i', long = "input")]
        input: Option<PathBuf>,
    },
}

fn resolve_passphrase_source<'a>(
    passphrase_file: Option<&'a std::path::Path>,
    passphrase_env: Option<&'a str>,
) -> Result<Option<PassphraseSource<'a>>, CliError> {
    match (passphrase_file, passphrase_env) {
        (Some(path), None) => Ok(Some(PassphraseSource::File(path))),
        (None, Some(var)) => Ok(Some(PassphraseSource::Env(var))),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(CliError::InvalidArguments(
            "specify at most one of --passphrase-file or --passphrase-env".to_string(),
        )),
    }
}

fn dispatch(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Keygen {
            kem,
            output,
            passphrase_file,
            passphrase_env,
            kdf_mib,
        } => {
            let kdf_params = kdf_params_from_mib(kdf_mib)?;
            let pass_src =
                resolve_passphrase_source(passphrase_file.as_deref(), passphrase_env.as_deref())?;
            run_keygen(kem.into(), &output, pass_src, kdf_params)
        }
        Commands::Encrypt {
            recipient,
            symmetric,
            key_file,
            passphrase_file,
            passphrase_env,
            kdf_mib,
            shielded,
            pure_chaos,
            fast_stream,
            maps,
            input,
            output,
        } => {
            let recipe = match maps {
                Some(csv) => parse_map_recipe(&csv)?,
                None => DEFAULT_RECIPE.to_vec(),
            };
            let pass_src =
                resolve_passphrase_source(passphrase_file.as_deref(), passphrase_env.as_deref())?;
            let use_shielded = !pure_chaos;
            let key_source = match (recipient.as_deref(), symmetric, key_file.as_deref(), pass_src)
            {
                (Some(pub_path), false, None, None) => EncryptKeySource::RecipientPath {
                    path: pub_path,
                    shielded,
                    pure_chaos,
                    fast_stream,
                },
                (None, true, Some(sym_path), None) => EncryptKeySource::SymmetricPath {
                    path: sym_path,
                    shielded: use_shielded,
                    fast_stream,
                },
                (None, false, None, Some(source)) => {
                    let params = kdf_params_from_mib(kdf_mib)?;
                    EncryptKeySource::Passphrase {
                        source,
                        params,
                        shielded: use_shielded,
                        fast_stream,
                    }
                }
                _ => {
                    return Err(CliError::InvalidArguments(
                        "specify --recipient <pub-file>, --symmetric --key-file <key-file>, or --passphrase-file/--passphrase-env"
                            .to_string(),
                    ));
                }
            };
            run_encrypt(key_source, &recipe, input.as_deref(), output.as_deref())
        }
        Commands::Decrypt {
            identity,
            symmetric,
            key_file,
            passphrase_file,
            passphrase_env,
            max_kdf_mib,
            max_kdf_passes,
            input,
            output,
        } => {
            let kdf_limits = KdfLimits::from_mib_and_passes(max_kdf_mib, max_kdf_passes)?;
            let pass_src =
                resolve_passphrase_source(passphrase_file.as_deref(), passphrase_env.as_deref())?;
            let key_source = match (identity.as_deref(), symmetric, key_file.as_deref(), pass_src) {
                (Some(id_path), false, None, passphrase) => DecryptKeySource::IdentityPath {
                    path: id_path,
                    passphrase,
                },
                (None, true, Some(sym_path), None) => DecryptKeySource::SymmetricPath(sym_path),
                (None, false, None, Some(source)) => DecryptKeySource::Passphrase(source),
                _ => {
                    return Err(CliError::InvalidArguments(
                        "specify --identity <key-file> (optionally with --passphrase-file/--passphrase-env), --symmetric --key-file <key-file>, or --passphrase-file/--passphrase-env"
                            .to_string(),
                    ));
                }
            };
            run_decrypt(key_source, kdf_limits, input.as_deref(), output.as_deref())
        }
        Commands::Inspect { input } => {
            let summary = run_inspect(input.as_deref())?;
            print!("{summary}");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
