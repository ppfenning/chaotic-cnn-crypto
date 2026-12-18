#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use chaos_cli::io_edge::{
    DecryptKeySource, EncryptKeySource, KeygenMode, run_decrypt, run_encrypt, run_inspect,
    run_keygen,
};
use chaos_cli::wire::{CliError, parse_map_recipe};
use chaos_core::DEFAULT_RECIPE;
use chaos_kem::KemMode;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "ergodic",
    version,
    about = "Pure-chaos Chaotic Neural Network (CNN) authenticated file encryption"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliKem {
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
            CliKem::HybridChaos => Self::Kem(KemMode::HybridChaos),
            CliKem::Chebyshev => Self::Kem(KemMode::Chebyshev),
            CliKem::Lattes => Self::Kem(KemMode::Lattes),
            CliKem::Symmetric => Self::Symmetric,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate pure-chaos public/private or symmetric key files.
    Keygen {
        /// Key mode to generate.
        #[arg(long = "kem", value_enum, default_value_t = CliKem::HybridChaos)]
        kem: CliKem,

        /// Base output path (writes <path>.key and, for asymmetric modes, <path>.pub).
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
    },

    /// Encrypt a file or stdin into CCNN v1 authenticated ciphertext.
    Encrypt {
        /// Recipient armored public key file.
        #[arg(long = "recipient", conflicts_with_all = ["symmetric", "key_file"])]
        recipient: Option<PathBuf>,

        /// Encrypt in standalone symmetric mode.
        #[arg(long = "symmetric", requires = "key_file", conflicts_with = "recipient")]
        symmetric: bool,

        /// Armored symmetric key file (used with --symmetric).
        #[arg(long = "key-file", requires = "symmetric", conflicts_with = "recipient")]
        key_file: Option<PathBuf>,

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
        #[arg(long = "symmetric", requires = "key_file", conflicts_with = "identity")]
        symmetric: bool,

        /// Armored symmetric key file (used with --symmetric).
        #[arg(long = "key-file", requires = "symmetric", conflicts_with = "identity")]
        key_file: Option<PathBuf>,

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

fn dispatch(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Keygen { kem, output } => run_keygen(kem.into(), &output),
        Commands::Encrypt {
            recipient,
            symmetric,
            key_file,
            maps,
            input,
            output,
        } => {
            let recipe = match maps {
                Some(csv) => parse_map_recipe(&csv)?,
                None => DEFAULT_RECIPE.to_vec(),
            };
            let key_source = match (recipient.as_deref(), symmetric, key_file.as_deref()) {
                (Some(pub_path), false, None) => EncryptKeySource::RecipientPath(pub_path),
                (None, true, Some(sym_path)) => EncryptKeySource::SymmetricPath(sym_path),
                _ => {
                    return Err(CliError::InvalidArguments(
                        "specify either --recipient <pub-file> or --symmetric --key-file <key-file>"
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
            input,
            output,
        } => {
            let key_source = match (identity.as_deref(), symmetric, key_file.as_deref()) {
                (Some(id_path), false, None) => DecryptKeySource::IdentityPath(id_path),
                (None, true, Some(sym_path)) => DecryptKeySource::SymmetricPath(sym_path),
                _ => {
                    return Err(CliError::InvalidArguments(
                        "specify either --identity <key-file> or --symmetric --key-file <key-file>"
                            .to_string(),
                    ));
                }
            };
            run_decrypt(key_source, input.as_deref(), output.as_deref())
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
