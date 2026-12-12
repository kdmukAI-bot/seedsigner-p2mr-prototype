//! The coordinator as a command. It reads and writes files, and prints results as JSON.

#[cfg(not(target_arch = "wasm32"))]
mod cli {
    use std::fs;
    use std::path::PathBuf;

    use anyhow::{Context, Result};
    use bdk_wallet::bitcoin::{Network, Psbt};
    use clap::{Args, Parser, Subcommand};
    use p2mr_coordinator::{Coordinator, Signature};
    use serde_json::json;

    #[derive(Parser)]
    struct Cli {
        /// File holding the wallet that the signer exported.
        #[clap(long)]
        wallet: PathBuf,
        #[clap(long, default_value = "signet")]
        network: Network,
        #[clap(subcommand)]
        command: Command,
    }

    #[derive(Args)]
    struct Coins {
        /// File with a raw transaction (hex) that pays the wallet or spends from it.
        /// Repeatable.
        #[clap(long)]
        tx: Vec<PathBuf>,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Print the receive address.
        Address,
        /// Print the balance and the coins.
        Status {
            #[clap(flatten)]
            coins: Coins,
        },
        /// Write an unsigned psbt.
        Create {
            #[clap(flatten)]
            coins: Coins,
            /// One signature option (such as shrincs_p521), or any (the signer chooses, and
            /// the fee allows for the largest).
            #[clap(long)]
            signature: Signature,
            /// In sats per vbyte, such as 2.1.
            #[clap(long, default_value = "1")]
            fee_rate: f64,
            /// Text for an OP_RETURN output, which anyone can read.
            #[clap(long)]
            message: Option<String>,
            /// How many coins to spend, the largest first. Without it, as few as needed.
            #[clap(long)]
            inputs: Option<usize>,
            address: String,
            sats: u64,
            psbt: PathBuf,
        },
        /// Write an unsigned psbt that spends every coin into coins of random sizes, all to
        /// the receive address.
        Split {
            #[clap(flatten)]
            coins: Coins,
            /// As for create.
            #[clap(long)]
            signature: Signature,
            /// In sats per vbyte, such as 2.1.
            #[clap(long, default_value = "1")]
            fee_rate: f64,
            /// How many coins to make.
            #[clap(long, default_value = "10")]
            count: usize,
            psbt: PathBuf,
        },
        /// Combine the signer's psbt with the one it was made from, check every signature,
        /// and write the raw transaction (hex).
        Finalize {
            unsigned: PathBuf,
            signed: PathBuf,
            tx: PathBuf,
        },
    }

    fn read_text(path: &PathBuf) -> Result<String> {
        fs::read_to_string(path).with_context(|| path.display().to_string())
    }

    fn read_psbt(path: &PathBuf) -> Result<Psbt> {
        let bytes = fs::read(path).with_context(|| path.display().to_string())?;
        Ok(Psbt::deserialize(&bytes)?)
    }

    pub fn main() -> Result<()> {
        let cli = Cli::parse();
        let wallet = read_text(&cli.wallet)?;
        let open = |coins: &Coins| {
            let transactions = coins.tx.iter().map(read_text).collect::<Result<Vec<_>>>()?;
            Coordinator::new(&wallet, cli.network, &transactions)
        };
        let no_coins = Coins { tx: Vec::new() };

        match cli.command {
            Command::Address => println!("{}", open(&no_coins)?.addresses()[0]),
            Command::Status { coins } => println!("{}", open(&coins)?.status()),
            Command::Create {
                coins,
                signature,
                fee_rate,
                message,
                inputs,
                address,
                sats,
                psbt: path,
            } => {
                let (psbt, mut summary) =
                    open(&coins)?.create(&address, sats, fee_rate, signature, message.as_deref(), inputs)?;
                let bytes = psbt.serialize();
                summary["bytes"] = json!(bytes.len());
                println!("{summary}");
                fs::write(path, bytes)?;
            }
            Command::Split {
                coins,
                signature,
                fee_rate,
                count,
                psbt: path,
            } => {
                let (psbt, mut summary) = open(&coins)?.split(count, fee_rate, signature)?;
                let bytes = psbt.serialize();
                summary["bytes"] = json!(bytes.len());
                println!("{summary}");
                fs::write(path, bytes)?;
            }
            Command::Finalize {
                unsigned,
                signed,
                tx,
            } => {
                let (hex, summary) =
                    open(&no_coins)?.finalize(read_psbt(&unsigned)?, read_psbt(&signed)?)?;
                println!("{summary}");
                fs::write(tx, hex)?;
            }
        }
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() -> anyhow::Result<()> {
    cli::main()
}

#[cfg(target_arch = "wasm32")]
fn main() {}
