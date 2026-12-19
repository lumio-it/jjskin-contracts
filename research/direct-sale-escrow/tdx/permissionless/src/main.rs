//! One appraised quote per ephemeral observer. Never enable development-mode receipts.
use anyhow::{ensure, Result};
use bincode::Options;
use risc0_zkvm::{
    default_executor, default_prover,
    sha::{Digest, Digestible},
    ExecutorEnv, ExitCode, Groth16ReceiptVerifierParameters, InnerReceipt, ProverOpts, Receipt,
};
use std::{env, fs, io::Read, path::Path, time::Instant};

include!(concat!(env!("OUT_DIR"), "/methods.rs"));

fn expose(receipt: &Receipt, image: Digest) -> Result<()> {
    receipt.verify(image)?;
    ensure!(receipt.journal.bytes.len() == 104);
    let InnerReceipt::Groth16(proof) = &receipt.inner else {
        anyhow::bail!("Groth16 required")
    };
    let params = Groth16ReceiptVerifierParameters::default().digest();
    let selector = &params.as_bytes()[..4];
    ensure!(selector == [0xe7, 0x1e, 0x66, 0x20] && proof.seal.len() == 256);
    ensure!(proof.verifier_parameters == params);
    println!("journal=0x{}", hex::encode(&receipt.journal.bytes));
    println!(
        "seal=0x{}{}",
        hex::encode(selector),
        hex::encode(&proof.seal)
    );
    Ok(())
}

// A local checkpoint can only resume the exact journal just executed by this guest.
fn checkpoint(path: &Path, image: Digest, journal: &[u8]) -> Result<Receipt> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "oversized checkpoint");
    let receipt: Receipt = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_BYTES)
        .reject_trailing_bytes()
        .deserialize(&bytes)?;
    ensure!(
        matches!(receipt.inner, InnerReceipt::Succinct(_)),
        "expected succinct receipt"
    );
    receipt.verify(image)?;
    ensure!(
        receipt.journal.bytes == journal,
        "different registration journal"
    );
    Ok(receipt)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let image = Digest::new(QUALIFY_TDX_ID);
    let params = Groth16ReceiptVerifierParameters::default().digest();
    ensure!(params.as_bytes()[..4] == [0xe7, 0x1e, 0x66, 0x20]);
    println!("image=0x{image} selector=0xe71e6620");
    if args == ["image"] {
        return Ok(());
    }
    let resume = match args.as_slice() {
        [op, _] if matches!(op.as_str(), "check" | "reject" | "verify" | "prove") => None,
        [op, _, _] if op == "prove" => None,
        [op, _, _, path] if op == "resume" => Some(Path::new(path)),
        _ => anyhow::bail!("expected image | (check | reject) INPUT | verify RECEIPT | prove INPUT [NEW_DIRECTORY] | resume INPUT NEW_DIRECTORY SUCCINCT_RECEIPT"),
    };
    let input = fs::read(&args[1])?;
    if args[0] == "verify" {
        let receipt: Receipt = bincode::deserialize(&input)?;
        return expose(&receipt, image);
    }
    ensure!((13..=262144).contains(&input.len()));
    let environment = || ExecutorEnv::builder().write_slice(&input).build();
    let start = Instant::now();
    let session = default_executor().execute(environment()?, QUALIFY_TDX_ELF)?;
    println!(
        "execution={:?} cycles={}",
        session.exit_code,
        session.cycles()
    );
    let padded: u64 = session.segments.iter().map(|s| 1u64 << s.po2).sum();
    eprintln!(
        "stage=execute ms={} segments={} padded_cycles={padded}",
        start.elapsed().as_millis(),
        session.segments.len(),
    );
    if args[0] == "reject" {
        ensure!(session.exit_code == ExitCode::Halted(1) && session.journal.bytes.is_empty());
        println!("no registration journal");
        return Ok(());
    }
    ensure!(session.exit_code == ExitCode::Halted(0));
    let journal = session.journal.bytes;
    ensure!(journal.len() == 104 && journal[96..] == input[..8]);
    println!("journal=0x{}", hex::encode(&journal));
    if args[0] == "check" {
        return Ok(());
    }
    let out = args.get(2).map(Path::new);
    let saved = resume
        .map(|path| checkpoint(path, image, &journal))
        .transpose()?;
    if let Some(dir) = out {
        fs::create_dir(dir)?;
    }
    let prover = default_prover();
    let succinct = if let Some(saved) = saved {
        eprintln!("stage=succinct reused=true");
        saved
    } else {
        let start = Instant::now();
        let run =
            prover.prove_with_opts(environment()?, QUALIFY_TDX_ELF, &ProverOpts::succinct())?;
        let succinct = run.receipt;
        succinct.verify(image)?;
        ensure!(succinct.journal.bytes == journal);
        if let Some(dir) = out {
            fs::write(dir.join("succinct.receipt"), bincode::serialize(&succinct)?)?;
        }
        eprintln!(
            "stage=succinct ms={} segments={} user_cycles={} total_cycles={} paging_cycles={}",
            start.elapsed().as_millis(),
            run.stats.segments,
            run.stats.user_cycles,
            run.stats.total_cycles,
            run.stats.paging_cycles,
        );
        succinct
    };
    println!("verified succinct receipt");
    let start = Instant::now();
    let proof = prover.compress(&ProverOpts::groth16(), &succinct)?;
    ensure!(proof.journal.bytes == journal);
    expose(&proof, image)?;
    if let Some(dir) = out {
        fs::write(dir.join("groth16.receipt"), bincode::serialize(&proof)?)?;
    }
    eprintln!("stage=groth16 ms={}", start.elapsed().as_millis());
    Ok(())
}

#[test]
fn reviewed_profile_matches_local_guest() {
    let profile = include_str!("../boot/r7.json");
    let id = Digest::new(QUALIFY_TDX_ID);
    let client = include_str!("../guest-id.ts");
    assert!(profile.contains(&format!(r#""guestId": "0x{id}""#)));
    assert!(client.contains(&format!("guest = '0x{id}'")));
}
