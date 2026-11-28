//! Test-only byte and behavior checks driven by the Elixir compatibility gate.

use datadeft_auth_token_core::test_support::{PerCallRng, test_keyring};
use datadeft_pow_core::{
    PowProofCookie, PowSecret, Solution, UnixMillis, mint_challenge, mint_pow_proof_cookie,
    verify_pow_proof_cookie, verify_solution,
};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_783_598_400_010;
const TTL: u64 = 10_800;
const DIFFICULTY: u8 = 2;

#[test]
#[ignore = "fixture exchange driven by mise run compatibility-test"]
fn elixir_pow_parity() {
    let dir =
        std::path::PathBuf::from(std::env::var_os("DD_AUTH_POW_FIXTURES").expect("fixture dir"));
    let input = std::fs::read_to_string(dir.join("elixir.tsv")).expect("Elixir fixtures");
    let [chg, tim, tag, v1, v2] = input
        .trim_end_matches('\n')
        .split('\t')
        .collect::<Vec<_>>()
        .try_into()
        .expect("five Elixir fixture fields");

    let secret = PowSecret::new([0x42; 32]);
    let (non, sol) = synthetic_work(chg);
    let submission = Solution {
        chg: chg.to_owned(),
        dif: DIFFICULTY,
        sol,
        non,
        tim: tim.to_owned(),
        tag: tag.to_owned(),
    };
    let verified = verify_solution(
        &secret,
        &submission,
        UnixMillis::from_millis(NOW + 57),
        120,
        2,
    )
    .expect("Rust verifies the Elixir challenge");
    assert_eq!(verified.mint_to_verify_ms, Some(57));

    let ring = test_keyring::<PowProofCookie>(0xA5, "kid-12-bytes");
    for (value, class) in [(v1, None), (v2, Some(255))] {
        let proof = verify_pow_proof_cookie(value, &ring, NOW / 1000, TTL)
            .expect("Rust opens the Elixir proof cookie");
        assert_eq!(proof.tid(), verified.tid);
        assert_eq!(proof.solve_class(), class);
    }

    let rust = mint_challenge(
        &secret,
        DIFFICULTY,
        UnixMillis::from_millis(NOW),
        [0x19; 16],
    )
    .expect("Rust challenge mints");
    assert_eq!((&*rust.chg, &*rust.tim, &*rust.tag), (chg, tim, tag));

    let mut rng = PerCallRng::starting_at(0xA0);
    let proof = |rng: &mut PerCallRng, class| {
        mint_pow_proof_cookie(&verified.tid, class, &ring, rng, NOW / 1000)
            .expect("Rust cookie mints")
    };
    let v1 = proof(&mut rng, None);
    let v2 = proof(&mut rng, Some(255));
    std::fs::write(
        dir.join("rust.tsv"),
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            rust.chg,
            rust.tim,
            rust.tag,
            submission.sol,
            submission.non,
            verified.tid,
            v1.as_secret_value(),
            v2.as_secret_value()
        ),
    )
    .expect("write synthetic Rust fixtures");
}

fn synthetic_work(chg: &str) -> (String, String) {
    (0..10_000)
        .find_map(|nonce| {
            let nonce = nonce.to_string();
            let hash = Sha256::digest(format!("{chg}{nonce}").as_bytes());
            (hash[0] == 0).then(|| (nonce, hex::encode(hash)))
        })
        .expect("fixture has a two-nibble solve in the bounded range")
}
