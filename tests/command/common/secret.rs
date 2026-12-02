//! MockTcti helpers for `secret seal` / `secret unseal` / PCR variants.

use std::path::Path;

use rust_tpm::{
    types::{CapabilityData, ContextData, Digest, HashingAlgorithm, PcrSelectionList},
    Marshal, PrimaryTemplate, Public, PublicBuilder, SavedContext,
};
use rust_tpm_tools::mock::{
    self as reply,
    wire::{bytes, response, with_script, Exchange},
};
use rust_tpm_tools::{run_with_context, try_parse_cli, OutputFormat};
use serde_json::{json, Value};

const OWNER: &str = "40 00 00 01";
const PARENT: &str = "80 00 00 07";
const OBJECT: &str = "80 00 00 09";
const POLICY: &str = "03 00 00 04";

fn flush(handle: &str) -> Exchange {
    Exchange::new(0x165, handle, 0, "", reply::success_empty())
}

pub fn run(args: &[&str], script: Vec<Exchange>) -> rust_tpm::Result<String> {
    let args = std::iter::once("rust-tpm-tool").chain(args.iter().copied());
    let cli = try_parse_cli(args).unwrap();
    with_script(script, |ctx| {
        run_with_context(ctx, &cli.cmd, OutputFormat::Json, false)
    })
}

fn policy_start() -> Vec<Exchange> {
    let mut start = Exchange::new(
        0x176,
        "40 00 00 07 40 00 00 07",
        0,
        "00 20",
        reply::start_auth_session_response(0x0300_0004).unwrap(),
    );
    start.parameters.extend([0; 32]);
    start.parameters.extend(bytes("00 00 01 00 10 00 0b"));
    let allocation = PcrSelectionList::from_indices(HashingAlgorithm::Sha384, &[2, 7]).unwrap();
    vec![
        start.with_start_nonce(32),
        Exchange::new(
            0x17a,
            "",
            0,
            "00 00 00 05 00 00 00 00 00 00 00 01",
            reply::get_capability(false, &CapabilityData::AssignedPcr(allocation)),
        ),
        Exchange::new(
            0x17f,
            POLICY,
            0,
            "00 00 00 00 00 01 00 0c 03 04 00 00",
            reply::success_empty(),
        ),
    ]
}

fn seal_commands(public: &Public, saved: &SavedContext, create_reply: Vec<u8>) -> Vec<Exchange> {
    let srk = PrimaryTemplate::EccStorage.to_public().unwrap();
    let mut primary = Exchange::new(
        0x131,
        OWNER,
        1,
        "00 04 00 00 00 00",
        reply::create_primary_sessions(saved.saved_handle, &srk).unwrap(),
    );
    primary.parameters.extend(srk.to_tpm2b_bytes());
    primary.parameters.extend(bytes("00 00 00 00 00 00"));

    let mut create = Exchange::new(0x153, PARENT, 1, "00 06 00 00 00 02 61 62", create_reply);
    create.parameters.extend(public.to_tpm2b_bytes());
    create.parameters.extend(bytes("00 00 00 00 00 00"));

    vec![
        primary,
        create,
        Exchange::new(0x162, PARENT, 0, "", response(&saved.to_tpm_bytes(), 0)),
        flush(PARENT),
    ]
}

fn load_commands(public: &Public, saved: &SavedContext) -> Vec<Exchange> {
    let mut load_parent = Exchange::new(0x161, "", 0, "", response(&bytes(PARENT), 0));
    load_parent.parameters.extend(saved.to_tpm_bytes());

    let mut load_object = Exchange::new(
        0x157,
        PARENT,
        1,
        "00 02 01 02",
        reply::load_sessions(0x8000_0009, &public.name().unwrap()).unwrap(),
    );
    load_object.parameters.extend(public.to_tpm2b_bytes());
    vec![load_parent, load_object]
}

/// Seal then unseal a product under empty auth or a PCR policy.
pub fn round_trip(product: &Path, policy: Option<Digest>) {
    let has_policy = policy.is_some();
    let public = PublicBuilder::sealed_data(policy.clone().unwrap_or_default()).unwrap();
    let saved = SavedContext {
        sequence: 5,
        saved_handle: 0x8000_0007,
        hierarchy: 0x4000_0001,
        context_blob: ContextData::try_from(vec![4, 5, 6]).unwrap(),
    };
    let product = product.to_str().unwrap();
    let mut seal = vec![
        "secret",
        "seal",
        "--plaintext-hex",
        "6162",
        "--out",
        product,
    ];
    let mut unseal = vec!["secret", "unseal", "--product", product, "--stdout-bin"];
    let mut steps = Vec::new();
    if let Some(policy) = policy {
        seal[1] = "pcr-seal";
        unseal[1] = "pcr-unseal";
        seal.extend(["-l", "sha384:2"]);
        unseal.extend(["-l", "sha384:2"]);
        steps.extend(policy_start());
        steps.push(Exchange::new(
            0x189,
            POLICY,
            0,
            "",
            reply::policy_digest(policy.as_bytes()).unwrap(),
        ));
        steps.push(flush(POLICY));
    }
    steps.extend(seal_commands(
        &public,
        &saved,
        reply::create_sessions(&public).unwrap(),
    ));
    let result: Value = serde_json::from_str(&run(&seal, steps).unwrap()).unwrap();
    assert_eq!(result["sealed"], json!(true));
    assert_eq!(result["out"], product);
    if has_policy {
        assert_eq!(result["pcrs"], "sha384:2");
    }

    let mut steps = load_commands(&public, &saved);
    if has_policy {
        steps.extend(policy_start());
        steps.push(
            Exchange::new(0x15e, OBJECT, 0, "", reply::unseal_sessions(b"ab").unwrap())
                .with_policy_auth(0x0300_0004, 32),
        );
        steps.push(flush(POLICY));
    } else {
        steps.push(Exchange::new(
            0x15e,
            OBJECT,
            1,
            "",
            reply::unseal_sessions(b"ab").unwrap(),
        ));
    }
    steps.extend([flush(OBJECT), flush(PARENT)]);
    assert_eq!(run(&unseal, steps).unwrap(), "__STDOUT_BIN__6162");
}

/// PCR-seal path that fails at Create and must leave no product file.
pub fn pcr_seal_create_fail_leaves_no_file(product: &Path) {
    let policy = [0x6b; 32];
    let public = PublicBuilder::sealed_data(Digest::try_from(&policy[..]).unwrap()).unwrap();
    let saved = SavedContext {
        sequence: 5,
        saved_handle: 0x8000_0007,
        hierarchy: 0x4000_0001,
        context_blob: ContextData::try_from(vec![4, 5, 6]).unwrap(),
    };
    let mut steps = policy_start();
    steps.push(Exchange::new(
        0x189,
        POLICY,
        0,
        "",
        reply::policy_digest(&policy).unwrap(),
    ));
    steps.push(flush(POLICY));
    steps.extend(
        seal_commands(&public, &saved, reply::tpm_error_rc(0x101))
            .into_iter()
            .take(2),
    );
    steps.push(flush(PARENT));
    let error = run(
        &[
            "secret",
            "pcr-seal",
            "--plaintext-hex",
            "6162",
            "-l",
            "sha384:2",
            "--out",
            product.to_str().unwrap(),
        ],
        steps,
    )
    .unwrap_err();
    assert!(
        matches!(error, rust_tpm::Error::Tpm { rc, command } if rc.raw() == 0x101 && command == 0x153.into())
    );
    assert!(!product.exists());
}
