use asdev_seal::{
    hash_secret, verify_secret, AsdevSeal, BlindIndexOptions, SealOptions, UnsealOptions,
};
use serde::{Deserialize, Serialize};
use std::io::{self, Read};

#[derive(Deserialize)]
struct Input {
    key: String,
    #[serde(rename = "keyId")]
    key_id: String,
    plaintext: String,
    context: String,
    #[serde(rename = "nodeToken")]
    node_token: String,
    #[serde(rename = "nodeBlindIndex")]
    node_blind_index: String,
    #[serde(rename = "nodeSecretHash")]
    node_secret_hash: String,
    secret: String,
}

#[derive(Serialize)]
struct Output {
    #[serde(rename = "rustUnsealedNode")]
    rust_unsealed_node: String,
    #[serde(rename = "rustToken")]
    rust_token: String,
    #[serde(rename = "rustBlindIndex")]
    rust_blind_index: String,
    #[serde(rename = "blindIndexMatch")]
    blind_index_match: bool,
    #[serde(rename = "rustVerifiedNodeHash")]
    rust_verified_node_hash: bool,
    #[serde(rename = "rustSecretHash")]
    rust_secret_hash: String,
}

fn main() {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw).expect("failed to read stdin");
    let input: Input = serde_json::from_str(&raw).expect("invalid json input");

    let seal = AsdevSeal::new(&input.key, Some(&input.key_id), None)
        .expect("failed to init AsdevSeal");

    let rust_unsealed_node = seal
        .unseal(
            &input.node_token,
            UnsealOptions {
                context: Some(&input.context),
            },
        )
        .expect("Rust failed to unseal Node token");

    let rust_token = seal
        .seal(
            &input.plaintext,
            SealOptions {
                context: Some(&input.context),
                ttl_seconds: None,
            },
        )
        .expect("Rust failed to seal");

    let rust_blind_index = seal.blind_index(
        &input.plaintext,
        BlindIndexOptions {
            context: &input.context,
            normalize: true,
            length: 64,
        },
    );

    let rust_verified_node_hash = verify_secret(&input.secret, &input.node_secret_hash);
    let rust_secret_hash = hash_secret(&input.secret, Some(100_000)).expect("Rust hash failed");

    let output = Output {
        rust_unsealed_node,
        rust_token,
        blind_index_match: rust_blind_index == input.node_blind_index,
        rust_blind_index,
        rust_verified_node_hash,
        rust_secret_hash,
    };

    println!("{}", serde_json::to_string(&output).unwrap());
}
