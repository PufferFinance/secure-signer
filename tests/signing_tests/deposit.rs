use crate::common;
use crate::common::bls_keygen_helper::register_new_bls_key;
use crate::common::{eth_specs, signing_helper::*};
use puffersecuresigner::eth2::eth_signing::*;
use puffersecuresigner::eth2::eth_types::*;
use std::path::PathBuf;

fn deposit_request() -> BLSSignMsg {
    // Create a DepositRequest
    let req = mock_deposit_request();
    dbg!(&req);
    let signing_data: DepositRequest =
        serde_json::from_str(&req).expect("Failed to serialize mock DepositRequest");
    dbg!(&signing_data);
    BLSSignMsg::DEPOSIT(signing_data)
}

pub fn mock_deposit_request() -> String {
    let req = format!(
        r#"
        {{
            "type": "DEPOSIT",
            "genesis_fork_version":"00001020",
            "deposit": {{
                "pubkey": "0x8996c1117cb75927eb53db74b25c3668c0f7b08d34cdb8de1062bef578fb1c1e32032e0555e9f5be47cd5e8f0f2705d5",
                "withdrawal_credentials": "0x75362a41a82133d71eee01e602ad564c73590557bb7c994cf9be5620d2023a58",
                "amount":"32000000000"
            }}
        }}"#
    );
    req
}

#[tokio::test]
async fn test_aggregate_route_fails_from_invalid_pk_hex() {
    let port = common::read_secure_signer_port();
    let req = deposit_request();
    let bls_pk_hex = "0xdeadbeef".to_string();
    let (_resp, status) = make_signing_route_request(req, &bls_pk_hex, port)
        .await
        .unwrap();
    assert_eq!(status, 400);
}

// The sign route refuses deposit messages (#60), so these tests expect 400.
#[tokio::test]
async fn test_aggregate_deposit_happy_path() {
    let port = common::read_secure_signer_port();
    let req = deposit_request();
    let bls_pk_hex = register_new_bls_key(port).await.pk_hex;
    let (_resp, status) = make_signing_route_request(req, &bls_pk_hex, port)
        .await
        .unwrap();
    assert_eq!(status, 400);
}

#[tokio::test]
async fn test_aggregate_deposit_happy_path_test_vec() {
    let port = None;
    let req = deposit_request();
    let bls_pk_hex = common::setup_dummy_keypair();
    let (resp, status) = make_signing_route_request(req, &bls_pk_hex, port)
        .await
        .unwrap();
    assert_eq!(status, 400);
    assert!(resp.is_none());
}

#[tokio::test]
async fn test_sync_committee_message_eth2_specs() {
    let path: PathBuf = [eth_specs::BASE_DIR, "DepositMessage"].iter().collect();
    dbg!(&path);
    let port = common::read_secure_signer_port();
    let req = deposit_request();
    let bls_pk_hex = register_new_bls_key(port).await.pk_hex;
    let (_resp, status) = make_signing_route_request(req, &bls_pk_hex, port)
        .await
        .unwrap();
    assert_eq!(status, 400);
    let msgs = eth_specs::get_all_test_vecs("DepositMessage").unwrap();
    for msg in msgs.into_iter() {
        let (_resp, status) = make_signing_route_request(msg, &bls_pk_hex, port)
            .await
            .unwrap();
        assert_eq!(status, 400);
    }
}
