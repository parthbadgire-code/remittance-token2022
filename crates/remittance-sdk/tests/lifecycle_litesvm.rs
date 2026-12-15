use litesvm::LiteSVM;
use remittance_sdk::{
    build_apply_pending_balance_instruction, build_approve_confidential_account_instruction,
    build_close_proof_context_instruction, build_confidential_transfer_from_contexts,
    build_configure_confidential_account_instructions, build_create_proof_context_instructions,
    build_create_user_ata_instruction, build_decommission_mint_instruction,
    build_deposit_confidential_instruction, build_fee_aware_transfer_instruction,
    build_freeze_account_instruction, build_kyc_thaw_account_instruction,
    build_mint_to_instruction, build_permanent_delegate_seizure_instruction,
    build_set_transfer_fee_instruction, build_v1_mint_instructions, build_v2_mint_instructions,
    build_withdraw_confidential_from_contexts, build_withdraw_withheld_fees_instruction,
    inspect_mint, inspect_token_account, prepare_confidential_transfer_proofs,
    prepare_withdraw_confidential_proofs, read_confidential_account_extension,
    ConfidentialTransferPlan, ConfidentialWalletKeys, OnChainMetadataParams, V1MintParams,
    V2MintParams, V1_MINT_EXTENSIONS, V2_MINT_EXTENSIONS,
};
use solana_clock::Clock;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_zk_sdk::{
    encryption::elgamal::ElGamalKeypair,
    zk_elgamal_proof_program::instruction::ProofInstruction,
};
use spl_token_2022_interface::{
    extension::{transfer_fee::instruction::transfer_checked_with_fee, ExtensionType},
    instruction::{burn_checked, TokenInstruction},
    state::{AccountState, Mint},
    ID as TOKEN_2022_PROGRAM_ID,
};

fn new_svm() -> LiteSVM {
    let mut svm = LiteSVM::new();
    let zk_ops_token_2022 = include_bytes!("fixtures/spl_token_2022_zk_ops.so");
    svm.add_program(TOKEN_2022_PROGRAM_ID, zk_ops_token_2022)
        .unwrap();
    svm
}

fn send_tx(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[Instruction],
) -> Result<litesvm::types::TransactionMetadata, Box<litesvm::types::FailedTransactionMetadata>> {
    svm.expire_blockhash();
    let msg = Message::new(ixs, Some(&payer.pubkey()));
    let tx = Transaction::new(signers, msg, svm.latest_blockhash());
    svm.send_transaction(tx).map_err(Box::new)
}

fn new_funded_keypair(svm: &mut LiteSVM, lamports: u64) -> Keypair {
    let kp = Keypair::new();
    svm.airdrop(&kp.pubkey(), lamports).unwrap();
    kp
}

fn sample_v1_params(
    payer: Pubkey,
    mint: Pubkey,
    authority: Pubkey,
    freeze_authority: Pubkey,
    close_authority: Pubkey,
) -> V1MintParams {
    V1MintParams {
        payer,
        mint,
        decimals: 6,
        mint_authority: authority,
        freeze_authority,
        close_authority,
        transfer_fee_config_authority: authority,
        withdraw_withheld_authority: authority,
        transfer_fee_basis_points: 50, // 0.50%
        maximum_fee: 25_000_000,       // 25.00 max fee
        metadata_update_authority: authority,
        metadata: OnChainMetadataParams {
            name: "Global Remittance USD".to_string(),
            symbol: "rUSD".to_string(),
            uri: "https://remit.example.org/metadata/rusd.json".to_string(),
            additional_metadata: vec![
                ("rail".to_string(), "cross-border-settlement".to_string()),
                ("compliance".to_string(), "kyc-gated".to_string()),
            ],
        },
    }
}

#[test]
fn v1_mint_extension_stack_sizing_ordering_and_self_metadata() {
    let mut svm = new_svm();
    let issuer = new_funded_keypair(&mut svm, 20_000_000_000);
    let freeze_auth = new_funded_keypair(&mut svm, 1_000_000_000);
    let close_auth = new_funded_keypair(&mut svm, 1_000_000_000);
    let mint = Keypair::new();

    let params = sample_v1_params(
        issuer.pubkey(),
        mint.pubkey(),
        issuer.pubkey(),
        freeze_auth.pubkey(),
        close_auth.pubkey(),
    );

    let plan = build_v1_mint_instructions(&params, |len| {
        svm.minimum_balance_for_rent_exemption(len)
    })
    .unwrap();

    // 1. Verify exact pre-InitializeMint length matches ExtensionType::try_calculate_account_len
    let expected_len = ExtensionType::try_calculate_account_len::<Mint>(V1_MINT_EXTENSIONS).unwrap();
    assert_eq!(plan.pre_init_mint_len, expected_len);
    assert!(plan.full_account_len_with_metadata > plan.pre_init_mint_len);

    // 2. Verify every extension-init instruction is ordered strictly BEFORE InitializeMint / InitializeMint2
    let init_mint_idx = plan
        .instructions
        .iter()
        .position(|ix| {
            ix.program_id == TOKEN_2022_PROGRAM_ID
                && matches!(
                    TokenInstruction::unpack(&ix.data),
                    Ok(TokenInstruction::InitializeMint { .. })
                        | Ok(TokenInstruction::InitializeMint2 { .. })
                )
        })
        .expect("InitializeMint2 must be present");

    // CreateAccount is index 0; indices 1..5 are the 4 extension initializers; index 5 is InitializeMint2
    assert_eq!(init_mint_idx, 5);
    for ext_ix in &plan.instructions[1..init_mint_idx] {
        assert_eq!(ext_ix.program_id, TOKEN_2022_PROGRAM_ID);
    }

    send_tx(&mut svm, &issuer, &[&issuer, &mint], &plan.instructions).unwrap();

    // 3. Read mint exclusively via StateWithExtensions
    let mint_acc = svm.get_account(&mint.pubkey()).unwrap();
    assert!(
        mint_acc.data.len() > plan.pre_init_mint_len
            && mint_acc.data.len() <= plan.full_account_len_with_metadata
    );

    let info = inspect_mint(&mint_acc.data).unwrap();
    assert!(info.is_initialized);
    assert_eq!(info.decimals, 6);
    assert_eq!(info.mint_authority, Some(issuer.pubkey()));
    assert_eq!(info.freeze_authority, Some(freeze_auth.pubkey()));
    assert_eq!(info.metadata_address, Some(mint.pubkey()));
    assert_eq!(info.default_account_state, Some(AccountState::Frozen));
    assert_eq!(info.close_authority, Some(close_auth.pubkey()));

    let fee_cfg = info.transfer_fee_config.expect("TransferFeeConfig missing");
    assert_eq!(fee_cfg.calculate_epoch_fee(0, 100_000_000), Some(500_000));

    let metadata = info.token_metadata.expect("Self-hosted TokenMetadata missing");
    assert_eq!(metadata.name, "Global Remittance USD");
    assert_eq!(metadata.symbol, "rUSD");
    assert_eq!(metadata.mint, mint.pubkey());
    assert_eq!(metadata.additional_metadata.len(), 2);
}

#[test]
fn v1_default_frozen_kyc_individual_thaw_and_dynamic_epoch_fee_transfer() {
    let mut svm = new_svm();
    let issuer = new_funded_keypair(&mut svm, 20_000_000_000);
    let freeze_auth = new_funded_keypair(&mut svm, 5_000_000_000);
    let close_auth = new_funded_keypair(&mut svm, 5_000_000_000);
    let relayer = new_funded_keypair(&mut svm, 5_000_000_000);
    let alice = new_funded_keypair(&mut svm, 5_000_000_000);
    let bob = new_funded_keypair(&mut svm, 5_000_000_000);
    let dave = new_funded_keypair(&mut svm, 5_000_000_000);
    let mint = Keypair::new();

    let params = sample_v1_params(
        issuer.pubkey(),
        mint.pubkey(),
        issuer.pubkey(),
        freeze_auth.pubkey(),
        close_auth.pubkey(),
    );
    let plan = build_v1_mint_instructions(&params, |len| {
        svm.minimum_balance_for_rent_exemption(len)
    })
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer, &mint], &plan.instructions).unwrap();

    // Relayer creates Alice, Bob, and issuer fee treasury ATAs -> all start Frozen
    let (alice_ata, create_alice_ix) =
        build_create_user_ata_instruction(&relayer.pubkey(), &alice.pubkey(), &mint.pubkey());
    let (bob_ata, create_bob_ix) =
        build_create_user_ata_instruction(&relayer.pubkey(), &bob.pubkey(), &mint.pubkey());
    let (treasury_ata, create_treasury_ix) =
        build_create_user_ata_instruction(&relayer.pubkey(), &issuer.pubkey(), &mint.pubkey());
    send_tx(
        &mut svm,
        &relayer,
        &[&relayer],
        &[create_alice_ix, create_bob_ix, create_treasury_ix],
    )
    .unwrap();

    let alice_before_kyc =
        inspect_token_account(&svm.get_account(&alice_ata).unwrap().data).unwrap();
    assert_eq!(alice_before_kyc.state, AccountState::Frozen);

    // Minting to a frozen pre-KYC account must fail
    let blocked_mint_ix =
        build_mint_to_instruction(&mint.pubkey(), &alice_ata, &issuer.pubkey(), 100_000_000, 6)
            .unwrap();
    assert!(
        send_tx(&mut svm, &issuer, &[&issuer], &[blocked_mint_ix]).is_err(),
        "minting into frozen pre-KYC account must fail"
    );

    // Freeze authority thaws Alice, Bob, and treasury individually after KYC clearance
    let thaw_alice =
        build_kyc_thaw_account_instruction(&alice_ata, &mint.pubkey(), &freeze_auth.pubkey())
            .unwrap();
    let thaw_bob =
        build_kyc_thaw_account_instruction(&bob_ata, &mint.pubkey(), &freeze_auth.pubkey())
            .unwrap();
    let thaw_treasury =
        build_kyc_thaw_account_instruction(&treasury_ata, &mint.pubkey(), &freeze_auth.pubkey())
            .unwrap();
    send_tx(
        &mut svm,
        &freeze_auth,
        &[&freeze_auth],
        &[thaw_alice, thaw_bob, thaw_treasury],
    )
    .unwrap();

    // Confirm mint-level DefaultAccountState remained Frozen by creating Dave's ATA afterwards
    let (dave_ata, create_dave_ix) =
        build_create_user_ata_instruction(&relayer.pubkey(), &dave.pubkey(), &mint.pubkey());
    send_tx(&mut svm, &relayer, &[&relayer], &[create_dave_ix]).unwrap();
    let dave_info = inspect_token_account(&svm.get_account(&dave_ata).unwrap().data).unwrap();
    assert_eq!(dave_info.state, AccountState::Frozen);

    // Mint 1,000 rUSD to Alice
    let mint_alice_ix = build_mint_to_instruction(
        &mint.pubkey(),
        &alice_ata,
        &issuer.pubkey(),
        1_000_000_000,
        6,
    )
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[mint_alice_ix]).unwrap();

    // Schedule a future epoch fee increase (from 50 bps to 125 bps) taking effect in future epochs
    let schedule_fee_ix =
        build_set_transfer_fee_instruction(&mint.pubkey(), &issuer.pubkey(), 125, 25_000_000)
            .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[schedule_fee_ix]).unwrap();

    // Epoch 0 transfer: 200 rUSD -> 50 bps = 1.00 rUSD (1_000_000)
    let epoch_0 = svm.get_sysvar::<Clock>().epoch;
    let mint_bytes_e0 = svm.get_account(&mint.pubkey()).unwrap().data;
    let (fee_e0, transfer_e0_ix) = build_fee_aware_transfer_instruction(
        &mint.pubkey(),
        &mint_bytes_e0,
        &alice_ata,
        &bob_ata,
        &alice.pubkey(),
        200_000_000,
        epoch_0,
    )
    .unwrap();
    assert_eq!(fee_e0, 1_000_000);
    send_tx(&mut svm, &alice, &[&alice], &[transfer_e0_ix]).unwrap();

    let bob_after_e0 = inspect_token_account(&svm.get_account(&bob_ata).unwrap().data).unwrap();
    assert_eq!(bob_after_e0.amount, 199_000_000);
    assert_eq!(bob_after_e0.withheld_fee_amount, Some(1_000_000));

    // Advance Clock to Epoch 5 so newer_transfer_fee (125 bps) becomes active
    let mut clock = svm.get_sysvar::<Clock>();
    clock.epoch = 5;
    svm.set_sysvar(&clock);

    // Using the cached Epoch 0 fee (1_000_000) at Epoch 5 must fail with FeeMismatch
    let stale_fee_ix = transfer_checked_with_fee(
        &TOKEN_2022_PROGRAM_ID,
        &alice_ata,
        &mint.pubkey(),
        &bob_ata,
        &alice.pubkey(),
        &[],
        200_000_000,
        6,
        fee_e0,
    )
    .unwrap();
    assert!(
        send_tx(&mut svm, &alice, &[&alice], &[stale_fee_ix]).is_err(),
        "stale cached fee rate must be rejected after epoch transition"
    );

    // Live calculate_epoch_fee(epoch = 5, 200_000_000) computes 2_500_000 (1.25%) and succeeds
    let mint_bytes_e5 = svm.get_account(&mint.pubkey()).unwrap().data;
    let (fee_e5, transfer_e5_ix) = build_fee_aware_transfer_instruction(
        &mint.pubkey(),
        &mint_bytes_e5,
        &alice_ata,
        &bob_ata,
        &alice.pubkey(),
        200_000_000,
        5,
    )
    .unwrap();
    assert_eq!(fee_e5, 2_500_000);
    send_tx(&mut svm, &alice, &[&alice], &[transfer_e5_ix]).unwrap();

    let bob_after_e5 = inspect_token_account(&svm.get_account(&bob_ata).unwrap().data).unwrap();
    assert_eq!(bob_after_e5.amount, 396_500_000);
    assert_eq!(bob_after_e5.withheld_fee_amount, Some(3_500_000));

    // Harvest/withdraw withheld fees to issuer revenue treasury
    let collect_ix = build_withdraw_withheld_fees_instruction(
        &mint.pubkey(),
        &treasury_ata,
        &issuer.pubkey(),
        &[&bob_ata],
    )
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[collect_ix]).unwrap();

    let treasury_info =
        inspect_token_account(&svm.get_account(&treasury_ata).unwrap().data).unwrap();
    assert_eq!(treasury_info.amount, 3_500_000);
}

#[test]
fn v1_mint_decommission_closes_mint_when_supply_zero() {
    let mut svm = new_svm();
    let issuer = new_funded_keypair(&mut svm, 10_000_000_000);
    let freeze_auth = new_funded_keypair(&mut svm, 1_000_000_000);
    let close_auth = new_funded_keypair(&mut svm, 1_000_000_000);
    let user = new_funded_keypair(&mut svm, 1_000_000_000);
    let mint = Keypair::new();

    let params = sample_v1_params(
        issuer.pubkey(),
        mint.pubkey(),
        issuer.pubkey(),
        freeze_auth.pubkey(),
        close_auth.pubkey(),
    );
    let plan = build_v1_mint_instructions(&params, |len| {
        svm.minimum_balance_for_rent_exemption(len)
    })
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer, &mint], &plan.instructions).unwrap();

    let (user_ata, create_ata_ix) =
        build_create_user_ata_instruction(&issuer.pubkey(), &user.pubkey(), &mint.pubkey());
    let thaw_ix =
        build_kyc_thaw_account_instruction(&user_ata, &mint.pubkey(), &freeze_auth.pubkey())
            .unwrap();
    let mint_ix =
        build_mint_to_instruction(&mint.pubkey(), &user_ata, &issuer.pubkey(), 50_000_000, 6)
            .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[create_ata_ix]).unwrap();
    send_tx(&mut svm, &freeze_auth, &[&freeze_auth], &[thaw_ix]).unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[mint_ix]).unwrap();

    // Closing while supply > 0 must fail
    let premature_close = build_decommission_mint_instruction(
        &mint.pubkey(),
        &close_auth.pubkey(),
        &close_auth.pubkey(),
    )
    .unwrap();
    assert!(send_tx(&mut svm, &close_auth, &[&close_auth], &[premature_close]).is_err());

    // Burn supply back to zero, then decommission the mint cleanly
    let burn_ix = burn_checked(
        &TOKEN_2022_PROGRAM_ID,
        &user_ata,
        &mint.pubkey(),
        &user.pubkey(),
        &[],
        50_000_000,
        6,
    )
    .unwrap();
    send_tx(&mut svm, &user, &[&user], &[burn_ix]).unwrap();

    let close_ix = build_decommission_mint_instruction(
        &mint.pubkey(),
        &close_auth.pubkey(),
        &close_auth.pubkey(),
    )
    .unwrap();
    send_tx(&mut svm, &close_auth, &[&close_auth], &[close_ix]).unwrap();

    let closed = svm.get_account(&mint.pubkey());
    assert!(closed.is_none() || closed.unwrap().lamports == 0);
}

#[test]
fn v2_reissued_mint_permanent_delegate_seizure_and_full_confidential_lifecycle() {
    let mut svm = new_svm();
    let issuer = new_funded_keypair(&mut svm, 30_000_000_000);
    let freeze_auth = new_funded_keypair(&mut svm, 5_000_000_000);
    let close_auth = new_funded_keypair(&mut svm, 5_000_000_000);
    let seizure_delegate = new_funded_keypair(&mut svm, 5_000_000_000);
    let ct_authority = new_funded_keypair(&mut svm, 5_000_000_000);
    let relayer = new_funded_keypair(&mut svm, 10_000_000_000);

    let sender = new_funded_keypair(&mut svm, 15_000_000_000);
    let recipient = new_funded_keypair(&mut svm, 15_000_000_000);
    let sanctioned = new_funded_keypair(&mut svm, 15_000_000_000);

    let auditor_elgamal = ElGamalKeypair::new_rand();
    let fee_harvester_elgamal = ElGamalKeypair::new_rand();

    let mint = Keypair::new();
    let v2_params = V2MintParams {
        v1: sample_v1_params(
            issuer.pubkey(),
            mint.pubkey(),
            issuer.pubkey(),
            freeze_auth.pubkey(),
            close_auth.pubkey(),
        ),
        permanent_delegate: seizure_delegate.pubkey(),
        confidential_transfer_authority: ct_authority.pubkey(),
        auditor_elgamal_pubkey: Some((*auditor_elgamal.pubkey()).into()),
        withdraw_withheld_elgamal_pubkey: (*fee_harvester_elgamal.pubkey()).into(),
    };

    let plan = build_v2_mint_instructions(&v2_params, |len| {
        svm.minimum_balance_for_rent_exemption(len)
    })
    .unwrap();

    let expected_v2_len =
        ExtensionType::try_calculate_account_len::<Mint>(V2_MINT_EXTENSIONS).unwrap();
    assert_eq!(plan.pre_init_mint_len, expected_v2_len);

    // Every extension-init instruction must precede InitializeMint2
    let init_mint_idx = plan
        .instructions
        .iter()
        .position(|ix| {
            ix.program_id == TOKEN_2022_PROGRAM_ID
                && matches!(
                    TokenInstruction::unpack(&ix.data),
                    Ok(TokenInstruction::InitializeMint2 { .. })
                )
        })
        .unwrap();
    assert_eq!(init_mint_idx, 8);

    send_tx(&mut svm, &issuer, &[&issuer, &mint], &plan.instructions).unwrap();

    let mint_info = inspect_mint(&svm.get_account(&mint.pubkey()).unwrap().data).unwrap();
    assert_eq!(mint_info.permanent_delegate, Some(seizure_delegate.pubkey()));
    assert_eq!(mint_info.confidential_auto_approve, Some(false)); // approve_policy = manual
    assert_eq!(
        mint_info.confidential_authority,
        Some(ct_authority.pubkey())
    );
    assert!(mint_info.has_confidential_transfer_fee_config);
    assert_eq!(mint_info.metadata_address, Some(mint.pubkey()));
    assert_eq!(mint_info.default_account_state, Some(AccountState::Frozen));

    // Permissionless ATA creation by relayer (not the owners!)
    let (sender_ata, ix1) =
        build_create_user_ata_instruction(&relayer.pubkey(), &sender.pubkey(), &mint.pubkey());
    let (recipient_ata, ix2) =
        build_create_user_ata_instruction(&relayer.pubkey(), &recipient.pubkey(), &mint.pubkey());
    let (sanctioned_ata, ix3) =
        build_create_user_ata_instruction(&relayer.pubkey(), &sanctioned.pubkey(), &mint.pubkey());
    let (compliance_ata, ix4) = build_create_user_ata_instruction(
        &relayer.pubkey(),
        &seizure_delegate.pubkey(),
        &mint.pubkey(),
    );
    send_tx(&mut svm, &relayer, &[&relayer], &[ix1, ix2, ix3, ix4]).unwrap();

    // KYC thaw all 4 accounts individually
    for ata in [&sender_ata, &recipient_ata, &sanctioned_ata, &compliance_ata] {
        let thaw =
            build_kyc_thaw_account_instruction(ata, &mint.pubkey(), &freeze_auth.pubkey()).unwrap();
        send_tx(&mut svm, &freeze_auth, &[&freeze_auth], &[thaw]).unwrap();
    }

    // Mint 1,000 rUSD to sender and 400 rUSD to sanctioned account
    let mint_sender = build_mint_to_instruction(
        &mint.pubkey(),
        &sender_ata,
        &issuer.pubkey(),
        1_000_000_000,
        6,
    )
    .unwrap();
    let mint_sanctioned = build_mint_to_instruction(
        &mint.pubkey(),
        &sanctioned_ata,
        &issuer.pubkey(),
        400_000_000,
        6,
    )
    .unwrap();
    send_tx(
        &mut svm,
        &issuer,
        &[&issuer],
        &[mint_sender, mint_sanctioned],
    )
    .unwrap();

    // 1. Public seizure via PermanentDelegate (without sanctioned user's signature!)
    let epoch = svm.get_sysvar::<Clock>().epoch;
    let mint_data = svm.get_account(&mint.pubkey()).unwrap().data;
    let (seizure_fee, seize_ix) = build_permanent_delegate_seizure_instruction(
        &mint.pubkey(),
        &mint_data,
        &sanctioned_ata,
        &compliance_ata,
        &seizure_delegate.pubkey(),
        400_000_000,
        epoch,
    )
    .unwrap();
    assert_eq!(seizure_fee, 2_000_000);
    send_tx(
        &mut svm,
        &seizure_delegate,
        &[&seizure_delegate],
        &[seize_ix],
    )
    .unwrap();
    assert_eq!(
        inspect_token_account(&svm.get_account(&sanctioned_ata).unwrap().data)
            .unwrap()
            .amount,
        0
    );
    assert_eq!(
        inspect_token_account(&svm.get_account(&compliance_ata).unwrap().data)
            .unwrap()
            .amount,
        398_000_000
    );

    // 2. ConfigureAccount MUST be owner-only (relayer attempting to configure sender's ATA fails)
    let sender_keys = ConfidentialWalletKeys::new_random();
    let recipient_keys = ConfidentialWalletKeys::new_random();

    let unauthorized_cfg_ixs = build_configure_confidential_account_instructions(
        &relayer.pubkey(),
        &sender_ata,
        &mint.pubkey(),
        &mint_data,
        &relayer.pubkey(), // wrong owner!
        &sender_keys,
    )
    .unwrap();
    assert!(
        send_tx(&mut svm, &relayer, &[&relayer], &unauthorized_cfg_ixs).is_err(),
        "non-owner must not be allowed to ConfigureAccount"
    );

    // Owners configure their own confidential accounts
    let sender_cfg_ixs = build_configure_confidential_account_instructions(
        &sender.pubkey(),
        &sender_ata,
        &mint.pubkey(),
        &mint_data,
        &sender.pubkey(),
        &sender_keys,
    )
    .unwrap();
    send_tx(&mut svm, &sender, &[&sender], &sender_cfg_ixs).unwrap();

    let recipient_cfg_ixs = build_configure_confidential_account_instructions(
        &recipient.pubkey(),
        &recipient_ata,
        &mint.pubkey(),
        &mint_data,
        &recipient.pubkey(),
        &recipient_keys,
    )
    .unwrap();
    send_tx(&mut svm, &recipient, &[&recipient], &recipient_cfg_ixs).unwrap();

    // Under manual approval policy, accounts start unapproved and Deposit must fail before approval
    let sender_unapproved =
        inspect_token_account(&svm.get_account(&sender_ata).unwrap().data).unwrap();
    assert_eq!(sender_unapproved.confidential_approved, Some(false));

    let premature_deposit = build_deposit_confidential_instruction(
        &sender_ata,
        &mint.pubkey(),
        &mint_data,
        &sender.pubkey(),
        600_000_000,
    )
    .unwrap();
    assert!(
        send_tx(&mut svm, &sender, &[&sender], &[premature_deposit]).is_err(),
        "DepositConfidentialTokens must fail until manual ApproveAccount is executed"
    );

    // Confidential Transfer Authority manually approves both accounts
    let approve_sender = build_approve_confidential_account_instruction(
        &sender_ata,
        &mint.pubkey(),
        &ct_authority.pubkey(),
    )
    .unwrap();
    let approve_recipient = build_approve_confidential_account_instruction(
        &recipient_ata,
        &mint.pubkey(),
        &ct_authority.pubkey(),
    )
    .unwrap();
    send_tx(
        &mut svm,
        &ct_authority,
        &[&ct_authority],
        &[approve_sender, approve_recipient],
    )
    .unwrap();

    assert_eq!(
        inspect_token_account(&svm.get_account(&sender_ata).unwrap().data)
            .unwrap()
            .confidential_approved,
        Some(true)
    );

    // 3. DepositConfidentialTokens: sender moves 600 rUSD from public balance into confidential pending
    let deposit_ix = build_deposit_confidential_instruction(
        &sender_ata,
        &mint.pubkey(),
        &mint_data,
        &sender.pubkey(),
        600_000_000,
    )
    .unwrap();
    send_tx(&mut svm, &sender, &[&sender], &[deposit_ix]).unwrap();

    let sender_after_deposit_bytes = svm.get_account(&sender_ata).unwrap().data;
    assert_eq!(
        inspect_token_account(&sender_after_deposit_bytes)
            .unwrap()
            .amount,
        400_000_000
    );
    let sender_ct_after_deposit =
        read_confidential_account_extension(&sender_after_deposit_bytes).unwrap();
    assert_eq!(
        sender_keys
            .decrypt_pending_balance(&sender_ct_after_deposit)
            .unwrap(),
        600_000_000
    );
    assert_eq!(
        sender_keys
            .decrypt_available_balance(&sender_ct_after_deposit)
            .unwrap(),
        0
    );

    // 4. ApplyPendingBalance on sender
    let (sender_new_avail, apply_sender_ix) = build_apply_pending_balance_instruction(
        &sender_ata,
        &sender_after_deposit_bytes,
        &sender.pubkey(),
        &sender_keys,
    )
    .unwrap();
    assert_eq!(sender_new_avail, 600_000_000);
    send_tx(&mut svm, &sender, &[&sender], &[apply_sender_ix]).unwrap();

    let sender_ready_bytes = svm.get_account(&sender_ata).unwrap().data;
    let sender_ct_ready = read_confidential_account_extension(&sender_ready_bytes).unwrap();
    assert_eq!(
        sender_keys.decrypt_pending_balance(&sender_ct_ready).unwrap(),
        0
    );
    assert_eq!(
        sender_keys
            .decrypt_available_balance(&sender_ct_ready)
            .unwrap(),
        600_000_000
    );

    // 5. Confidential Transfer: sender -> recipient for 200 rUSD (0.50% fee = 1 rUSD confidentially withheld)
    let recipient_ready_bytes = svm.get_account(&recipient_ata).unwrap().data;
    let transfer_plan = prepare_confidential_transfer_proofs(
        &mint_data,
        &sender_ready_bytes,
        &recipient_ready_bytes,
        &sender_keys,
        200_000_000,
        epoch,
    )
    .unwrap();

    match transfer_plan {
        ConfidentialTransferPlan::WithFee {
            equality_proof_data,
            transfer_amount_ciphertext_validity_proof_data,
            auditor_ciphertext_lo,
            auditor_ciphertext_hi,
            percentage_with_cap_proof_data,
            fee_ciphertext_validity_proof_data,
            range_proof_data,
            new_sender_available_balance,
            computed_fee,
        } => {
            assert_eq!(new_sender_available_balance, 400_000_000);
            assert_eq!(computed_fee, 1_000_000);

            let eq_ctx = Keypair::new();
            let tv_ctx = Keypair::new();
            let pct_ctx = Keypair::new();
            let fv_ctx = Keypair::new();
            let rng_ctx = Keypair::new();

            let eq_ixs = build_create_proof_context_instructions(
                &sender.pubkey(),
                &eq_ctx.pubkey(),
                &sender.pubkey(),
                ProofInstruction::VerifyCiphertextCommitmentEquality,
                &equality_proof_data,
                |len| svm.minimum_balance_for_rent_exemption(len),
            );
            send_tx(&mut svm, &sender, &[&sender, &eq_ctx], &eq_ixs).unwrap();

            let tv_ixs = build_create_proof_context_instructions(
                &sender.pubkey(),
                &tv_ctx.pubkey(),
                &sender.pubkey(),
                ProofInstruction::VerifyBatchedGroupedCiphertext3HandlesValidity,
                &transfer_amount_ciphertext_validity_proof_data,
                |len| svm.minimum_balance_for_rent_exemption(len),
            );
            send_tx(&mut svm, &sender, &[&sender, &tv_ctx], &tv_ixs).unwrap();

            let pct_ixs = build_create_proof_context_instructions(
                &sender.pubkey(),
                &pct_ctx.pubkey(),
                &sender.pubkey(),
                ProofInstruction::VerifyPercentageWithCap,
                &percentage_with_cap_proof_data,
                |len| svm.minimum_balance_for_rent_exemption(len),
            );
            send_tx(&mut svm, &sender, &[&sender, &pct_ctx], &pct_ixs).unwrap();

            let fv_ixs = build_create_proof_context_instructions(
                &sender.pubkey(),
                &fv_ctx.pubkey(),
                &sender.pubkey(),
                ProofInstruction::VerifyBatchedGroupedCiphertext2HandlesValidity,
                &fee_ciphertext_validity_proof_data,
                |len| svm.minimum_balance_for_rent_exemption(len),
            );
            send_tx(&mut svm, &sender, &[&sender, &fv_ctx], &fv_ixs).unwrap();

            let rng_ixs = build_create_proof_context_instructions(
                &sender.pubkey(),
                &rng_ctx.pubkey(),
                &sender.pubkey(),
                ProofInstruction::VerifyBatchedRangeProofU256,
                &range_proof_data,
                |len| svm.minimum_balance_for_rent_exemption(len),
            );
            send_tx(&mut svm, &sender, &[&sender, &rng_ctx], &rng_ixs).unwrap();

            let ct_transfer_ixs = build_confidential_transfer_from_contexts(
                &sender_ata,
                &mint.pubkey(),
                &recipient_ata,
                &sender.pubkey(),
                &sender_keys,
                new_sender_available_balance,
                &auditor_ciphertext_lo,
                &auditor_ciphertext_hi,
                &eq_ctx.pubkey(),
                &tv_ctx.pubkey(),
                &rng_ctx.pubkey(),
                Some((&pct_ctx.pubkey(), &fv_ctx.pubkey())),
            )
            .unwrap();
            send_tx(&mut svm, &sender, &[&sender], &ct_transfer_ixs).unwrap();

            // Clean up proof context state accounts
            let cleanup_ixs: Vec<Instruction> = [&eq_ctx, &tv_ctx, &pct_ctx, &fv_ctx, &rng_ctx]
                .into_iter()
                .map(|ctx_kp| {
                    build_close_proof_context_instruction(
                        &ctx_kp.pubkey(),
                        &sender.pubkey(),
                        &sender.pubkey(),
                    )
                })
                .collect();
            send_tx(&mut svm, &sender, &[&sender], &cleanup_ixs).unwrap();
        }
        ConfidentialTransferPlan::WithoutFee { .. } => {
            panic!("expected WithFee plan on fee-bearing V2 remittance mint");
        }
    }

    // Recipient public balance is still 0, while pending confidential balance is 199 rUSD
    let recipient_after_rx_bytes = svm.get_account(&recipient_ata).unwrap().data;
    assert_eq!(
        inspect_token_account(&recipient_after_rx_bytes)
            .unwrap()
            .amount,
        0
    );
    let recipient_ct_rx =
        read_confidential_account_extension(&recipient_after_rx_bytes).unwrap();
    assert_eq!(
        recipient_keys
            .decrypt_pending_balance(&recipient_ct_rx)
            .unwrap(),
        199_000_000
    );

    // 6. Recipient applies pending balance BEFORE withdrawing confidential tokens
    let (recipient_avail, apply_recipient_ix) = build_apply_pending_balance_instruction(
        &recipient_ata,
        &recipient_after_rx_bytes,
        &recipient.pubkey(),
        &recipient_keys,
    )
    .unwrap();
    assert_eq!(recipient_avail, 199_000_000);
    send_tx(&mut svm, &recipient, &[&recipient], &[apply_recipient_ix]).unwrap();

    // 7. WithdrawConfidentialTokens: recipient withdraws 150 rUSD back to public balance
    let recipient_pre_withdraw_bytes = svm.get_account(&recipient_ata).unwrap().data;
    let withdraw_proofs = prepare_withdraw_confidential_proofs(
        &mint_data,
        &recipient_pre_withdraw_bytes,
        &recipient_keys,
        150_000_000,
    )
    .unwrap();
    assert_eq!(withdraw_proofs.new_available_balance, 49_000_000);

    let w_eq_ctx = Keypair::new();
    let w_rng_ctx = Keypair::new();

    let w_eq_ixs = build_create_proof_context_instructions(
        &recipient.pubkey(),
        &w_eq_ctx.pubkey(),
        &recipient.pubkey(),
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &withdraw_proofs.equality_proof_data,
        |len| svm.minimum_balance_for_rent_exemption(len),
    );
    send_tx(&mut svm, &recipient, &[&recipient, &w_eq_ctx], &w_eq_ixs).unwrap();

    let w_rng_ixs = build_create_proof_context_instructions(
        &recipient.pubkey(),
        &w_rng_ctx.pubkey(),
        &recipient.pubkey(),
        ProofInstruction::VerifyBatchedRangeProofU64,
        &withdraw_proofs.range_proof_data,
        |len| svm.minimum_balance_for_rent_exemption(len),
    );
    send_tx(&mut svm, &recipient, &[&recipient, &w_rng_ctx], &w_rng_ixs).unwrap();

    let withdraw_ixs = build_withdraw_confidential_from_contexts(
        &recipient_ata,
        &mint.pubkey(),
        &recipient.pubkey(),
        &recipient_keys,
        150_000_000,
        withdraw_proofs.decimals,
        withdraw_proofs.new_available_balance,
        &w_eq_ctx.pubkey(),
        &w_rng_ctx.pubkey(),
    )
    .unwrap();
    send_tx(&mut svm, &recipient, &[&recipient], &withdraw_ixs).unwrap();

    let w_cleanup = vec![
        build_close_proof_context_instruction(
            &w_eq_ctx.pubkey(),
            &recipient.pubkey(),
            &recipient.pubkey(),
        ),
        build_close_proof_context_instruction(
            &w_rng_ctx.pubkey(),
            &recipient.pubkey(),
            &recipient.pubkey(),
        ),
    ];
    send_tx(&mut svm, &recipient, &[&recipient], &w_cleanup).unwrap();

    let recipient_final_bytes = svm.get_account(&recipient_ata).unwrap().data;
    assert_eq!(
        inspect_token_account(&recipient_final_bytes).unwrap().amount,
        150_000_000
    );
    let recipient_ct_final = read_confidential_account_extension(&recipient_final_bytes).unwrap();
    assert_eq!(
        recipient_keys
            .decrypt_available_balance(&recipient_ct_final)
            .unwrap(),
        49_000_000
    );
}

#[test]
fn v2_permanent_delegate_cannot_seize_once_sanctioned_balance_enters_confidential_pool() {
    let mut svm = new_svm();
    let issuer = new_funded_keypair(&mut svm, 20_000_000_000);
    let freeze_auth = new_funded_keypair(&mut svm, 5_000_000_000);
    let close_auth = new_funded_keypair(&mut svm, 5_000_000_000);
    let seizure_delegate = new_funded_keypair(&mut svm, 5_000_000_000);
    let ct_authority = new_funded_keypair(&mut svm, 5_000_000_000);
    let sanctioned_user = new_funded_keypair(&mut svm, 10_000_000_000);

    let auditor_elgamal = ElGamalKeypair::new_rand();
    let fee_elgamal = ElGamalKeypair::new_rand();
    let mint = Keypair::new();

    let v2_params = V2MintParams {
        v1: sample_v1_params(
            issuer.pubkey(),
            mint.pubkey(),
            issuer.pubkey(),
            freeze_auth.pubkey(),
            close_auth.pubkey(),
        ),
        permanent_delegate: seizure_delegate.pubkey(),
        confidential_transfer_authority: ct_authority.pubkey(),
        auditor_elgamal_pubkey: Some((*auditor_elgamal.pubkey()).into()),
        withdraw_withheld_elgamal_pubkey: (*fee_elgamal.pubkey()).into(),
    };
    let plan = build_v2_mint_instructions(&v2_params, |len| {
        svm.minimum_balance_for_rent_exemption(len)
    })
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer, &mint], &plan.instructions).unwrap();

    let (user_ata, ix1) = build_create_user_ata_instruction(
        &issuer.pubkey(),
        &sanctioned_user.pubkey(),
        &mint.pubkey(),
    );
    let (vault_ata, ix2) = build_create_user_ata_instruction(
        &issuer.pubkey(),
        &seizure_delegate.pubkey(),
        &mint.pubkey(),
    );
    send_tx(&mut svm, &issuer, &[&issuer], &[ix1, ix2]).unwrap();

    for ata in [&user_ata, &vault_ata] {
        let thaw =
            build_kyc_thaw_account_instruction(ata, &mint.pubkey(), &freeze_auth.pubkey()).unwrap();
        send_tx(&mut svm, &freeze_auth, &[&freeze_auth], &[thaw]).unwrap();
    }

    let mint_ix = build_mint_to_instruction(
        &mint.pubkey(),
        &user_ata,
        &issuer.pubkey(),
        500_000_000,
        6,
    )
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[mint_ix]).unwrap();

    let mint_data = svm.get_account(&mint.pubkey()).unwrap().data;
    let user_keys = ConfidentialWalletKeys::new_random();
    let cfg_ixs = build_configure_confidential_account_instructions(
        &sanctioned_user.pubkey(),
        &user_ata,
        &mint.pubkey(),
        &mint_data,
        &sanctioned_user.pubkey(),
        &user_keys,
    )
    .unwrap();
    send_tx(&mut svm, &sanctioned_user, &[&sanctioned_user], &cfg_ixs).unwrap();

    let approve_ix = build_approve_confidential_account_instruction(
        &user_ata,
        &mint.pubkey(),
        &ct_authority.pubkey(),
    )
    .unwrap();
    send_tx(&mut svm, &ct_authority, &[&ct_authority], &[approve_ix]).unwrap();

    // User front-runs sanctions enforcement by depositing 100% of their public balance into confidential state
    let deposit_ix = build_deposit_confidential_instruction(
        &user_ata,
        &mint.pubkey(),
        &mint_data,
        &sanctioned_user.pubkey(),
        500_000_000,
    )
    .unwrap();
    send_tx(&mut svm, &sanctioned_user, &[&sanctioned_user], &[deposit_ix]).unwrap();
    assert_eq!(
        inspect_token_account(&svm.get_account(&user_ata).unwrap().data)
            .unwrap()
            .amount,
        0
    );

    // PermanentDelegate seizure now fails because public Account.amount == 0
    let (_, seize_ix) = build_permanent_delegate_seizure_instruction(
        &mint.pubkey(),
        &mint_data,
        &user_ata,
        &vault_ata,
        &seizure_delegate.pubkey(),
        500_000_000,
        0,
    )
    .unwrap();
    assert!(
        send_tx(
            &mut svm,
            &seizure_delegate,
            &[&seizure_delegate],
            &[seize_ix]
        )
        .is_err(),
        "PermanentDelegate cannot seize tokens shielded inside confidential balances"
    );

    // Freeze authority can immobilize the account: internal pending-to-available consolidation
    // still completes, while any exit (Withdraw or Confidential Transfer) is rejected with AccountFrozen,
    // locking the shielded balance in permanent unseizable limbo.
    let freeze_ix =
        build_freeze_account_instruction(&user_ata, &mint.pubkey(), &freeze_auth.pubkey()).unwrap();
    send_tx(&mut svm, &freeze_auth, &[&freeze_auth], &[freeze_ix]).unwrap();

    let user_bytes = svm.get_account(&user_ata).unwrap().data;
    let (_, apply_ix) = build_apply_pending_balance_instruction(
        &user_ata,
        &user_bytes,
        &sanctioned_user.pubkey(),
        &user_keys,
    )
    .unwrap();
    send_tx(&mut svm, &sanctioned_user, &[&sanctioned_user], &[apply_ix]).unwrap();

    let user_frozen_bytes = svm.get_account(&user_ata).unwrap().data;
    let withdraw_proofs = prepare_withdraw_confidential_proofs(
        &mint_data,
        &user_frozen_bytes,
        &user_keys,
        500_000_000,
    )
    .unwrap();
    let eq_ctx = Keypair::new();
    let rng_ctx = Keypair::new();
    let eq_ixs = build_create_proof_context_instructions(
        &sanctioned_user.pubkey(),
        &eq_ctx.pubkey(),
        &sanctioned_user.pubkey(),
        ProofInstruction::VerifyCiphertextCommitmentEquality,
        &withdraw_proofs.equality_proof_data,
        |len| svm.minimum_balance_for_rent_exemption(len),
    );
    send_tx(
        &mut svm,
        &sanctioned_user,
        &[&sanctioned_user, &eq_ctx],
        &eq_ixs,
    )
    .unwrap();
    let rng_ixs = build_create_proof_context_instructions(
        &sanctioned_user.pubkey(),
        &rng_ctx.pubkey(),
        &sanctioned_user.pubkey(),
        ProofInstruction::VerifyBatchedRangeProofU64,
        &withdraw_proofs.range_proof_data,
        |len| svm.minimum_balance_for_rent_exemption(len),
    );
    send_tx(
        &mut svm,
        &sanctioned_user,
        &[&sanctioned_user, &rng_ctx],
        &rng_ixs,
    )
    .unwrap();

    // Even with valid ZK proofs, PermanentDelegate cannot sign Withdraw (OwnerMismatch)
    let delegate_withdraw_attempt = build_withdraw_confidential_from_contexts(
        &user_ata,
        &mint.pubkey(),
        &seizure_delegate.pubkey(),
        &user_keys,
        500_000_000,
        withdraw_proofs.decimals,
        withdraw_proofs.new_available_balance,
        &eq_ctx.pubkey(),
        &rng_ctx.pubkey(),
    )
    .unwrap();
    assert!(
        send_tx(
            &mut svm,
            &seizure_delegate,
            &[&seizure_delegate],
            &delegate_withdraw_attempt
        )
        .is_err(),
        "PermanentDelegate is rejected by ConfidentialTransferInstruction::Withdraw"
    );

    // And the frozen sanctioned user cannot withdraw either (AccountFrozen)
    let user_withdraw_attempt = build_withdraw_confidential_from_contexts(
        &user_ata,
        &mint.pubkey(),
        &sanctioned_user.pubkey(),
        &user_keys,
        500_000_000,
        withdraw_proofs.decimals,
        withdraw_proofs.new_available_balance,
        &eq_ctx.pubkey(),
        &rng_ctx.pubkey(),
    )
    .unwrap();
    assert!(
        send_tx(
            &mut svm,
            &sanctioned_user,
            &[&sanctioned_user],
            &user_withdraw_attempt
        )
        .is_err(),
        "Frozen account blocks WithdrawConfidentialTokens, leaving funds immobilized and unrecoverable"
    );
}
