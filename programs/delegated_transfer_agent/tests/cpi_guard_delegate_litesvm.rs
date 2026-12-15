use anchor_lang::{
    prelude::Pubkey as AnchorPubkey, system_program::ID as SYSTEM_PROGRAM_ID, AccountDeserialize,
    InstructionData, ToAccountMetas,
};
use delegated_transfer_agent::{AgentPolicy, AGENT_POLICY_SEED};
use litesvm::LiteSVM;
use remittance_sdk::{
    build_approve_delegate_instruction, build_create_user_ata_instruction,
    build_enable_cpi_guard_instructions, build_kyc_thaw_account_instruction,
    build_mint_to_instruction, build_v1_mint_instructions, inspect_token_account,
    OnChainMetadataParams, V1MintParams,
};
use solana_instruction::{AccountMeta as SvmAccountMeta, Instruction as SvmInstruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey as SvmPubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use spl_token_2022_interface::ID as TOKEN_2022_PROGRAM_ID;

fn to_anchor(pk: &SvmPubkey) -> AnchorPubkey {
    AnchorPubkey::new_from_array(pk.to_bytes())
}

fn to_svm(pk: &AnchorPubkey) -> SvmPubkey {
    SvmPubkey::new_from_array(pk.to_bytes())
}

fn build_anchor_ix(
    program_id: AnchorPubkey,
    accounts: impl ToAccountMetas,
    data: impl InstructionData,
) -> SvmInstruction {
    let metas = accounts
        .to_account_metas(None)
        .into_iter()
        .map(|m| SvmAccountMeta {
            pubkey: to_svm(&m.pubkey),
            is_signer: m.is_signer,
            is_writable: m.is_writable,
        })
        .collect();
    SvmInstruction {
        program_id: to_svm(&program_id),
        accounts: metas,
        data: data.data(),
    }
}

fn send_tx(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[SvmInstruction],
) -> Result<litesvm::types::TransactionMetadata, Box<litesvm::types::FailedTransactionMetadata>> {
    svm.expire_blockhash();
    let msg = Message::new(ixs, Some(&payer.pubkey()));
    let tx = Transaction::new(signers, msg, svm.latest_blockhash());
    svm.send_transaction(tx).map_err(Box::new)
}

#[test]
fn delegated_agent_transfer_works_unmodified_after_cpi_guard_enabled() {
    let mut svm = LiteSVM::new();
    let program_bytes = include_bytes!("../../../target/deploy/delegated_transfer_agent.so");
    let program_id_svm = to_svm(&delegated_transfer_agent::id());
    svm.add_program(program_id_svm, program_bytes).unwrap();

    let issuer = Keypair::new();
    let freeze_auth = Keypair::new();
    let close_auth = Keypair::new();
    let user = Keypair::new();
    let keeper = Keypair::new();
    let merchant = Keypair::new();
    let mint = Keypair::new();

    for kp in [&issuer, &freeze_auth, &close_auth, &user, &keeper, &merchant] {
        svm.airdrop(&kp.pubkey(), 10_000_000_000).unwrap();
    }

    // 1. Issue V1 remittance stablecoin mint (50 bps protocol transfer fee)
    let v1_params = V1MintParams {
        payer: issuer.pubkey(),
        mint: mint.pubkey(),
        decimals: 6,
        mint_authority: issuer.pubkey(),
        freeze_authority: freeze_auth.pubkey(),
        close_authority: close_auth.pubkey(),
        transfer_fee_config_authority: issuer.pubkey(),
        withdraw_withheld_authority: issuer.pubkey(),
        transfer_fee_basis_points: 50,
        maximum_fee: 25_000_000,
        metadata_update_authority: issuer.pubkey(),
        metadata: OnChainMetadataParams {
            name: "Global Remittance USD".to_string(),
            symbol: "rUSD".to_string(),
            uri: "https://remit.example.org/metadata/rusd.json".to_string(),
            additional_metadata: vec![],
        },
    };
    let plan = build_v1_mint_instructions(&v1_params, |len| {
        svm.minimum_balance_for_rent_exemption(len)
    })
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer, &mint], &plan.instructions).unwrap();

    // 2. Create & KYC-thaw user and merchant ATAs, mint 1,000 rUSD to user
    let (user_ata, ix_u) =
        build_create_user_ata_instruction(&issuer.pubkey(), &user.pubkey(), &mint.pubkey());
    let (merchant_ata, ix_m) =
        build_create_user_ata_instruction(&issuer.pubkey(), &merchant.pubkey(), &mint.pubkey());
    send_tx(&mut svm, &issuer, &[&issuer], &[ix_u, ix_m]).unwrap();

    for ata in [&user_ata, &merchant_ata] {
        let thaw =
            build_kyc_thaw_account_instruction(ata, &mint.pubkey(), &freeze_auth.pubkey()).unwrap();
        send_tx(&mut svm, &freeze_auth, &[&freeze_auth], &[thaw]).unwrap();
    }

    let mint_ix = build_mint_to_instruction(
        &mint.pubkey(),
        &user_ata,
        &issuer.pubkey(),
        1_000_000_000,
        6,
    )
    .unwrap();
    send_tx(&mut svm, &issuer, &[&issuer], &[mint_ix]).unwrap();

    // 3. Register on-chain AgentPolicy PDA for automated keeper execution
    let (agent_policy_pda, _) =
        SvmPubkey::find_program_address(&[AGENT_POLICY_SEED, user_ata.as_ref()], &program_id_svm);

    let register_ix = build_anchor_ix(
        delegated_transfer_agent::id(),
        delegated_transfer_agent::accounts::RegisterAgent {
            owner: to_anchor(&user.pubkey()),
            mint: to_anchor(&mint.pubkey()),
            source_token_account: to_anchor(&user_ata),
            agent_policy: to_anchor(&agent_policy_pda),
            token_program: to_anchor(&TOKEN_2022_PROGRAM_ID),
            system_program: SYSTEM_PROGRAM_ID,
        },
        delegated_transfer_agent::instruction::RegisterAgent {
            keeper: to_anchor(&keeper.pubkey()),
            max_per_tx: 300_000_000,
        },
    );
    send_tx(&mut svm, &user, &[&user], &[register_ix]).unwrap();

    // 4. User approves AgentPolicy PDA for 500 rUSD via top-level ApproveChecked
    let approve_ix = build_approve_delegate_instruction(
        &user_ata,
        &mint.pubkey(),
        &agent_policy_pda,
        &user.pubkey(),
        500_000_000,
        6,
    )
    .unwrap();
    send_tx(&mut svm, &user, &[&user], &[approve_ix]).unwrap();

    // 5. Execute delegated transfer BEFORE CPI Guard is enabled (100 rUSD)
    let delegated_tx_before = build_anchor_ix(
        delegated_transfer_agent::id(),
        delegated_transfer_agent::accounts::ExecuteDelegatedTransfer {
            keeper: to_anchor(&keeper.pubkey()),
            agent_policy: to_anchor(&agent_policy_pda),
            mint: to_anchor(&mint.pubkey()),
            source_token_account: to_anchor(&user_ata),
            destination_token_account: to_anchor(&merchant_ata),
            token_program: to_anchor(&TOKEN_2022_PROGRAM_ID),
        },
        delegated_transfer_agent::instruction::ExecuteDelegatedTransfer {
            amount: 100_000_000,
        },
    );
    send_tx(&mut svm, &keeper, &[&keeper], &[delegated_tx_before]).unwrap();

    let merchant_pre_guard =
        inspect_token_account(&svm.get_account(&merchant_ata).unwrap().data).unwrap();
    assert_eq!(merchant_pre_guard.amount, 99_500_000);
    assert_eq!(merchant_pre_guard.withheld_fee_amount, Some(500_000));

    // 6. User enables CPI Guard on their token account AFTER delegation
    let enable_cpi_guard_ixs =
        build_enable_cpi_guard_instructions(&user_ata, &user.pubkey(), &user.pubkey()).unwrap();
    send_tx(&mut svm, &user, &[&user], &enable_cpi_guard_ixs).unwrap();

    let user_after_guard =
        inspect_token_account(&svm.get_account(&user_ata).unwrap().data).unwrap();
    assert!(user_after_guard.cpi_guard_enabled);
    assert_eq!(user_after_guard.delegate, Some(agent_policy_pda));
    assert_eq!(user_after_guard.delegated_amount, 400_000_000);

    // 7. Confirm CPI Guard actively blocks owner-signed CPI transfers through the program
    let blocked_owner_cpi_ix = build_anchor_ix(
        delegated_transfer_agent::id(),
        delegated_transfer_agent::accounts::AttemptOwnerCpiTransfer {
            owner: to_anchor(&user.pubkey()),
            mint: to_anchor(&mint.pubkey()),
            source_token_account: to_anchor(&user_ata),
            destination_token_account: to_anchor(&merchant_ata),
            token_program: to_anchor(&TOKEN_2022_PROGRAM_ID),
        },
        delegated_transfer_agent::instruction::AttemptOwnerCpiTransfer { amount: 50_000_000 },
    );
    let err = send_tx(&mut svm, &user, &[&user], &[blocked_owner_cpi_ix])
        .expect_err("CPI Guard must block owner-signed CPI transfers");
    let joined_logs = err.meta.logs.join("\n");
    assert!(
        joined_logs.contains("CPI Guard") || joined_logs.contains("custom program error"),
        "unexpected logs: {joined_logs}"
    );

    // 8. Confirm the EXACT SAME delegated-transfer instruction succeeds UNMODIFIED with CPI Guard active!
    let delegated_tx_after = build_anchor_ix(
        delegated_transfer_agent::id(),
        delegated_transfer_agent::accounts::ExecuteDelegatedTransfer {
            keeper: to_anchor(&keeper.pubkey()),
            agent_policy: to_anchor(&agent_policy_pda),
            mint: to_anchor(&mint.pubkey()),
            source_token_account: to_anchor(&user_ata),
            destination_token_account: to_anchor(&merchant_ata),
            token_program: to_anchor(&TOKEN_2022_PROGRAM_ID),
        },
        delegated_transfer_agent::instruction::ExecuteDelegatedTransfer {
            amount: 200_000_000,
        },
    );
    send_tx(&mut svm, &keeper, &[&keeper], &[delegated_tx_after]).unwrap();

    // Verify final balances, fee withholding, remaining delegation, and policy accounting
    let user_final = inspect_token_account(&svm.get_account(&user_ata).unwrap().data).unwrap();
    assert!(user_final.cpi_guard_enabled);
    assert_eq!(user_final.amount, 700_000_000);
    assert_eq!(user_final.delegated_amount, 200_000_000);

    let merchant_final =
        inspect_token_account(&svm.get_account(&merchant_ata).unwrap().data).unwrap();
    assert_eq!(merchant_final.amount, 298_500_000);
    assert_eq!(merchant_final.withheld_fee_amount, Some(1_500_000));

    let policy_acc = svm.get_account(&agent_policy_pda).unwrap();
    let mut slice: &[u8] = &policy_acc.data;
    let policy = AgentPolicy::try_deserialize(&mut slice).unwrap();
    assert_eq!(policy.total_transferred, 300_000_000);
}
