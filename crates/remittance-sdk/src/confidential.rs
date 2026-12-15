use bytemuck::Pod;
use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use solana_zk_sdk::{
    encryption::{
        auth_encryption::{AeCiphertext, AeKey},
        elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
        pod::{
            auth_encryption::PodAeCiphertext,
            elgamal::{PodElGamalCiphertext, PodElGamalPubkey},
        },
    },
    zk_elgamal_proof_program::{
        self,
        instruction::{close_context_state, ContextStateInfo, ProofInstruction},
        proof_data::{
            BatchedGroupedCiphertext2HandlesValidityProofData,
            BatchedGroupedCiphertext3HandlesValidityProofData, BatchedRangeProofU128Data,
            BatchedRangeProofU256Data, BatchedRangeProofU64Data,
            CiphertextCommitmentEqualityProofData, PercentageWithCapProofData,
            PubkeyValidityProofData, ZkProofData,
        },
        state::ProofContextState,
    },
};
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::{
            instruction::{
                apply_pending_balance, approve_account, configure_account, deposit, transfer,
                transfer_with_fee, withdraw,
            },
            ConfidentialTransferAccount, ConfidentialTransferMint,
            DEFAULT_MAXIMUM_PENDING_BALANCE_CREDIT_COUNTER, PENDING_BALANCE_LO_BIT_LENGTH,
        },
        confidential_transfer_fee::ConfidentialTransferFeeConfig,
        transfer_fee::TransferFeeConfig,
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    instruction::reallocate,
    state::{Account, Mint},
    ID as TOKEN_2022_PROGRAM_ID,
};
use spl_token_confidential_transfer_proof_extraction::instruction::ProofLocation;
use spl_token_confidential_transfer_proof_generation::{
    transfer::transfer_split_proof_data, transfer_with_fee::transfer_with_fee_split_proof_data,
    withdraw::withdraw_proof_data,
};

use crate::error::RemittanceError;

/// Client-side confidential key material owned strictly by the token account holder.
pub struct ConfidentialWalletKeys {
    pub elgamal_keypair: ElGamalKeypair,
    pub ae_key: AeKey,
}

impl ConfidentialWalletKeys {
    pub fn new_random() -> Self {
        Self {
            elgamal_keypair: ElGamalKeypair::new_rand(),
            ae_key: AeKey::new_rand(),
        }
    }

    pub fn elgamal_pubkey_pod(&self) -> PodElGamalPubkey {
        (*self.elgamal_keypair.pubkey()).into()
    }

    /// Decrypts the account's current `decryptable_available_balance` (AES-GCM-SIV).
    pub fn decrypt_available_balance(
        &self,
        ct_account: &ConfidentialTransferAccount,
    ) -> Result<u64, RemittanceError> {
        let ae_ct: AeCiphertext = ct_account
            .decryptable_available_balance
            .try_into()
            .map_err(|_| RemittanceError::DecryptionFailed)?;
        self.ae_key
            .decrypt(&ae_ct)
            .ok_or(RemittanceError::DecryptionFailed)
    }

    /// Decrypts the account's Twisted ElGamal `pending_balance_lo` + `pending_balance_hi`
    /// and combines them using `PENDING_BALANCE_LO_BIT_LENGTH` (16-bit lo, 32-bit hi).
    pub fn decrypt_pending_balance(
        &self,
        ct_account: &ConfidentialTransferAccount,
    ) -> Result<u64, RemittanceError> {
        let pending_lo: ElGamalCiphertext = ct_account
            .pending_balance_lo
            .try_into()
            .map_err(|_| RemittanceError::DecryptionFailed)?;
        let pending_hi: ElGamalCiphertext = ct_account
            .pending_balance_hi
            .try_into()
            .map_err(|_| RemittanceError::DecryptionFailed)?;

        let lo = self
            .elgamal_keypair
            .secret()
            .decrypt_u32(&pending_lo)
            .ok_or(RemittanceError::DecryptionFailed)?;
        let hi = self
            .elgamal_keypair
            .secret()
            .decrypt_u32(&pending_hi)
            .ok_or(RemittanceError::DecryptionFailed)?;

        hi.checked_shl(PENDING_BALANCE_LO_BIT_LENGTH)
            .and_then(|shifted_hi| shifted_hi.checked_add(lo))
            .ok_or(RemittanceError::PendingBalanceConversion)
    }
}

fn set_compute_unit_limit_ix(units: u32) -> Instruction {
    // ComputeBudget111111111111111111111111111111
    let compute_budget_id = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");
    let mut data = Vec::with_capacity(5);
    data.push(2u8); // SetComputeUnitLimit discriminator
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: compute_budget_id,
        accounts: vec![],
        data,
    }
}

/// Helper to create and verify a single ZK ElGamal proof context state account in its own transaction
/// so complex multi-proof confidential operations stay well under Solana's 1232-byte legacy tx limit
/// and allocate sufficient compute units (500,000 CUs) for U128/U256 batched range proofs.
pub fn build_create_proof_context_instructions<T, U>(
    payer: &Pubkey,
    context_state_account: &Pubkey,
    context_state_authority: &Pubkey,
    proof_instruction: ProofInstruction,
    proof_data: &T,
    rent_exemption_for_len: impl Fn(usize) -> u64,
) -> Vec<Instruction>
where
    T: Pod + ZkProofData<U>,
    U: Pod,
{
    let space = core::mem::size_of::<ProofContextState<U>>();
    let rent = rent_exemption_for_len(space);

    let cu_ix = set_compute_unit_limit_ix(500_000);
    let create_ix = solana_system_interface::instruction::create_account(
        payer,
        context_state_account,
        rent,
        space as u64,
        &zk_elgamal_proof_program::id(),
    );

    let verify_ix = proof_instruction.encode_verify_proof(
        Some(ContextStateInfo {
            context_state_account,
            context_state_authority,
        }),
        proof_data,
    );

    vec![cu_ix, create_ix, verify_ix]
}

/// Closes a consumed ZK ElGamal proof context state account to reclaim rent.
pub fn build_close_proof_context_instruction(
    context_state_account: &Pubkey,
    destination_account: &Pubkey,
    context_state_authority: &Pubkey,
) -> Instruction {
    close_context_state(
        ContextStateInfo {
            context_state_account,
            context_state_authority,
        },
        destination_account,
    )
}

/// Owner-only `ConfigureAccount` setup (distinct from permissionless ATA creation):
/// 1. Reallocates the user's Token-2022 account for `ConfidentialTransferAccount`
///    (and `ConfidentialTransferFeeAmount` when the mint carries `ConfidentialTransferFeeConfig`).
/// 2. Verifies `PubkeyValidityProofData` proving the owner holds a valid ElGamal keypair.
/// 3. Initializes the account's confidential extension with zero encrypted balance.
pub fn build_configure_confidential_account_instructions(
    payer: &Pubkey,
    token_account: &Pubkey,
    mint: &Pubkey,
    mint_data: &[u8],
    owner: &Pubkey,
    keys: &ConfidentialWalletKeys,
) -> Result<Vec<Instruction>, RemittanceError> {
    let mint_state = StateWithExtensions::<Mint>::unpack(mint_data)?;
    let has_ct_fee = mint_state
        .get_extension::<ConfidentialTransferFeeConfig>()
        .is_ok();

    let mut extension_types = vec![ExtensionType::ConfidentialTransferAccount];
    if has_ct_fee {
        extension_types.push(ExtensionType::ConfidentialTransferFeeAmount);
    }

    let realloc_ix = reallocate(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        payer,
        owner,
        &[],
        &extension_types,
    )?;

    let zero_decryptable: PodAeCiphertext = keys.ae_key.encrypt(0).into();
    let proof_data = PubkeyValidityProofData::new(&keys.elgamal_keypair)
        .map_err(|_| RemittanceError::ConfidentialProofGeneration("PubkeyValidityProofData"))?;

    let mut ixs = vec![realloc_ix];
    let mut configure_ixs = configure_account(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        mint,
        &zero_decryptable,
        DEFAULT_MAXIMUM_PENDING_BALANCE_CREDIT_COUNTER,
        owner,
        &[],
        ProofLocation::InstructionOffset(1.try_into().unwrap(), &proof_data),
    )?;
    ixs.append(&mut configure_ixs);

    Ok(ixs)
}

/// Under `approve_policy = manual` (`auto_approve_new_accounts = false`), the mint's
/// confidential transfer authority must explicitly approve each configured account before
/// confidential deposits or incoming confidential transfers are permitted.
pub fn build_approve_confidential_account_instruction(
    token_account: &Pubkey,
    mint: &Pubkey,
    confidential_transfer_authority: &Pubkey,
) -> Result<Instruction, RemittanceError> {
    Ok(approve_account(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        mint,
        confidential_transfer_authority,
        &[],
    )?)
}

/// Moves public balance (`Account.amount`) into the account's confidential `pending_balance`.
pub fn build_deposit_confidential_instruction(
    token_account: &Pubkey,
    mint: &Pubkey,
    mint_data: &[u8],
    owner: &Pubkey,
    amount: u64,
) -> Result<Instruction, RemittanceError> {
    let mint_state = StateWithExtensions::<Mint>::unpack(mint_data)?;
    Ok(deposit(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        mint,
        amount,
        mint_state.base.decimals,
        owner,
        &[],
    )?)
}

/// Applies all pending confidential credits (from `Deposit` or incoming confidential `Transfer`)
/// into `available_balance` and updates `decryptable_available_balance`.
pub fn build_apply_pending_balance_instruction(
    token_account: &Pubkey,
    token_account_data: &[u8],
    owner: &Pubkey,
    keys: &ConfidentialWalletKeys,
) -> Result<(u64, Instruction), RemittanceError> {
    let account_state = StateWithExtensions::<Account>::unpack(token_account_data)?;
    let ct_account = account_state.get_extension::<ConfidentialTransferAccount>()?;

    let current_avail = keys.decrypt_available_balance(ct_account)?;
    let pending_amount = keys.decrypt_pending_balance(ct_account)?;
    let new_available_balance = current_avail
        .checked_add(pending_amount)
        .ok_or(RemittanceError::FeeCalculationOverflow)?;

    let new_decryptable: PodAeCiphertext = keys.ae_key.encrypt(new_available_balance).into();
    let expected_counter = u64::from(ct_account.actual_pending_balance_credit_counter);

    let ix = apply_pending_balance(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        expected_counter,
        &new_decryptable,
        owner,
        &[],
    )?;

    Ok((new_available_balance, ix))
}

/// Split ZK proofs and auditor ciphertexts for a confidential transfer.
pub enum ConfidentialTransferPlan {
    WithoutFee {
        equality_proof_data: CiphertextCommitmentEqualityProofData,
        ciphertext_validity_proof_data: BatchedGroupedCiphertext3HandlesValidityProofData,
        auditor_ciphertext_lo: PodElGamalCiphertext,
        auditor_ciphertext_hi: PodElGamalCiphertext,
        range_proof_data: BatchedRangeProofU128Data,
        new_sender_available_balance: u64,
    },
    WithFee {
        equality_proof_data: CiphertextCommitmentEqualityProofData,
        transfer_amount_ciphertext_validity_proof_data:
            BatchedGroupedCiphertext3HandlesValidityProofData,
        auditor_ciphertext_lo: PodElGamalCiphertext,
        auditor_ciphertext_hi: PodElGamalCiphertext,
        percentage_with_cap_proof_data: PercentageWithCapProofData,
        fee_ciphertext_validity_proof_data: BatchedGroupedCiphertext2HandlesValidityProofData,
        range_proof_data: BatchedRangeProofU256Data,
        new_sender_available_balance: u64,
        computed_fee: u64,
    },
}

/// Generates all required Twisted ElGamal ZK proofs for a confidential transfer between two
/// approved accounts, reading mint & account state exclusively via `StateWithExtensions`.
pub fn prepare_confidential_transfer_proofs(
    mint_data: &[u8],
    sender_account_data: &[u8],
    recipient_account_data: &[u8],
    sender_keys: &ConfidentialWalletKeys,
    transfer_amount: u64,
    current_epoch: u64,
) -> Result<ConfidentialTransferPlan, RemittanceError> {
    let mint_state = StateWithExtensions::<Mint>::unpack(mint_data)?;
    let ct_mint = mint_state.get_extension::<ConfidentialTransferMint>()?;

    let sender_state = StateWithExtensions::<Account>::unpack(sender_account_data)?;
    let sender_ct = sender_state.get_extension::<ConfidentialTransferAccount>()?;

    let recipient_state = StateWithExtensions::<Account>::unpack(recipient_account_data)?;
    let recipient_ct = recipient_state.get_extension::<ConfidentialTransferAccount>()?;

    let current_available_balance = sender_keys.decrypt_available_balance(sender_ct)?;
    let current_available_ciphertext: ElGamalCiphertext = sender_ct
        .available_balance
        .try_into()
        .map_err(|_| RemittanceError::DecryptionFailed)?;
    let current_decryptable_ciphertext: AeCiphertext = sender_ct
        .decryptable_available_balance
        .try_into()
        .map_err(|_| RemittanceError::DecryptionFailed)?;

    let recipient_elgamal_pubkey: ElGamalPubkey = recipient_ct
        .elgamal_pubkey
        .try_into()
        .map_err(|_| RemittanceError::DecryptionFailed)?;

    let auditor_pod_opt: Option<PodElGamalPubkey> = ct_mint.auditor_elgamal_pubkey.into();
    let auditor_elgamal_pubkey: Option<ElGamalPubkey> = match auditor_pod_opt {
        Some(pod) => Some(
            pod.try_into()
                .map_err(|_| RemittanceError::DecryptionFailed)?,
        ),
        None => None,
    };

    let new_sender_available_balance = current_available_balance
        .checked_sub(transfer_amount)
        .ok_or(RemittanceError::ConfidentialProofGeneration(
            "insufficient available confidential balance",
        ))?;

    if let (Ok(fee_cfg), Ok(ct_fee_cfg)) = (
        mint_state.get_extension::<TransferFeeConfig>(),
        mint_state.get_extension::<ConfidentialTransferFeeConfig>(),
    ) {
        let active_epoch_fee = fee_cfg.get_epoch_fee(current_epoch);
        let computed_fee = fee_cfg
            .calculate_epoch_fee(current_epoch, transfer_amount)
            .ok_or(RemittanceError::FeeCalculationOverflow)?;
        let withdraw_withheld_authority_elgamal_pubkey: ElGamalPubkey = ct_fee_cfg
            .withdraw_withheld_authority_elgamal_pubkey
            .try_into()
            .map_err(|_| RemittanceError::DecryptionFailed)?;

        let split = transfer_with_fee_split_proof_data(
            &current_available_ciphertext,
            &current_decryptable_ciphertext,
            transfer_amount,
            &sender_keys.elgamal_keypair,
            &sender_keys.ae_key,
            &recipient_elgamal_pubkey,
            auditor_elgamal_pubkey.as_ref(),
            &withdraw_withheld_authority_elgamal_pubkey,
            u16::from(active_epoch_fee.transfer_fee_basis_points),
            u64::from(active_epoch_fee.maximum_fee),
        )
        .map_err(|_| {
            RemittanceError::ConfidentialProofGeneration("transfer_with_fee_split_proof_data")
        })?;

        Ok(ConfidentialTransferPlan::WithFee {
            equality_proof_data: split.equality_proof_data,
            transfer_amount_ciphertext_validity_proof_data: split
                .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
                .proof_data,
            auditor_ciphertext_lo: split
                .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
                .ciphertext_lo,
            auditor_ciphertext_hi: split
                .transfer_amount_ciphertext_validity_proof_data_with_ciphertext
                .ciphertext_hi,
            percentage_with_cap_proof_data: split.percentage_with_cap_proof_data,
            fee_ciphertext_validity_proof_data: split.fee_ciphertext_validity_proof_data,
            range_proof_data: split.range_proof_data,
            new_sender_available_balance,
            computed_fee,
        })
    } else {
        let split = transfer_split_proof_data(
            &current_available_ciphertext,
            &current_decryptable_ciphertext,
            transfer_amount,
            &sender_keys.elgamal_keypair,
            &sender_keys.ae_key,
            &recipient_elgamal_pubkey,
            auditor_elgamal_pubkey.as_ref(),
        )
        .map_err(|_| RemittanceError::ConfidentialProofGeneration("transfer_split_proof_data"))?;

        Ok(ConfidentialTransferPlan::WithoutFee {
            equality_proof_data: split.equality_proof_data,
            ciphertext_validity_proof_data: split
                .ciphertext_validity_proof_data_with_ciphertext
                .proof_data,
            auditor_ciphertext_lo: split
                .ciphertext_validity_proof_data_with_ciphertext
                .ciphertext_lo,
            auditor_ciphertext_hi: split
                .ciphertext_validity_proof_data_with_ciphertext
                .ciphertext_hi,
            range_proof_data: split.range_proof_data,
            new_sender_available_balance,
        })
    }
}

/// Builds the confidential `Transfer` or `TransferWithFee` instruction referencing pre-verified
/// ZK ElGamal proof context state accounts.
#[allow(clippy::too_many_arguments)]
pub fn build_confidential_transfer_from_contexts(
    source_account: &Pubkey,
    mint: &Pubkey,
    destination_account: &Pubkey,
    sender_owner: &Pubkey,
    sender_keys: &ConfidentialWalletKeys,
    new_sender_available_balance: u64,
    auditor_ciphertext_lo: &PodElGamalCiphertext,
    auditor_ciphertext_hi: &PodElGamalCiphertext,
    equality_ctx: &Pubkey,
    transfer_validity_ctx: &Pubkey,
    range_ctx: &Pubkey,
    fee_contexts: Option<(&Pubkey, &Pubkey)>,
) -> Result<Vec<Instruction>, RemittanceError> {
    let new_decryptable: PodAeCiphertext = sender_keys
        .ae_key
        .encrypt(new_sender_available_balance)
        .into();

    if let Some((percentage_cap_ctx, fee_validity_ctx)) = fee_contexts {
        Ok(transfer_with_fee(
            &TOKEN_2022_PROGRAM_ID,
            source_account,
            mint,
            destination_account,
            &new_decryptable,
            auditor_ciphertext_lo,
            auditor_ciphertext_hi,
            sender_owner,
            &[],
            ProofLocation::ContextStateAccount(equality_ctx),
            ProofLocation::ContextStateAccount(transfer_validity_ctx),
            ProofLocation::ContextStateAccount(percentage_cap_ctx),
            ProofLocation::ContextStateAccount(fee_validity_ctx),
            ProofLocation::ContextStateAccount(range_ctx),
        )?)
    } else {
        Ok(transfer(
            &TOKEN_2022_PROGRAM_ID,
            source_account,
            mint,
            destination_account,
            &new_decryptable,
            auditor_ciphertext_lo,
            auditor_ciphertext_hi,
            sender_owner,
            &[],
            ProofLocation::ContextStateAccount(equality_ctx),
            ProofLocation::ContextStateAccount(transfer_validity_ctx),
            ProofLocation::ContextStateAccount(range_ctx),
        )?)
    }
}

pub struct WithdrawSplitProofs {
    pub equality_proof_data: CiphertextCommitmentEqualityProofData,
    pub range_proof_data: BatchedRangeProofU64Data,
    pub new_available_balance: u64,
    pub decimals: u8,
}

/// Generates split ZK proofs for `WithdrawConfidentialTokens` (`CiphertextCommitmentEqualityProofData`
/// + `BatchedRangeProofU64Data`). Callers apply any pending balance first so all funds are available.
pub fn prepare_withdraw_confidential_proofs(
    mint_data: &[u8],
    token_account_data: &[u8],
    keys: &ConfidentialWalletKeys,
    withdraw_amount: u64,
) -> Result<WithdrawSplitProofs, RemittanceError> {
    let mint_state = StateWithExtensions::<Mint>::unpack(mint_data)?;
    let account_state = StateWithExtensions::<Account>::unpack(token_account_data)?;
    let ct_account = account_state.get_extension::<ConfidentialTransferAccount>()?;

    let current_available_balance = keys.decrypt_available_balance(ct_account)?;
    let current_available_ciphertext: ElGamalCiphertext = ct_account
        .available_balance
        .try_into()
        .map_err(|_| RemittanceError::DecryptionFailed)?;

    let new_available_balance = current_available_balance
        .checked_sub(withdraw_amount)
        .ok_or(RemittanceError::ConfidentialProofGeneration(
            "insufficient available balance for withdrawal",
        ))?;

    let split = withdraw_proof_data(
        &current_available_ciphertext,
        current_available_balance,
        withdraw_amount,
        &keys.elgamal_keypair,
    )
    .map_err(|_| RemittanceError::ConfidentialProofGeneration("withdraw_proof_data"))?;

    Ok(WithdrawSplitProofs {
        equality_proof_data: split.equality_proof_data,
        range_proof_data: split.range_proof_data,
        new_available_balance,
        decimals: mint_state.base.decimals,
    })
}

/// Builds `WithdrawConfidentialTokens` referencing pre-verified equality and U64 range proof contexts.
#[allow(clippy::too_many_arguments)]
pub fn build_withdraw_confidential_from_contexts(
    token_account: &Pubkey,
    mint: &Pubkey,
    owner: &Pubkey,
    keys: &ConfidentialWalletKeys,
    withdraw_amount: u64,
    decimals: u8,
    new_available_balance: u64,
    equality_ctx: &Pubkey,
    range_ctx: &Pubkey,
) -> Result<Vec<Instruction>, RemittanceError> {
    let new_decryptable: PodAeCiphertext = keys.ae_key.encrypt(new_available_balance).into();

    Ok(withdraw(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        mint,
        withdraw_amount,
        decimals,
        &new_decryptable,
        owner,
        &[],
        ProofLocation::ContextStateAccount(equality_ctx),
        ProofLocation::ContextStateAccount(range_ctx),
    )?)
}
