use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use solana_zk_sdk::encryption::pod::elgamal::PodElGamalPubkey;
use spl_pod::optional_keys::OptionalNonZeroPubkey;
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::instruction::initialize_mint as initialize_confidential_transfer_mint,
        confidential_transfer_fee::instruction::initialize_confidential_transfer_fee_config,
        default_account_state::instruction::initialize_default_account_state,
        metadata_pointer::instruction::initialize as initialize_metadata_pointer,
        transfer_fee::instruction::initialize_transfer_fee_config,
        ExtensionType,
    },
    instruction::{
        initialize_mint2, initialize_mint_close_authority, initialize_permanent_delegate,
    },
    state::{AccountState, Mint},
    ID as TOKEN_2022_PROGRAM_ID,
};
use spl_token_metadata_interface::{
    instruction::{initialize as initialize_token_metadata, update_field},
    state::{Field, TokenMetadata},
};

use crate::error::RemittanceError;

pub const V1_MINT_EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::TransferFeeConfig,
    ExtensionType::MetadataPointer,
    ExtensionType::DefaultAccountState,
    ExtensionType::MintCloseAuthority,
];

pub const V2_MINT_EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::TransferFeeConfig,
    ExtensionType::MetadataPointer,
    ExtensionType::DefaultAccountState,
    ExtensionType::MintCloseAuthority,
    ExtensionType::PermanentDelegate,
    ExtensionType::ConfidentialTransferMint,
    ExtensionType::ConfidentialTransferFeeConfig,
];

#[derive(Debug, Clone)]
pub struct OnChainMetadataParams {
    pub name: String,
    pub symbol: String,
    pub uri: String,
    pub additional_metadata: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct V1MintParams {
    pub payer: Pubkey,
    pub mint: Pubkey,
    pub decimals: u8,
    pub mint_authority: Pubkey,
    pub freeze_authority: Pubkey,
    pub close_authority: Pubkey,
    pub transfer_fee_config_authority: Pubkey,
    pub withdraw_withheld_authority: Pubkey,
    pub transfer_fee_basis_points: u16,
    pub maximum_fee: u64,
    pub metadata_update_authority: Pubkey,
    pub metadata: OnChainMetadataParams,
}

#[derive(Debug, Clone)]
pub struct V2MintParams {
    pub v1: V1MintParams,
    pub permanent_delegate: Pubkey,
    pub confidential_transfer_authority: Pubkey,
    pub auditor_elgamal_pubkey: Option<PodElGamalPubkey>,
    pub withdraw_withheld_elgamal_pubkey: PodElGamalPubkey,
}

#[derive(Debug, Clone)]
pub struct MintInitPlan {
    /// Exact pre-`InitializeMint` byte length returned by `ExtensionType::try_calculate_account_len::<Mint>`.
    pub pre_init_mint_len: usize,
    /// Full post-metadata byte length used to fund rent exemption upfront.
    pub full_account_len_with_metadata: usize,
    pub instructions: Vec<Instruction>,
}

fn compute_metadata_tlv_len(
    mint: Pubkey,
    update_authority: Pubkey,
    meta: &OnChainMetadataParams,
) -> Result<usize, RemittanceError> {
    let tm = TokenMetadata {
        update_authority: OptionalNonZeroPubkey::try_from(Some(update_authority))?,
        mint,
        name: meta.name.clone(),
        symbol: meta.symbol.clone(),
        uri: meta.uri.clone(),
        additional_metadata: meta.additional_metadata.clone(),
    };
    Ok(tm.tlv_size_of()?)
}

/// Builds the V1 remittance stablecoin mint instruction sequence:
/// 1. `CreateAccount` sized via `ExtensionType::try_calculate_account_len::<Mint>`
/// 2. `InitializeTransferFeeConfig`
/// 3. `MetadataPointer::Initialize` (pointing directly at the mint itself)
/// 4. `DefaultAccountState::Initialize` (`AccountState::Frozen` until KYC clears)
/// 5. `InitializeMintCloseAuthority`
/// 6. `InitializeMint2` (strictly after every extension-init instruction)
/// 7. `TokenMetadata::Initialize` (+ optional `UpdateField` entries) hosted inside the mint
pub fn build_v1_mint_instructions<F>(
    params: &V1MintParams,
    rent_exemption_for_len: F,
) -> Result<MintInitPlan, RemittanceError>
where
    F: Fn(usize) -> u64,
{
    let pre_init_mint_len = ExtensionType::try_calculate_account_len::<Mint>(V1_MINT_EXTENSIONS)?;
    let metadata_tlv_len = compute_metadata_tlv_len(
        params.mint,
        params.metadata_update_authority,
        &params.metadata,
    )?;
    let full_account_len_with_metadata = pre_init_mint_len + metadata_tlv_len;
    let rent_lamports = rent_exemption_for_len(full_account_len_with_metadata);

    let mut ixs = Vec::with_capacity(7 + params.metadata.additional_metadata.len());

    // 1. System account allocation with exact pre-InitializeMint space and full post-metadata rent
    ixs.push(solana_system_interface::instruction::create_account(
        &params.payer,
        &params.mint,
        rent_lamports,
        pre_init_mint_len as u64,
        &TOKEN_2022_PROGRAM_ID,
    ));

    // 2..5. Extension initializers — ALL strictly ordered before InitializeMint2
    ixs.push(initialize_transfer_fee_config(
        &TOKEN_2022_PROGRAM_ID,
        &params.mint,
        Some(&params.transfer_fee_config_authority),
        Some(&params.withdraw_withheld_authority),
        params.transfer_fee_basis_points,
        params.maximum_fee,
    )?);

    ixs.push(initialize_metadata_pointer(
        &TOKEN_2022_PROGRAM_ID,
        &params.mint,
        Some(params.metadata_update_authority),
        Some(params.mint),
    )?);

    ixs.push(initialize_default_account_state(
        &TOKEN_2022_PROGRAM_ID,
        &params.mint,
        &AccountState::Frozen,
    )?);

    ixs.push(initialize_mint_close_authority(
        &TOKEN_2022_PROGRAM_ID,
        &params.mint,
        Some(&params.close_authority),
    )?);

    // 6. InitializeMint2 — strictly after all fixed-length extension initializers
    ixs.push(initialize_mint2(
        &TOKEN_2022_PROGRAM_ID,
        &params.mint,
        &params.mint_authority,
        Some(&params.freeze_authority),
        params.decimals,
    )?);

    // 7. On-chain self-hosted TokenMetadata initialization + custom fields
    ixs.push(initialize_token_metadata(
        &TOKEN_2022_PROGRAM_ID,
        &params.mint,
        &params.metadata_update_authority,
        &params.mint,
        &params.mint_authority,
        params.metadata.name.clone(),
        params.metadata.symbol.clone(),
        params.metadata.uri.clone(),
    ));

    for (key, value) in &params.metadata.additional_metadata {
        ixs.push(update_field(
            &TOKEN_2022_PROGRAM_ID,
            &params.mint,
            &params.metadata_update_authority,
            Field::Key(key.clone()),
            value.clone(),
        ));
    }

    Ok(MintInitPlan {
        pre_init_mint_len,
        full_account_len_with_metadata,
        instructions: ixs,
    })
}

/// Builds the re-issued V2 remittance stablecoin mint carrying forward all V1 extensions
/// while adding `PermanentDelegate` (regulatory seizure authority) and confidential transfers
/// with manual account approval (`auto_approve_new_accounts = false`), plus
/// `ConfidentialTransferFeeConfig` so protocol transfer fees remain enforceable on confidential transfers.
pub fn build_v2_mint_instructions<F>(
    params: &V2MintParams,
    rent_exemption_for_len: F,
) -> Result<MintInitPlan, RemittanceError>
where
    F: Fn(usize) -> u64,
{
    let pre_init_mint_len = ExtensionType::try_calculate_account_len::<Mint>(V2_MINT_EXTENSIONS)?;
    let metadata_tlv_len = compute_metadata_tlv_len(
        params.v1.mint,
        params.v1.metadata_update_authority,
        &params.v1.metadata,
    )?;
    let full_account_len_with_metadata = pre_init_mint_len + metadata_tlv_len;
    let rent_lamports = rent_exemption_for_len(full_account_len_with_metadata);

    let mut ixs = Vec::with_capacity(10 + params.v1.metadata.additional_metadata.len());

    ixs.push(solana_system_interface::instruction::create_account(
        &params.v1.payer,
        &params.v1.mint,
        rent_lamports,
        pre_init_mint_len as u64,
        &TOKEN_2022_PROGRAM_ID,
    ));

    // All 6 pre-mint extension initializers ordered strictly before InitializeMint2
    ixs.push(initialize_transfer_fee_config(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        Some(&params.v1.transfer_fee_config_authority),
        Some(&params.v1.withdraw_withheld_authority),
        params.v1.transfer_fee_basis_points,
        params.v1.maximum_fee,
    )?);

    ixs.push(initialize_metadata_pointer(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        Some(params.v1.metadata_update_authority),
        Some(params.v1.mint),
    )?);

    ixs.push(initialize_default_account_state(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        &AccountState::Frozen,
    )?);

    ixs.push(initialize_mint_close_authority(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        Some(&params.v1.close_authority),
    )?);

    ixs.push(initialize_permanent_delegate(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        &params.permanent_delegate,
    )?);

    // approve_policy = manual -> auto_approve_new_accounts = false.into()
    ixs.push(initialize_confidential_transfer_mint(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        Some(params.confidential_transfer_authority),
        false.into(),
        params.auditor_elgamal_pubkey,
    )?);

    ixs.push(initialize_confidential_transfer_fee_config(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        Some(params.v1.withdraw_withheld_authority),
        &params.withdraw_withheld_elgamal_pubkey,
    )?);

    // InitializeMint2 — after every fixed-size extension init instruction
    ixs.push(initialize_mint2(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        &params.v1.mint_authority,
        Some(&params.v1.freeze_authority),
        params.v1.decimals,
    )?);

    // Self-hosted TokenMetadata
    ixs.push(initialize_token_metadata(
        &TOKEN_2022_PROGRAM_ID,
        &params.v1.mint,
        &params.v1.metadata_update_authority,
        &params.v1.mint,
        &params.v1.mint_authority,
        params.v1.metadata.name.clone(),
        params.v1.metadata.symbol.clone(),
        params.v1.metadata.uri.clone(),
    ));

    for (key, value) in &params.v1.metadata.additional_metadata {
        ixs.push(update_field(
            &TOKEN_2022_PROGRAM_ID,
            &params.v1.mint,
            &params.v1.metadata_update_authority,
            Field::Key(key.clone()),
            value.clone(),
        ));
    }

    Ok(MintInitPlan {
        pre_init_mint_len,
        full_account_len_with_metadata,
        instructions: ixs,
    })
}
