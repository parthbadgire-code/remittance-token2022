use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use spl_associated_token_account_interface::{
    address::get_associated_token_address_with_program_id,
    instruction::create_associated_token_account_idempotent,
};
use spl_token_2022_interface::{
    extension::{
        cpi_guard::instruction::enable_cpi_guard,
        transfer_fee::instruction::{
            set_transfer_fee, transfer_checked_with_fee, withdraw_withheld_tokens_from_accounts,
        },
        ExtensionType,
    },
    instruction::{
        approve_checked, close_account, freeze_account, mint_to_checked, reallocate, thaw_account,
    },
    ID as TOKEN_2022_PROGRAM_ID,
};

use crate::{error::RemittanceError, state::calculate_live_epoch_fee};

/// Permissionless ATA creation: any payer/relayer can create an ATA for `wallet_owner`,
/// which automatically starts in `AccountState::Frozen` due to the mint's `DefaultAccountState`.
pub fn build_create_user_ata_instruction(
    payer: &Pubkey,
    wallet_owner: &Pubkey,
    mint: &Pubkey,
) -> (Pubkey, Instruction) {
    let ata = get_associated_token_address_with_program_id(
        wallet_owner,
        mint,
        &TOKEN_2022_PROGRAM_ID,
    );
    let ix = create_associated_token_account_idempotent(
        payer,
        wallet_owner,
        mint,
        &TOKEN_2022_PROGRAM_ID,
    );
    (ata, ix)
}

/// Individual KYC clearance thaw path: the mint's `freeze_authority` thaws a single user's
/// token account without modifying the mint-level `DefaultAccountState(Frozen)`.
pub fn build_kyc_thaw_account_instruction(
    token_account: &Pubkey,
    mint: &Pubkey,
    freeze_authority: &Pubkey,
) -> Result<Instruction, RemittanceError> {
    Ok(thaw_account(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        mint,
        freeze_authority,
        &[],
    )?)
}

/// Emergency regulatory freeze on an individual account.
pub fn build_freeze_account_instruction(
    token_account: &Pubkey,
    mint: &Pubkey,
    freeze_authority: &Pubkey,
) -> Result<Instruction, RemittanceError> {
    Ok(freeze_account(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        mint,
        freeze_authority,
        &[],
    )?)
}

/// Mints stablecoins to a KYC-thawed recipient account using `mint_to_checked`.
pub fn build_mint_to_instruction(
    mint: &Pubkey,
    destination: &Pubkey,
    mint_authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Result<Instruction, RemittanceError> {
    Ok(mint_to_checked(
        &TOKEN_2022_PROGRAM_ID,
        mint,
        destination,
        mint_authority,
        &[],
        amount,
        decimals,
    )?)
}

/// Constructs a `transfer_checked_with_fee` instruction (never `transfer` or `transfer_checked`),
/// dynamically computing the fee via `TransferFeeConfig::calculate_epoch_fee(current_epoch, amount)`
/// unpacked from `mint_account_data` through `StateWithExtensions::<Mint>`.
pub fn build_fee_aware_transfer_instruction(
    mint: &Pubkey,
    mint_account_data: &[u8],
    source: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    current_epoch: u64,
) -> Result<(u64, Instruction), RemittanceError> {
    let (decimals, expected_fee) =
        calculate_live_epoch_fee(mint_account_data, current_epoch, amount)?;

    let ix = transfer_checked_with_fee(
        &TOKEN_2022_PROGRAM_ID,
        source,
        mint,
        destination,
        authority,
        &[],
        amount,
        decimals,
        expected_fee,
    )?;

    Ok((expected_fee, ix))
}

/// Schedules a future-epoch fee update on the mint so epoch-transition fee calculations can be verified.
pub fn build_set_transfer_fee_instruction(
    mint: &Pubkey,
    transfer_fee_config_authority: &Pubkey,
    transfer_fee_basis_points: u16,
    maximum_fee: u64,
) -> Result<Instruction, RemittanceError> {
    Ok(set_transfer_fee(
        &TOKEN_2022_PROGRAM_ID,
        mint,
        transfer_fee_config_authority,
        &[],
        transfer_fee_basis_points,
        maximum_fee,
    )?)
}

/// Collects withheld transfer fees from recipient accounts to the issuer's fee treasury.
pub fn build_withdraw_withheld_fees_instruction(
    mint: &Pubkey,
    fee_treasury: &Pubkey,
    withdraw_withheld_authority: &Pubkey,
    sources: &[&Pubkey],
) -> Result<Instruction, RemittanceError> {
    Ok(withdraw_withheld_tokens_from_accounts(
        &TOKEN_2022_PROGRAM_ID,
        mint,
        fee_treasury,
        withdraw_withheld_authority,
        &[],
        sources,
    )?)
}

/// Seizes public tokens from a sanctioned user's token account using the mint's `PermanentDelegate`
/// via `transfer_checked_with_fee` and live `calculate_epoch_fee(current_epoch, amount)`.
pub fn build_permanent_delegate_seizure_instruction(
    mint: &Pubkey,
    mint_account_data: &[u8],
    sanctioned_account: &Pubkey,
    compliance_vault: &Pubkey,
    permanent_delegate: &Pubkey,
    amount: u64,
    current_epoch: u64,
) -> Result<(u64, Instruction), RemittanceError> {
    build_fee_aware_transfer_instruction(
        mint,
        mint_account_data,
        sanctioned_account,
        compliance_vault,
        permanent_delegate,
        amount,
        current_epoch,
    )
}

/// Approves a delegate (e.g. an on-chain automation agent PDA) at top-level before enabling `CpiGuard`.
pub fn build_approve_delegate_instruction(
    source: &Pubkey,
    mint: &Pubkey,
    delegate: &Pubkey,
    owner: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Result<Instruction, RemittanceError> {
    Ok(approve_checked(
        &TOKEN_2022_PROGRAM_ID,
        source,
        mint,
        delegate,
        owner,
        &[],
        amount,
        decimals,
    )?)
}

/// Reallocates an existing Token-2022 account for `ExtensionType::CpiGuard` and enables `CpiGuard`.
pub fn build_enable_cpi_guard_instructions(
    token_account: &Pubkey,
    payer: &Pubkey,
    owner: &Pubkey,
) -> Result<Vec<Instruction>, RemittanceError> {
    let realloc_ix = reallocate(
        &TOKEN_2022_PROGRAM_ID,
        token_account,
        payer,
        owner,
        &[],
        &[ExtensionType::CpiGuard],
    )?;
    let enable_ix = enable_cpi_guard(&TOKEN_2022_PROGRAM_ID, token_account, owner, &[])?;
    Ok(vec![realloc_ix, enable_ix])
}

/// Closes a decommissioned mint (requires `supply == 0`) via `MintCloseAuthority`.
pub fn build_decommission_mint_instruction(
    mint: &Pubkey,
    rent_destination: &Pubkey,
    close_authority: &Pubkey,
) -> Result<Instruction, RemittanceError> {
    Ok(close_account(
        &TOKEN_2022_PROGRAM_ID,
        mint,
        rent_destination,
        close_authority,
        &[],
    )?)
}
