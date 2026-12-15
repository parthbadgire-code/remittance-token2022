use solana_pubkey::Pubkey;
use solana_zk_sdk::encryption::pod::elgamal::PodElGamalPubkey;
use spl_pod::optional_keys::OptionalNonZeroPubkey;
use spl_token_2022_interface::{
    extension::{
        confidential_transfer::{ConfidentialTransferAccount, ConfidentialTransferMint},
        confidential_transfer_fee::{ConfidentialTransferFeeAmount, ConfidentialTransferFeeConfig},
        cpi_guard::CpiGuard,
        default_account_state::DefaultAccountState,
        metadata_pointer::MetadataPointer,
        mint_close_authority::MintCloseAuthority,
        permanent_delegate::PermanentDelegate,
        transfer_fee::{TransferFeeAmount, TransferFeeConfig},
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    state::{Account, AccountState, Mint},
};
use spl_token_metadata_interface::state::TokenMetadata;

use crate::error::RemittanceError;

#[derive(Debug, Clone)]
pub struct MintInspection {
    pub mint_authority: Option<Pubkey>,
    pub freeze_authority: Option<Pubkey>,
    pub supply: u64,
    pub decimals: u8,
    pub is_initialized: bool,
    pub extensions: Vec<ExtensionType>,
    pub transfer_fee_config: Option<TransferFeeConfig>,
    pub metadata_address: Option<Pubkey>,
    pub metadata_update_authority: Option<Pubkey>,
    pub token_metadata: Option<TokenMetadata>,
    pub default_account_state: Option<AccountState>,
    pub close_authority: Option<Pubkey>,
    pub permanent_delegate: Option<Pubkey>,
    pub confidential_auto_approve: Option<bool>,
    pub confidential_authority: Option<Pubkey>,
    pub confidential_auditor_elgamal: Option<PodElGamalPubkey>,
    pub has_confidential_transfer_fee_config: bool,
}

#[derive(Debug, Clone)]
pub struct AccountInspection {
    pub mint: Pubkey,
    pub owner: Pubkey,
    pub amount: u64,
    pub delegate: Option<Pubkey>,
    pub delegated_amount: u64,
    pub state: AccountState,
    pub extensions: Vec<ExtensionType>,
    pub withheld_fee_amount: Option<u64>,
    pub cpi_guard_enabled: bool,
    pub confidential_approved: Option<bool>,
    pub confidential_allow_credits: Option<bool>,
    pub confidential_pending_credit_counter: Option<u64>,
    pub confidential_actual_pending_balance_credit_counter: Option<u64>,
    pub has_confidential_fee_amount: bool,
}

fn opt_pubkey(key: OptionalNonZeroPubkey) -> Option<Pubkey> {
    Option::<Pubkey>::from(key)
}

/// Unpacks and inspects a Token-2022 mint exclusively through `StateWithExtensions::<Mint>`.
pub fn inspect_mint(mint_data: &[u8]) -> Result<MintInspection, RemittanceError> {
    let state = StateWithExtensions::<Mint>::unpack(mint_data)?;
    let extensions = state.get_extension_types()?;

    let transfer_fee_config = state.get_extension::<TransferFeeConfig>().ok().copied();

    let (metadata_address, metadata_update_authority) =
        if let Ok(ptr) = state.get_extension::<MetadataPointer>() {
            (opt_pubkey(ptr.metadata_address), opt_pubkey(ptr.authority))
        } else {
            (None, None)
        };

    let token_metadata = state.get_variable_len_extension::<TokenMetadata>().ok();

    let default_account_state = state
        .get_extension::<DefaultAccountState>()
        .ok()
        .and_then(|ext| AccountState::try_from(ext.state).ok());

    let close_authority = state
        .get_extension::<MintCloseAuthority>()
        .ok()
        .and_then(|ext| opt_pubkey(ext.close_authority));

    let permanent_delegate = state
        .get_extension::<PermanentDelegate>()
        .ok()
        .and_then(|ext| opt_pubkey(ext.delegate));

    let (confidential_auto_approve, confidential_authority, confidential_auditor_elgamal) =
        if let Ok(ct) = state.get_extension::<ConfidentialTransferMint>() {
            let auditor: Option<PodElGamalPubkey> = ct.auditor_elgamal_pubkey.into();
            (
                Some(bool::from(ct.auto_approve_new_accounts)),
                opt_pubkey(ct.authority),
                auditor,
            )
        } else {
            (None, None, None)
        };

    let has_confidential_transfer_fee_config =
        state.get_extension::<ConfidentialTransferFeeConfig>().is_ok();

    Ok(MintInspection {
        mint_authority: state.base.mint_authority.into(),
        freeze_authority: state.base.freeze_authority.into(),
        supply: state.base.supply,
        decimals: state.base.decimals,
        is_initialized: state.base.is_initialized,
        extensions,
        transfer_fee_config,
        metadata_address,
        metadata_update_authority,
        token_metadata,
        default_account_state,
        close_authority,
        permanent_delegate,
        confidential_auto_approve,
        confidential_authority,
        confidential_auditor_elgamal,
        has_confidential_transfer_fee_config,
    })
}

/// Unpacks and inspects a Token-2022 token account exclusively through `StateWithExtensions::<Account>`.
pub fn inspect_token_account(account_data: &[u8]) -> Result<AccountInspection, RemittanceError> {
    let state = StateWithExtensions::<Account>::unpack(account_data)?;
    let extensions = state.get_extension_types()?;

    let withheld_fee_amount = state
        .get_extension::<TransferFeeAmount>()
        .ok()
        .map(|ext| u64::from(ext.withheld_amount));

    let cpi_guard_enabled = state
        .get_extension::<CpiGuard>()
        .ok()
        .map(|ext| bool::from(ext.lock_cpi))
        .unwrap_or(false);

    let (
        confidential_approved,
        confidential_allow_credits,
        confidential_pending_credit_counter,
        confidential_actual_pending_balance_credit_counter,
    ) = if let Ok(ct_acc) = state.get_extension::<ConfidentialTransferAccount>() {
        (
            Some(bool::from(ct_acc.approved)),
            Some(bool::from(ct_acc.allow_confidential_credits)),
            Some(u64::from(ct_acc.pending_balance_credit_counter)),
            Some(u64::from(ct_acc.actual_pending_balance_credit_counter)),
        )
    } else {
        (None, None, None, None)
    };

    let has_confidential_fee_amount = state
        .get_extension::<ConfidentialTransferFeeAmount>()
        .is_ok();

    Ok(AccountInspection {
        mint: state.base.mint,
        owner: state.base.owner,
        amount: state.base.amount,
        delegate: state.base.delegate.into(),
        delegated_amount: state.base.delegated_amount,
        state: state.base.state,
        extensions,
        withheld_fee_amount,
        cpi_guard_enabled,
        confidential_approved,
        confidential_allow_credits,
        confidential_pending_credit_counter,
        confidential_actual_pending_balance_credit_counter,
        has_confidential_fee_amount,
    })
}

/// Reads the `ConfidentialTransferAccount` extension directly via `StateWithExtensions::<Account>`.
pub fn read_confidential_account_extension(
    account_data: &[u8],
) -> Result<ConfidentialTransferAccount, RemittanceError> {
    let state = StateWithExtensions::<Account>::unpack(account_data)?;
    let ext = state.get_extension::<ConfidentialTransferAccount>()?;
    Ok(*ext)
}

/// Computes the exact epoch-aware transfer fee from raw mint account bytes via `StateWithExtensions::<Mint>`.
pub fn calculate_live_epoch_fee(
    mint_data: &[u8],
    current_epoch: u64,
    amount: u64,
) -> Result<(u8, u64), RemittanceError> {
    let state = StateWithExtensions::<Mint>::unpack(mint_data)?;
    let fee_config = state.get_extension::<TransferFeeConfig>()?;
    let fee = fee_config
        .calculate_epoch_fee(current_epoch, amount)
        .ok_or(RemittanceError::FeeCalculationOverflow)?;
    Ok((state.base.decimals, fee))
}
