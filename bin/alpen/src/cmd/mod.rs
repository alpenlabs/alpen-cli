use argh::FromArgs;
use backup::BackupArgs;
use balance::BalanceArgs;
use change_pwd::ChangePwdArgs;
use config::ConfigArgs;
use deposit::DepositArgs;
use drain::DrainArgs;
use faucet::FaucetArgs;
use network::NetworkArgs;
use receive::ReceiveArgs;
use recover::RecoverArgs;
use reset::ResetArgs;
use scan::ScanArgs;
use send::SendArgs;
use withdraw::WithdrawArgs;

use crate::cmd::debug::DebugArgs;

pub mod backup;
pub mod balance;
pub mod change_pwd;
pub mod config;
pub mod debug;
pub mod deposit;
pub mod drain;
pub mod faucet;
pub mod network;
pub mod receive;
pub mod recover;
pub mod reset;
pub mod scan;
pub mod send;
pub mod withdraw;

/// A CLI for interacting with Alpen and its underlying Bitcoin network.
///
/// Wallet seeds are password-encrypted in the OS credential store.
/// Linux requires an accessible Secret Service, such as GNOME Keyring or KWallet.
#[derive(FromArgs, PartialEq, Debug)]
pub struct TopLevel {
    #[argh(subcommand)]
    pub cmd: Commands,
}

#[derive(FromArgs, PartialEq, Debug)]
#[argh(subcommand)]
pub enum Commands {
    Recover(RecoverArgs),
    Drain(DrainArgs),
    Balance(BalanceArgs),
    Backup(BackupArgs),
    Deposit(DepositArgs),
    Withdraw(WithdrawArgs),
    Faucet(FaucetArgs),
    Send(SendArgs),
    Receive(ReceiveArgs),
    ChangePwd(ChangePwdArgs),
    Reset(ResetArgs),
    Scan(ScanArgs),
    Config(ConfigArgs),
    Network(NetworkArgs),
    Debug(DebugArgs),
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_os = "windows"))]
    use std::fs::remove_dir_all;
    use std::{
        env::temp_dir,
        fs::{create_dir_all, write},
        process,
        sync::Arc,
    };

    use argh::FromArgs;
    use bdk_wallet::bitcoin::{FeeRate, Network};

    use super::*;
    use crate::{
        bitcoin::{BitcoinWallet, persist::set_data_dir},
        constants::SEED_LEN,
        recovery::DescriptorRecovery,
        seed::Seed,
        settings::Settings,
    };

    use alpen_bitcoin_wallet::backend::{
        BitcoinBackend, BroadcastTxError, GetFeeRateError, InvalidFee, ScanError, SyncError,
        UpdateSender,
    };
    use async_trait::async_trait;
    use bdk_wallet::{
        KeychainKind,
        bitcoin::{ScriptBuf, Transaction},
        chain::{
            CheckPoint,
            spk_client::{FullScanRequestBuilder, SyncRequestBuilder},
        },
    };
    use std::collections::HashSet;
    use strata_cli_common::errors::DisplayedError;
    use terrors::OneOf;
    #[derive(Debug)]
    pub(crate) struct TestBitcoinBackend {
        pub(crate) fee_rate: Option<FeeRate>,
    }

    #[async_trait]
    impl BitcoinBackend for TestBitcoinBackend {
        async fn scan_scripts(
            &self,
            _scripts: Vec<ScriptBuf>,
            _last_cp: CheckPoint,
        ) -> Result<HashSet<ScriptBuf>, ScanError> {
            Ok(HashSet::new())
        }

        async fn sync_wallet(
            &self,
            _req: SyncRequestBuilder<(KeychainKind, u32)>,
            _last_cp: CheckPoint,
            _send_update: UpdateSender,
        ) -> Result<(), SyncError> {
            Ok(())
        }

        async fn scan_wallet(
            &self,
            _req: FullScanRequestBuilder<KeychainKind>,
            _last_cp: CheckPoint,
            _send_update: UpdateSender,
            _stop_gap: usize,
        ) -> Result<(), ScanError> {
            Ok(())
        }

        async fn broadcast_tx(&self, _tx: &Transaction) -> Result<(), BroadcastTxError> {
            Ok(())
        }

        async fn get_fee_rate(
            &self,
            _target: u16,
        ) -> Result<Option<FeeRate>, OneOf<(InvalidFee, GetFeeRateError)>> {
            Ok(self.fee_rate)
        }
    }

    fn seed() -> Seed {
        Seed::from_entropy([0; SEED_LEN])
    }

    #[tokio::test]
    async fn mainnet_commands_work_offline() {
        let test_root = temp_dir().join(format!("alpen-cli-mainnet-{}", process::id()));
        let config_file = test_root.join("config.toml");
        create_dir_all(&test_root).expect("test directory should be created");
        write(
            &config_file,
            r#"
                esplora = "https://esplora.example.com"
                alpen_endpoint = "https://rpc.example.com"
                faucet_endpoint = "https://faucet.example.com"
                bridge_pubkey = "1d3e9c0417ba7d3551df5a1cc1dbe227aa4ce89161762454d92bfc2b1d5886f7"
                network = "bitcoin"
                magic_bytes = "STRA"
                bridge_denomination_sats = 200000000
                recovery_delay = 36
                max_withdrawal_descriptor_len = 81
            "#,
        )
        .expect("test config should be written");
        assert!(set_data_dir(test_root.clone(), Network::Bitcoin));

        let backend = Arc::new(TestBitcoinBackend {
            fee_rate: Some(FeeRate::BROADCAST_MIN),
        });
        let load_settings = || {
            let mut settings = Settings::load_from_paths(test_root.clone(), &config_file)
                .expect("mainnet settings should load");
            assert_eq!(settings.network, Network::Bitcoin);
            settings.bitcoin_backend = backend.clone();
            settings
        };

        let args = ReceiveArgs::from_args(&["alpen", "receive"], &["bitcoin"]).unwrap();
        receive::receive(args, seed(), load_settings())
            .await
            .unwrap();
        let args = BalanceArgs::from_args(&["alpen", "balance"], &["bitcoin"]).unwrap();
        balance::balance(args, seed(), load_settings())
            .await
            .unwrap();
        let args = ScanArgs::from_args(&["alpen", "scan"], &[]).unwrap();
        scan::scan(args, seed(), load_settings()).await.unwrap();
        let args = RecoverArgs::from_args(&["alpen", "recover"], &[]).unwrap();
        recover::recover(args, seed(), load_settings())
            .await
            .unwrap();

        // A --fee-rate above the default 1000 sat/vB cap is rejected until the config raises
        // the cap.
        let args = RecoverArgs::from_args(&["alpen", "recover"], &["--fee-rate", "1001"]).unwrap();
        assert!(matches!(
            recover::recover(args, seed(), load_settings()).await,
            Err(DisplayedError::UserError(..))
        ));
        let mut settings = load_settings();
        settings.max_fee_rate = FeeRate::from_sat_per_vb(2_000).unwrap();
        let args = RecoverArgs::from_args(&["alpen", "recover"], &["--fee-rate", "1001"]).unwrap();
        recover::recover(args, seed(), settings).await.unwrap();

        // A lowered cap is enforced too.
        let mut settings = load_settings();
        settings.max_fee_rate = FeeRate::from_sat_per_vb(100).unwrap();
        let args = RecoverArgs::from_args(&["alpen", "recover"], &["--fee-rate", "101"]).unwrap();
        assert!(matches!(
            recover::recover(args, seed(), settings).await,
            Err(DisplayedError::UserError(..))
        ));

        // A backend estimate above the cap is rejected, not clamped, unless the config raises
        // the cap.
        let high_estimate_backend = Arc::new(TestBitcoinBackend {
            fee_rate: FeeRate::from_sat_per_vb(50_000),
        });
        let settings_with_high_estimate = |max_sat_per_vb| {
            let mut settings = load_settings();
            settings.bitcoin_backend = high_estimate_backend.clone();
            settings.max_fee_rate = FeeRate::from_sat_per_vb(max_sat_per_vb).unwrap();
            settings
        };
        let args = RecoverArgs::from_args(&["alpen", "recover"], &[]).unwrap();
        assert!(matches!(
            recover::recover(args, seed(), settings_with_high_estimate(1_000)).await,
            Err(DisplayedError::UserError(..))
        ));
        let args = RecoverArgs::from_args(&["alpen", "recover"], &[]).unwrap();
        recover::recover(args, seed(), settings_with_high_estimate(50_000))
            .await
            .unwrap();

        // A deposit rejected for its fee rate must not reserve a reclaim counter.
        let reclaim_counter = || async {
            DescriptorRecovery::open(&seed(), &load_settings().descriptor_db)
                .await
                .expect("descriptor recovery should open")
                .current_reclaim_counter()
                .expect("reclaim counter should be readable")
        };
        let counter_before = reclaim_counter().await;
        let args = DepositArgs::from_args(&["alpen", "deposit"], &["--fee-rate", "1001"]).unwrap();
        assert!(matches!(
            deposit::deposit(args, seed(), load_settings()).await,
            Err(DisplayedError::UserError(..))
        ));
        assert_eq!(reclaim_counter().await, counter_before);

        let args = DepositArgs::from_args(&["alpen", "deposit"], &[]).unwrap();
        assert!(
            deposit::deposit(args, seed(), load_settings())
                .await
                .is_err()
        );
        let address = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        let args =
            DrainArgs::from_args(&["alpen", "drain"], &["--bitcoin-address", address]).unwrap();
        assert!(drain::drain(args, seed(), load_settings()).await.is_err());
        let args = SendArgs::from_args(&["alpen", "send"], &["bitcoin", "0", address]).unwrap();
        assert!(send::send(args, seed(), load_settings()).await.is_err());

        // EIP-1559 options apply only to Alpen sends.
        let args = SendArgs::from_args(
            &["alpen", "send"],
            &[
                "--max-fee-per-gas",
                "1",
                "--max-priority-fee-per-gas",
                "1",
                "bitcoin",
                "0",
                address,
            ],
        )
        .unwrap();
        assert!(matches!(
            send::send(args, seed(), load_settings()).await,
            Err(DisplayedError::UserError(..))
        ));

        // Bitcoin fee rates apply only to Bitcoin sends.
        let alpen_address = "0x0000000000000000000000000000000000000001";
        let args = SendArgs::from_args(
            &["alpen", "send"],
            &["--fee-rate", "1", "alpen", "0", alpen_address],
        )
        .unwrap();
        assert!(matches!(
            send::send(args, seed(), load_settings()).await,
            Err(DisplayedError::UserError(..))
        ));

        // Invalid withdrawal fee overrides must fail before deriving or persisting an address.
        let next_external_index = || {
            let settings = load_settings();
            BitcoinWallet::new(
                seed().bitcoin_wallet(settings.network),
                settings.network,
                settings.recovery_lookahead,
                settings.bitcoin_backend,
            )
            .expect("Bitcoin wallet should load")
            .next_derivation_index(KeychainKind::External)
        };
        let index_before = next_external_index();
        let args =
            WithdrawArgs::from_args(&["alpen", "withdraw"], &["--max-fee-per-gas", "1"]).unwrap();
        assert!(matches!(
            withdraw::withdraw(args, seed(), load_settings()).await,
            Err(DisplayedError::UserError(..))
        ));
        assert_eq!(next_external_index(), index_before);

        let args = WithdrawArgs::from_args(&["alpen", "withdraw"], &[]).unwrap();
        let mut settings = load_settings();
        settings.alpen_endpoint = "not a URL".into();
        assert!(withdraw::withdraw(args, seed(), settings).await.is_err());

        #[cfg(not(target_os = "windows"))]
        remove_dir_all(test_root).expect("test directory should be removed");
    }
}
