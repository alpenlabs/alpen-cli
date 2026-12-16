use alpen_wallet::Eip1559Fees;
use bdk_wallet::bitcoin::FeeRate;
use colored::Colorize;
use std::str::FromStr;
use strata_cli_common::errors::DisplayedError;

const GWEI_DECIMAL_PLACES: usize = 9;

/// A fee per gas parsed from decimal gwei and stored as wei.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WeiPerGas(u128);

impl WeiPerGas {
    /// Returns the fee per gas in wei.
    pub(crate) fn wei(self) -> u128 {
        self.0
    }
}

impl FromStr for WeiPerGas {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (whole, fractional) = match value.split_once('.') {
            Some((whole, fractional)) if !whole.is_empty() && !fractional.is_empty() => {
                (whole, fractional)
            }
            Some(_) => return Err("must be a decimal gwei value".to_owned()),
            None if !value.is_empty() => (value, ""),
            None => return Err("must be a decimal gwei value".to_owned()),
        };
        if !whole.bytes().all(|byte| byte.is_ascii_digit())
            || !fractional.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err("must be a non-negative decimal gwei value".to_owned());
        }
        if fractional.len() > GWEI_DECIMAL_PLACES {
            return Err("cannot have more than 9 decimal places".to_owned());
        }

        let mut wei = String::with_capacity(whole.len() + GWEI_DECIMAL_PLACES);
        wei.push_str(whole);
        wei.push_str(fractional);
        for _ in fractional.len()..GWEI_DECIMAL_PLACES {
            wei.push('0');
        }

        let wei = wei
            .parse::<u128>()
            .map_err(|_| "gwei value is too large".to_owned())?;
        Ok(Self(wei))
    }
}

pub(crate) fn log_fee_rate(fr: &FeeRate) {
    println!(
        "Using {} as feerate",
        format!("{} sat/vb", fr.to_sat_per_vb_ceil()).green(),
    )
}

pub(crate) fn resolve_eip1559_fees(
    max_fee_per_gas: Option<WeiPerGas>,
    max_priority_fee_per_gas: Option<WeiPerGas>,
) -> Result<Option<Eip1559Fees>, DisplayedError> {
    // Alloy's GasFiller estimates and replaces both EIP-1559 fees unless both are supplied.
    // Reject partial overrides rather than silently discarding the user's value.
    let (max_fee, priority_fee) = match (max_fee_per_gas, max_priority_fee_per_gas) {
        (None, None) => return Ok(None),
        (Some(max_fee), Some(priority_fee)) => (max_fee, priority_fee),
        _ => {
            return Err(DisplayedError::UserError(
                "--max-fee-per-gas and --max-priority-fee-per-gas must be provided together"
                    .to_owned(),
                Box::new(()),
            ));
        }
    };

    if max_fee.wei() == 0 {
        return Err(DisplayedError::UserError(
            "--max-fee-per-gas must be greater than 0".to_owned(),
            Box::new(()),
        ));
    }
    if priority_fee > max_fee {
        return Err(DisplayedError::UserError(
            "--max-priority-fee-per-gas must not exceed --max-fee-per-gas".to_owned(),
            Box::new(()),
        ));
    }

    Ok(Some(Eip1559Fees {
        max_fee_per_gas: max_fee.wei(),
        max_priority_fee_per_gas: priority_fee.wei(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_eip1559_fees() {
        assert_eq!(
            resolve_eip1559_fees(
                Some("0.002".parse().unwrap()),
                Some("0.001".parse().unwrap())
            )
            .unwrap(),
            Some(Eip1559Fees {
                max_fee_per_gas: 2_000_000,
                max_priority_fee_per_gas: 1_000_000,
            })
        );
    }

    #[test]
    fn requires_both_eip1559_fees() {
        assert!(resolve_eip1559_fees(Some("3".parse().unwrap()), None).is_err());
        assert!(resolve_eip1559_fees(None, Some("1".parse().unwrap())).is_err());
    }

    #[test]
    fn rejects_priority_fee_above_max_fee() {
        assert!(
            resolve_eip1559_fees(Some("1".parse().unwrap()), Some("2".parse().unwrap())).is_err()
        );
    }

    #[test]
    fn parses_decimal_gwei_exactly() {
        assert_eq!("3".parse::<WeiPerGas>().unwrap(), WeiPerGas(3_000_000_000));
        assert_eq!("0.002".parse::<WeiPerGas>().unwrap(), WeiPerGas(2_000_000));
        assert_eq!("0.000000001".parse::<WeiPerGas>().unwrap(), WeiPerGas(1));
    }

    #[test]
    fn rejects_sub_wei_precision() {
        assert!("0.0000000001".parse::<WeiPerGas>().is_err());
    }

    #[test]
    fn rejects_malformed_decimal_gwei() {
        for value in ["", "1.", ".5", "-1", "+1", "1.2.3", "1.+5"] {
            assert!(value.parse::<WeiPerGas>().is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn reports_oversized_gwei_value() {
        let error = "9999999999999999999999999999999999999999"
            .parse::<WeiPerGas>()
            .unwrap_err();
        assert_eq!(error, "gwei value is too large");
    }
}
