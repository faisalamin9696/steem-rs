use serde_json::{json, Value};

use crate::codec::Encoder;
use crate::crypto::{transaction_digest, ChainId, PrivateKey, PublicKey, Signature};
use crate::error::{Error, Result};
use crate::operation::Operation;

/// A Steem transaction before signatures are attached.
#[derive(Clone, Debug, PartialEq)]
pub struct Transaction {
    pub ref_block_num: u16,
    pub ref_block_prefix: u32,
    /// UTC timestamp without a timezone suffix, e.g. `2026-11-10T12:00:00`.
    pub expiration: String,
    pub operations: Vec<Operation>,
    pub extensions: Vec<String>,
}

impl Transaction {
    pub fn new(
        ref_block_num: u16,
        ref_block_prefix: u32,
        expiration: impl Into<String>,
        operations: Vec<Operation>,
    ) -> Self {
        Self {
            ref_block_num,
            ref_block_prefix,
            expiration: expiration.into(),
            operations,
            extensions: Vec::new(),
        }
    }

    /// Build a transaction from the node's head block and chain time.
    pub fn from_chain(
        head_block_number: u32,
        head_block_id: &str,
        chain_time: &str,
        expiration_minutes: u32,
        operations: Vec<Operation>,
    ) -> Result<Self> {
        Ok(Self {
            ref_block_num: (head_block_number & 0xffff) as u16,
            ref_block_prefix: parse_ref_block_prefix(head_block_id)?,
            expiration: expiration_from_chain_time(chain_time, expiration_minutes)?,
            operations,
            extensions: Vec::new(),
        })
    }

    /// Parse the JSON shape used by the wallet and by Steem's broadcast API.
    pub fn from_json_value(value: &Value) -> Result<Self> {
        let object = value.as_object().ok_or_else(|| {
            Error::InvalidTransaction("transaction must be an object".to_string())
        })?;
        let ref_block_num = object
            .get("ref_block_num")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::InvalidTransaction("missing ref_block_num".to_string()))?;
        let ref_block_num = u16::try_from(ref_block_num)
            .map_err(|_| Error::InvalidTransaction("ref_block_num is out of range".to_string()))?;
        let ref_block_prefix = object
            .get("ref_block_prefix")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::InvalidTransaction("missing ref_block_prefix".to_string()))?;
        let ref_block_prefix = u32::try_from(ref_block_prefix).map_err(|_| {
            Error::InvalidTransaction("ref_block_prefix is out of range".to_string())
        })?;
        let expiration = object
            .get("expiration")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::InvalidTransaction("missing expiration".to_string()))?
            .to_string();
        let operations = object
            .get("operations")
            .and_then(Value::as_array)
            .ok_or_else(|| Error::InvalidTransaction("missing operations".to_string()))?
            .iter()
            .map(Operation::from_tuple)
            .collect::<Result<Vec<_>>>()?;
        let extensions = object
            .get("extensions")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            ref_block_num,
            ref_block_prefix,
            expiration,
            operations,
            extensions,
        })
    }

    pub fn expiration_timestamp(&self) -> Result<u32> {
        let timestamp = parse_chain_time(&self.expiration).map_err(|_| {
            Error::InvalidTransaction(format!(
                "expiration {:?} must be YYYY-MM-DDTHH:MM:SS",
                self.expiration
            ))
        })?;
        u32::try_from(timestamp).map_err(|_| {
            Error::InvalidTransaction("expiration is outside the uint32 range".to_string())
        })
    }

    /// Serialize the transaction using Steem's Graphene wire format.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut encoder = Encoder::new();
        encoder.write_u16_le(self.ref_block_num);
        encoder.write_u32_le(self.ref_block_prefix);
        encoder.write_u32_le(self.expiration_timestamp()?);
        encoder.write_varint32(self.operations.len() as u32);
        for operation in &self.operations {
            operation.serialize(&mut encoder);
        }
        encoder.write_varint32(self.extensions.len() as u32);
        for extension in &self.extensions {
            encoder.write_vstring(extension);
        }
        Ok(encoder.into_bytes())
    }

    pub fn digest(&self, chain_id: &ChainId) -> Result<[u8; 32]> {
        Ok(transaction_digest(&self.serialize()?, chain_id))
    }

    pub fn sign(&self, key: &PrivateKey, chain_id: &ChainId) -> Result<SignedTransaction> {
        let digest = self.digest(chain_id)?;
        let signature = key.sign_digest(&digest)?;
        Ok(SignedTransaction {
            transaction: self.clone(),
            signatures: vec![signature],
        })
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        self.to_json_value_with_prefix("STM")
    }

    /// JSON form used for RPC calls. `prefix` is `STM` on mainnet and `TST`
    /// on the Steem testnet; the chain rejects `account_update` keys that use
    /// the wrong prefix even though the underlying key is identical.
    pub fn to_json_value_with_prefix(&self, prefix: &str) -> serde_json::Value {
        json!({
            "ref_block_num": self.ref_block_num,
            "ref_block_prefix": self.ref_block_prefix,
            "expiration": self.expiration,
            "operations": self
                .operations
                .iter()
                .map(|operation| operation.to_tuple_with_prefix(prefix))
                .collect::<Vec<_>>(),
            "extensions": self.extensions,
        })
    }
}

/// A transaction with one or more compact signatures.
#[derive(Clone, Debug, PartialEq)]
pub struct SignedTransaction {
    pub transaction: Transaction,
    pub signatures: Vec<Signature>,
}

impl SignedTransaction {
    pub fn digest(&self, chain_id: &ChainId) -> Result<[u8; 32]> {
        self.transaction.digest(chain_id)
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        self.to_json_value_with_prefix("STM")
    }

    pub fn to_json_value_with_prefix(&self, prefix: &str) -> serde_json::Value {
        let mut value = self.transaction.to_json_value_with_prefix(prefix);
        value["signatures"] = json!(self
            .signatures
            .iter()
            .map(|signature| signature.to_hex())
            .collect::<Vec<_>>());
        value
    }

    /// Recover the public key for every signature over this transaction.
    pub fn recover_public_keys(&self, chain_id: &ChainId) -> Result<Vec<PublicKey>> {
        let digest = self.digest(chain_id)?;
        self.signatures
            .iter()
            .map(|signature| signature.recover(&digest))
            .collect()
    }
}

/// Add `minutes` to a chain time string (`YYYY-MM-DDTHH:MM:SS`).
pub fn expiration_from_chain_time(chain_time: &str, minutes: u32) -> Result<String> {
    let timestamp = parse_chain_time(chain_time)
        .map_err(|_| Error::InvalidTransaction(format!("invalid chain time {chain_time:?}")))?;
    Ok(format_chain_time(timestamp + i64::from(minutes) * 60))
}

/// Parse a chain timestamp (`YYYY-MM-DDTHH:MM:SS`, optional `Z` and fractional
/// seconds) into Unix seconds. The wire format has second precision, so any
/// fraction is truncated.
fn parse_chain_time(value: &str) -> std::result::Result<i64, ()> {
    let trimmed = value.trim_end_matches('Z');
    let (base, fraction) = match trimmed.split_once('.') {
        Some((base, fraction)) => (base, Some(fraction)),
        None => (trimmed, None),
    };
    if let Some(fraction) = fraction {
        if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
    }
    if !base.is_ascii() || base.len() != 19 {
        return Err(());
    }
    let bytes = base.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(());
    }

    let year: i64 = base.get(0..4).ok_or(())?.parse().map_err(|_| ())?;
    let month: u32 = base.get(5..7).ok_or(())?.parse().map_err(|_| ())?;
    let day: u32 = base.get(8..10).ok_or(())?.parse().map_err(|_| ())?;
    let hour: u32 = base.get(11..13).ok_or(())?.parse().map_err(|_| ())?;
    let minute: u32 = base.get(14..16).ok_or(())?.parse().map_err(|_| ())?;
    let second: u32 = base.get(17..19).ok_or(())?.parse().map_err(|_| ())?;

    if !(0..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(());
    }

    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn format_chain_time(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let seconds = timestamp.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}")
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

fn parse_ref_block_prefix(head_block_id: &str) -> Result<u32> {
    let bytes = hex::decode(head_block_id)
        .map_err(|_| Error::InvalidTransaction("invalid head block id".to_string()))?;
    if bytes.len() < 8 {
        return Err(Error::InvalidTransaction(
            "head block id is too short".to_string(),
        ));
    }
    Ok(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
}

/// dsteem-compatible transaction id: first 20 bytes of SHA-256(serialized tx).
pub fn transaction_id(transaction_bytes: &[u8]) -> String {
    hex::encode(crate::crypto::sha256(transaction_bytes))[..40].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::Asset;

    fn vector_transaction() -> Transaction {
        Transaction::new(
            1234,
            567_890_123,
            "2026-11-10T12:00:00",
            vec![Operation::Transfer {
                from: "alice".to_string(),
                to: "bob".to_string(),
                amount: "1.234 STEEM".parse::<Asset>().unwrap(),
                memo: "hello".to_string(),
            }],
        )
    }

    #[test]
    fn serializes_the_dsteem_vector() {
        let transaction = vector_transaction();
        assert_eq!(
            hex::encode(transaction.serialize().unwrap()),
            "d204cb50d9214007f36a010205616c69636503626f62d20400000000000003535445454d00000568656c6c6f00"
        );
    }

    #[test]
    fn digest_matches_dsteem() {
        let transaction = vector_transaction();
        assert_eq!(
            hex::encode(transaction.digest(&ChainId::MAINNET).unwrap()),
            "f34cede61c92ea5431c7f90e0ed5c52d97f8d8ba8a4ccc7992e26d4abfb076d2"
        );
    }

    #[test]
    fn expiration_parses_to_unix_seconds() {
        assert_eq!(
            vector_transaction().expiration_timestamp().unwrap(),
            1_794_312_000
        );
        // Fractional seconds and the trailing Z are accepted and truncated.
        assert_eq!(
            Transaction::new(1, 2, "2026-11-10T12:00:00.987Z", Vec::new())
                .expiration_timestamp()
                .unwrap(),
            1_794_312_000
        );
        assert!(Transaction::new(1, 2, "not-a-date", Vec::new())
            .expiration_timestamp()
            .is_err());
    }

    #[test]
    fn expiration_from_chain_time_handles_month_and_leap_boundaries() {
        assert_eq!(
            expiration_from_chain_time("2026-12-31T23:59:59", 2).unwrap(),
            "2027-01-01T00:01:59"
        );
        assert_eq!(
            expiration_from_chain_time("2024-02-28T23:59:00", 1_440).unwrap(),
            "2024-02-29T23:59:00"
        );
    }

    #[test]
    fn json_round_trip_preserves_serialization() {
        let transaction = vector_transaction();
        let json = transaction.to_json_value();
        let parsed = Transaction::from_json_value(&json).expect("parse transaction");
        assert_eq!(
            parsed.serialize().unwrap(),
            transaction.serialize().unwrap()
        );
    }

    #[test]
    fn signs_and_recovers_the_sender() {
        let key =
            PrivateKey::from_wif("5KBVDxspWUB59evtsGy19euUbV2HmujS6DUMHU62XUMsDCoPdWS").unwrap();
        let signed = vector_transaction().sign(&key, &ChainId::MAINNET).unwrap();
        let recovered = signed.recover_public_keys(&ChainId::MAINNET).unwrap();
        assert_eq!(recovered, vec![key.public_key().unwrap()]);
    }

    /// `account_update` carries a base58 public key. The JSON sent to a node
    /// must use that chain's prefix, or the node rejects it
    /// (`base58str.substr(0, prefix_len) == prefix`).
    #[test]
    fn account_update_json_uses_the_requested_prefix() {
        let key =
            PrivateKey::from_wif("5KBVDxspWUB59evtsGy19euUbV2HmujS6DUMHU62XUMsDCoPdWS").unwrap();
        let public = key.public_key().unwrap();
        let transaction = Transaction::new(
            1,
            2,
            "2026-11-10T12:00:00",
            vec![Operation::AccountUpdate {
                account: "alice".to_string(),
                owner: None,
                active: None,
                posting: None,
                memo_key: public,
                json_metadata: "{}".to_string(),
            }],
        );

        let mainnet = transaction.to_json_value_with_prefix("STM");
        let testnet = transaction.to_json_value_with_prefix("TST");
        let mainnet_key = mainnet["operations"][0][1]["memo_key"].as_str().unwrap();
        let testnet_key = testnet["operations"][0][1]["memo_key"].as_str().unwrap();
        assert!(mainnet_key.starts_with("STM"));
        assert!(testnet_key.starts_with("TST"));
        assert_eq!(&mainnet_key[3..], &testnet_key[3..]);
        // The digest is over the binary form, so it must not depend on JSON.
        assert_eq!(
            transaction.digest(&ChainId::MAINNET).unwrap(),
            Transaction::from_json_value(&testnet)
                .unwrap()
                .digest(&ChainId::MAINNET)
                .unwrap()
        );
    }
}
