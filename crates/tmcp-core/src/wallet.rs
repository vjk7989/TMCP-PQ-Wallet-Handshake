//! Chain-agnostic wallet step-up: CAIP-10 accounts, the `tmcp1/stepup` body and its chain encodings (spec-pq section 5).
//!
//! Library level only: no session state, no RPC, no EVM. Wallet signatures are classical
//! (secp256k1, Ed25519); a step-up adds a user-held key, not post-quantum security.
//!
//! Error mapping (no variant was added to [`Error`]): an `enc` or `type` that does not fit the
//! account namespace is [`Error::UnsupportedChain`]; `exp <= now` is [`Error::Expired`];
//! `exp > now + 300` is [`Error::StaleTimestamp`] (outside the allowed window); a malformed
//! signature, key or message is [`Error::BadKey`]; a well-formed signature that does not
//! verify (wrong signer, high s, contract said no) is [`Error::BadSignature`].

use crate::canon::{canon, sha256, to_hex, typed_bytes, TAG_STEPUP};
use crate::cert::DelegationToken;
use crate::crypto;
use crate::error::{Error, Result};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use k256::elliptic_curve::scalar::IsHigh;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

/// Largest allowed distance between `now` and a step-up `exp`, in seconds.
pub const MAX_STEPUP_TTL: u64 = 300;

/// A supported wallet account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Account {
    /// `eip155:<chain id>:0x<20 bytes>`; `raw` is the canonical id (address in lowercase hex).
    Eip155 {
        raw: String,
        chain_id: u64,
        address: [u8; 20],
    },
    /// `solana:<reference>:<base58 of a valid Ed25519 public key>`.
    Solana { raw: String, public_key: [u8; 32] },
}

fn all_in(s: &str, min: usize, max: usize, ok: impl Fn(u8) -> bool) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(ok)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl Account {
    /// Parse a CAIP-10 account id.
    ///
    /// # Errors
    /// [`Error::UnsupportedChain`] if it is not valid CAIP-10 or not an `eip155` / `solana`
    /// account in the forms above (no leading zero or zero in the chain id; the Solana key must
    /// be a valid Ed25519 point).
    pub fn parse(s: &str) -> Result<Self> {
        let bad = || Error::UnsupportedChain;
        let mut it = s.split(':');
        let (Some(ns), Some(reference), Some(addr), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(bad());
        };
        let ns_ok = all_in(ns, 3, 8, |c| {
            c == b'-' || c.is_ascii_lowercase() || c.is_ascii_digit()
        });
        let ref_ok = all_in(reference, 1, 32, |c| {
            c == b'-' || c == b'_' || c.is_ascii_alphanumeric()
        });
        let addr_ok = all_in(addr, 1, 128, |c| {
            matches!(c, b'-' | b'.' | b'%') || c.is_ascii_alphanumeric()
        });
        if !(ns_ok && ref_ok && addr_ok) {
            return Err(bad());
        }
        let raw = s.to_string();
        match ns {
            "eip155" => {
                if reference.starts_with('0') || !reference.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(bad());
                }
                let chain_id: u64 = reference.parse().map_err(|_| bad())?;
                let hex = addr
                    .strip_prefix("0x")
                    .filter(|h| h.len() == 40)
                    .ok_or_else(bad)?;
                let mut address = [0u8; 20];
                let raw = format!("eip155:{reference}:0x{}", hex.to_ascii_lowercase());
                for (o, p) in address.iter_mut().zip(hex.as_bytes().chunks(2)) {
                    *o = (hex_nibble(p[0]).ok_or_else(bad)? << 4)
                        | hex_nibble(p[1]).ok_or_else(bad)?;
                }
                Ok(Self::Eip155 {
                    raw,
                    chain_id,
                    address,
                })
            }
            "solana" => {
                let public_key: [u8; 32] = bs58::decode(addr)
                    .into_vec()
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(bad)?;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(&public_key).map_err(|_| bad())?;
                if vk.is_weak() {
                    return Err(bad());
                }
                Ok(Self::Solana { raw, public_key })
            }
            _ => Err(bad()),
        }
    }

    /// The account id as given.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Eip155 { raw, .. } | Self::Solana { raw, .. } => raw,
        }
    }

    /// The CAIP-2 chain id (`namespace:reference`).
    pub fn chain(&self) -> &str {
        let r = self.as_str();
        // `parse` guarantees exactly two colons.
        r.rsplit_once(':').map_or(r, |(c, _)| c)
    }
}

/// The signed step-up body (spec section 5.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUp {
    pub account: Account,
    pub sid: String,
    pub ctx: [u8; 32],
    pub server: String,
    pub tool: String,
    /// SHA-256 of `canon(params.arguments)`.
    pub args: [u8; 32],
    pub nonce: [u8; 16],
    pub exp: u64,
}

impl StepUp {
    /// Build the body for a call; `arguments` is `params.arguments`.
    ///
    /// # Errors
    /// [`Error::Float`] (or another canon error) if `arguments` is not canonicalizable.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account: Account,
        sid: &str,
        ctx: [u8; 32],
        server: &str,
        tool: &str,
        arguments: &Value,
        nonce: [u8; 16],
        exp: u64,
    ) -> Result<Self> {
        Ok(Self {
            account,
            sid: sid.into(),
            ctx,
            server: server.into(),
            tool: tool.into(),
            args: sha256(&canon(arguments)?),
            nonce,
            exp,
        })
    }

    /// The human-readable text the wallet shows.
    ///
    /// `tool` and the server id are escaped with `escape_display`: a wallet screen must
    /// not render bidi overrides, zero-width or control characters, which could make the
    /// signed text look like a different tool. The signed fields keep the raw values.
    pub fn text(&self) -> String {
        format!(
            "TMCP step-up: allow tool \"{}\" on server {}, arguments {}, until {}",
            escape_display(&self.tool),
            escape_display(&self.server),
            &to_hex(&self.args)[..16],
            iso8601(self.exp)
        )
    }

    fn body(&self) -> Value {
        json!({
            "account": self.account.as_str(),
            "chain": self.account.chain(),
            "sid": self.sid,
            "ctx": to_hex(&self.ctx),
            "server": self.server,
            "tool": self.tool,
            "args": to_hex(&self.args),
            "nonce": to_hex(&self.nonce),
            "exp": self.exp,
            "text": self.text(),
        })
    }

    /// `typed_bytes(body, "tmcp1/stepup")`, including `text`.
    ///
    /// # Errors
    /// A canon error (not reachable for a body built here).
    pub fn canon_body(&self) -> Result<Vec<u8>> {
        typed_bytes(&self.body(), TAG_STEPUP)
    }

    /// Solana content: `text` ‖ `\n` ‖ `canon_body`.
    fn content(&self) -> Result<Vec<u8>> {
        let mut c = self.text().into_bytes();
        c.push(b'\n');
        c.extend_from_slice(&self.canon_body()?);
        Ok(c)
    }
}

/// Every char outside printable ASCII (0x20..=0x7E), plus `"` and `\`, as `\u{XXXX}`
/// (uppercase hex, no padding).
fn escape_display(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, ' '..='~') && c != '"' && c != '\\' {
            o.push(c);
        } else {
            o.push_str(&format!("\\u{{{:X}}}", u32::from(c)));
        }
    }
    o
}

/// `exp` as `YYYY-MM-DDTHH:MM:SSZ` (proleptic Gregorian, civil-from-days).
fn iso8601(t: u64) -> String {
    let (days, rem) = ((t / 86_400) as i64, t % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn u64_word(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

/// EIP-712 domain separator for `{name: "TMCP", version: "1", chainId}`.
fn domain_separator(chain_id: u64) -> [u8; 32] {
    keccak(&[
        &keccak(&[b"EIP712Domain(string name,string version,uint256 chainId)"]),
        &keccak(&[b"TMCP"]),
        &keccak(&[b"1"]),
        &u64_word(chain_id),
    ])
}

/// EIP-712 digest of the step-up (chain id from the account).
///
/// # Errors
/// [`Error::UnsupportedChain`] if the account is not `eip155`.
pub fn eip712_digest(s: &StepUp) -> Result<[u8; 32]> {
    let Account::Eip155 { chain_id, .. } = &s.account else {
        return Err(Error::UnsupportedChain);
    };
    let mut nonce = [0u8; 32];
    nonce[..16].copy_from_slice(&s.nonce);
    let st = keccak(&[
        &keccak(&[
            b"TmcpStepUp(string account,string sid,bytes32 ctx,string server,string tool,bytes32 args,bytes16 nonce,uint64 exp,string text)",
        ]),
        &keccak(&[s.account.as_str().as_bytes()]),
        &keccak(&[s.sid.as_bytes()]),
        &s.ctx,
        &keccak(&[s.server.as_bytes()]),
        &keccak(&[s.tool.as_bytes()]),
        &s.args,
        &nonce,
        &u64_word(s.exp),
        &keccak(&[s.text().as_bytes()]),
    ]);
    Ok(keccak(&[b"\x19\x01", &domain_separator(*chain_id), &st]))
}

/// EIP-191 personal-message hash.
pub fn eip191_hash(msg: &[u8]) -> [u8; 32] {
    keccak(&[
        b"\x19Ethereum Signed Message:\n",
        msg.len().to_string().as_bytes(),
        msg,
    ])
}

/// Check a 65-byte `r‖s‖v` secp256k1 signature over `digest` against an Ethereum address.
/// `v` is 27/28 (or 0/1); a high `s` is rejected (EIP-2).
///
/// # Errors
/// [`Error::BadKey`] for a wrong length, bad `v` or unparsable `r`/`s`;
/// [`Error::BadSignature`] for a high `s`, a failed recovery or another signer.
pub fn verify_eoa(address: &[u8; 20], digest: &[u8; 32], sig: &[u8]) -> Result<()> {
    let sig: &[u8; 65] = sig.try_into().map_err(|_| Error::BadKey)?;
    let v = match sig[64] {
        v @ (0 | 1) => v,
        v @ (27 | 28) => v - 27,
        _ => return Err(Error::BadKey),
    };
    let rid = RecoveryId::from_byte(v).ok_or(Error::BadKey)?;
    let s = Signature::from_slice(&sig[..64]).map_err(|_| Error::BadKey)?;
    if bool::from(s.s().is_high()) {
        return Err(Error::BadSignature);
    }
    let vk =
        VerifyingKey::recover_from_prehash(digest, &s, rid).map_err(|_| Error::BadSignature)?;
    let pt = vk.to_sec1_point(false);
    let h = keccak(&[&pt.as_bytes()[1..]]);
    if h[12..] == address[..] {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// An EIP-1271 `isValidSignature` oracle supplied by the host (no RPC or EVM in this crate).
pub trait ContractVerifier {
    /// Whether the contract at `address` on `chain_id` accepts `sig` over `hash`.
    ///
    /// # Errors
    /// Any error of the host's lookup; the caller treats it as a failure.
    fn is_valid_signature(
        &self,
        chain_id: u64,
        address: [u8; 20],
        hash: [u8; 32],
        sig: &[u8],
    ) -> Result<bool>;
}

fn eip1271(
    account: &Account,
    hash: [u8; 32],
    sig: &[u8],
    c: Option<&dyn ContractVerifier>,
) -> Result<()> {
    let Account::Eip155 {
        chain_id, address, ..
    } = account
    else {
        return Err(Error::UnsupportedChain);
    };
    let c = c.ok_or(Error::UnsupportedChain)?;
    if c.is_valid_signature(*chain_id, *address, hash, sig)? {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

fn eoa(account: &Account, digest: &[u8; 32], sig: &[u8]) -> Result<()> {
    match account {
        Account::Eip155 { address, .. } => verify_eoa(address, digest, sig),
        Account::Solana { .. } => Err(Error::UnsupportedChain),
    }
}

fn ed25519(account: &Account, msg: &[u8], sig: &[u8]) -> Result<()> {
    let Account::Solana { public_key, .. } = account else {
        return Err(Error::UnsupportedChain);
    };
    let sig: &[u8; 64] = sig.try_into().map_err(|_| Error::BadKey)?;
    crypto::verify(public_key, msg, sig)
}

fn checked_content(content: &[u8]) -> Result<()> {
    if content.is_empty() || std::str::from_utf8(content).is_err() {
        return Err(Error::BadKey);
    }
    Ok(())
}

/// Solana off-chain message bytes: `"\xffsolana offchain"` ‖ 0x01 ‖ 0x01 ‖ signer key ‖ content.
///
/// # Errors
/// [`Error::BadKey`] if `content` is empty or not UTF-8.
pub fn sol_ocm1_bytes(signer: &[u8; 32], content: &[u8]) -> Result<Vec<u8>> {
    checked_content(content)?;
    let mut v = b"\xffsolana offchain".to_vec();
    v.extend_from_slice(&[1, 1]);
    v.extend_from_slice(signer);
    v.extend_from_slice(content);
    Ok(v)
}

/// Raw `signMessage` bytes: `"TMCP step-up v1\n"` ‖ content.
///
/// # Errors
/// [`Error::BadKey`] if `content` is empty or not UTF-8 (same rule as `sol_ocm1_bytes`).
pub fn sol_raw_bytes(content: &[u8]) -> Result<Vec<u8>> {
    checked_content(content)?;
    let mut v = b"TMCP step-up v1\n".to_vec();
    v.extend_from_slice(content);
    Ok(v)
}

/// Verify a call step-up signature made with encoding `enc`
/// (`eip712`, `eip1271`, `sol-ocm1`, `sol-raw`) at time `now` (Unix seconds).
///
/// Order: `enc` fits the account namespace, then `now < exp <= now + 300`, then the signature.
///
/// # Errors
/// [`Error::UnsupportedChain`] (unknown `enc`, wrong namespace, `eip1271` without a verifier),
/// [`Error::Expired`] (`exp <= now`), [`Error::StaleTimestamp`] (`exp > now + 300`),
/// [`Error::BadKey`] / [`Error::BadSignature`] from the signature check.
pub fn verify_stepup(
    body: &StepUp,
    enc: &str,
    sig: &[u8],
    now: u64,
    contract: Option<&dyn ContractVerifier>,
) -> Result<()> {
    let eth = matches!(body.account, Account::Eip155 { .. });
    let fits = match enc {
        "eip712" | "eip1271" => eth,
        "sol-ocm1" | "sol-raw" => !eth,
        _ => false,
    };
    if !fits {
        return Err(Error::UnsupportedChain);
    }
    if body.exp <= now {
        return Err(Error::Expired);
    }
    if body.exp - now > MAX_STEPUP_TTL {
        return Err(Error::StaleTimestamp);
    }
    match enc {
        "eip712" => eoa(&body.account, &eip712_digest(body)?, sig),
        "eip1271" => eip1271(&body.account, eip712_digest(body)?, sig, contract),
        "sol-ocm1" => {
            let Account::Solana { public_key, .. } = &body.account else {
                return Err(Error::UnsupportedChain);
            };
            let msg = sol_ocm1_bytes(public_key, &body.content()?)?;
            ed25519(&body.account, &msg, sig)
        }
        _ => ed25519(&body.account, &sol_raw_bytes(&body.content()?)?, sig),
    }
}

/// Verify the signature of a CAIP-122 delegation message (field parsing is the caller's job).
/// `typ`: `eip191` (EOA), `eip1271` (contract, over the EIP-191 hash), `solana:ed25519` (raw bytes).
///
/// # Errors
/// [`Error::UnsupportedChain`] if `typ` is unknown or does not fit the account namespace,
/// otherwise as for [`verify_stepup`]'s signature check.
pub fn verify_delegation_message(
    account: &Account,
    message: &[u8],
    typ: &str,
    sig: &[u8],
    contract: Option<&dyn ContractVerifier>,
) -> Result<()> {
    match typ {
        "eip191" => eoa(account, &eip191_hash(message), sig),
        "eip1271" => eip1271(account, eip191_hash(message), sig, contract),
        "solana:ed25519" => ed25519(account, message, sig),
        _ => Err(Error::UnsupportedChain),
    }
}

/// EIP-55 mixed-case checksum form of an address (`0x` + 40 hex digits).
pub fn eip55(address: &[u8; 20]) -> String {
    let lower = to_hex(address);
    let h = keccak(&[lower.as_bytes()]);
    let mut o = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            h[i / 2] >> 4
        } else {
            h[i / 2] & 15
        };
        o.push(if nibble >= 8 {
            c.to_ascii_uppercase()
        } else {
            c
        });
    }
    o
}

/// 10000-01-01T00:00:00Z: the first time `iso8601` would print a 5-digit year.
const YEAR_10000: u64 = 253_402_300_800;

/// A non-empty name of RFC 3986 reserved and unreserved characters without `,`.
fn statement_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+;=".contains(&c))
}

/// The CAIP-122 delegation message (spec-pq section 5.2), built, never parsed: the signer and the
/// verifier both call this with the same handshake values and the server needs byte equality
/// with what the wallet signed. `server_id` is the domain, `nc` the client nonce (hex),
/// `issued_at` Unix seconds (the one value the verifier cannot derive); the agent, the scope,
/// the expiry and the resource hash come from `token`.
///
/// `eip155` gives the exact ERC-4361 text. `solana` gives the same layout with "Solana account"
/// (the CAIP-122 Solana namespace profile): its template has no blank line around the statement
/// but its worked example does, and its `Chain ID` example is `1`, which is no Solana id; we use
/// the example's layout and the CAIP-2 reference string of the account (the part after
/// `solana:`) as `Chain ID`.
///
/// The statement is not escaped: ERC-4361 gives it the grammar `*( reserved / unreserved / " " )`.
/// So a scope name that is empty, or has a character outside RFC 3986 reserved or unreserved
/// (`,` is the separator and is also refused), and an agent id with such a character, are
/// refused. No line break can enter the message.
///
/// # Errors
/// [`Error::BadKey`] for such a name or id, or for `issued_at` or `token.exp` from
/// 10000-01-01T00:00:00Z on (an RFC 3339 year has 4 digits); [`Error::Json`] or another canon
/// error if `token` cannot be canonicalized.
pub fn delegation_message(
    account: &Account,
    server_id: &str,
    nc: &str,
    token: &DelegationToken,
    issued_at: u64,
) -> Result<String> {
    if issued_at >= YEAR_10000
        || token.exp >= YEAR_10000
        || !statement_ok(&token.to)
        || !token.scope.iter().all(|s| statement_ok(s))
    {
        return Err(Error::BadKey);
    }
    let (chain, address, chain_id) = match account {
        Account::Eip155 {
            chain_id, address, ..
        } => ("Ethereum", eip55(address), chain_id.to_string()),
        Account::Solana { raw, .. } => {
            let (head, addr) = raw.rsplit_once(':').unwrap_or((raw, raw));
            let reference = head.rsplit_once(':').map_or(head, |(_, r)| r);
            ("Solana", addr.to_string(), reference.to_string())
        }
    };
    let value = serde_json::to_value(token).map_err(|e| Error::Json(e.to_string()))?;
    let lines = [
        format!("{server_id} wants you to sign in with your {chain} account:"),
        address,
        String::new(),
        format!(
            "Delegate TMCP tools to agent {}: {}",
            token.to,
            token.scope.join(", ")
        ),
        String::new(),
        format!("URI: tmcp://{server_id}"),
        "Version: 1".into(),
        format!("Chain ID: {chain_id}"),
        format!("Nonce: {nc}"),
        format!("Issued At: {}", iso8601(issued_at)),
        format!("Expiration Time: {}", iso8601(token.exp)),
        "Resources:".into(),
        format!("- urn:tmcp:deleg:{}", to_hex(&sha256(&canon(&value)?))),
    ];
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{sign, SigningKey};
    use k256::ecdsa::SigningKey as K1Key;

    const NOW: u64 = 1_000_000;

    fn sol_key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }
    fn sol_b58() -> String {
        bs58::encode(sol_key().verifying_key().to_bytes()).into_string()
    }
    fn sol_account() -> Account {
        Account::parse(&format!(
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{}",
            sol_b58()
        ))
        .unwrap()
    }
    fn eth_key() -> K1Key {
        K1Key::from_slice(&[0x42; 32]).unwrap()
    }
    fn eth_addr() -> [u8; 20] {
        let pt = eth_key().verifying_key().to_sec1_point(false);
        keccak(&[&pt.as_bytes()[1..]])[12..].try_into().unwrap()
    }
    fn eth_account() -> Account {
        Account::parse(&format!("eip155:1:0x{}", to_hex(&eth_addr()))).unwrap()
    }
    fn body(account: Account) -> StepUp {
        StepUp::new(
            account,
            "sid1",
            [1; 32],
            "00112233445566778899aabbccddeeff",
            "read_file",
            &json!({"p": "/x", "n": 1}),
            [9; 16],
            NOW + 100,
        )
        .unwrap()
    }
    fn eth_sign(digest: &[u8; 32]) -> Vec<u8> {
        let (s, r) = eth_key().sign_prehash_recoverable(digest);
        let mut v = s.to_bytes().to_vec();
        v.push(27 + r.to_byte());
        v
    }
    fn sol_sig(msg: &[u8]) -> Vec<u8> {
        sign(&sol_key(), msg).to_vec()
    }
    fn good_sigs(b: &StepUp) -> Vec<(&'static str, Vec<u8>)> {
        match b.account {
            Account::Eip155 { .. } => vec![
                ("eip712", eth_sign(&eip712_digest(b).unwrap())),
                ("eip1271", b"opaque".to_vec()),
            ],
            Account::Solana { public_key, .. } => vec![
                (
                    "sol-ocm1",
                    sol_sig(&sol_ocm1_bytes(&public_key, &b.content().unwrap()).unwrap()),
                ),
                (
                    "sol-raw",
                    sol_sig(&sol_raw_bytes(&b.content().unwrap()).unwrap()),
                ),
            ],
        }
    }
    struct Mock(bool);
    impl ContractVerifier for Mock {
        fn is_valid_signature(&self, _: u64, _: [u8; 20], _: [u8; 32], _: &[u8]) -> Result<bool> {
            Ok(self.0)
        }
    }

    #[test]
    fn caip10_valid() {
        assert!(matches!(
            Account::parse("eip155:1:0xAbCdEf0123456789abcdef0123456789ABCDEF01"),
            Ok(Account::Eip155 { chain_id: 1, .. })
        ));
        assert_eq!(
            sol_account().chain(),
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
        );
        assert_eq!(eth_account().chain(), "eip155:1");
        let (Account::Eip155 { address: a, .. }, Account::Eip155 { address: b, .. }) = (
            Account::parse("eip155:1:0xabcdef0123456789abcdef0123456789abcdef01").unwrap(),
            Account::parse("eip155:1:0xABCDEF0123456789ABCDEF0123456789ABCDEF01").unwrap(),
        ) else {
            panic!()
        };
        assert_eq!(a, b);
    }

    #[test]
    fn caip10_invalid() {
        let a40 = "0123456789abcdef0123456789abcdef01234567";
        let key = sol_b58();
        for s in [
            String::new(),
            "eip155:1".into(),
            format!("eip155:1:0x{a40}:x"),
            format!("EIP155:1:0x{a40}"),
            format!("ab:1:0x{a40}"),
            format!("eip155:01:0x{a40}"),
            format!("eip155:0:0x{a40}"),
            format!("eip155:18446744073709551616:0x{a40}"),
            format!("eip155:1:0x{}", &a40[..38]),
            format!("eip155:1:{a40}"),
            format!("eip155:1:0x{}zz", &a40[..38]),
            format!("eip155::0x{a40}"),
            "solana:abc:11111111111111111111".into(),
            format!("solana:abc:{}", &key[..10]),
            format!("cosmos:cosmoshub-4:{a40}"),
            format!("eip155:1:0x{a40}\u{e9}"),
        ] {
            assert_eq!(Account::parse(&s), Err(Error::UnsupportedChain), "{s}");
        }
        // A 32-byte string that is not a curve point (about half of all y values are not).
        let off = (0..=255u8)
            .map(|i| {
                let mut k = [0u8; 32];
                k[0] = i;
                k[1] = 1;
                k
            })
            .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err())
            .unwrap();
        let off = bs58::encode(off).into_string();
        assert_eq!(
            Account::parse(&format!("solana:abc:{off}")),
            Err(Error::UnsupportedChain)
        );
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(2_147_483_648), "2038-01-19T03:14:08Z");
        assert_eq!(iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
        assert!(iso8601(u64::MAX).ends_with('Z'));
    }

    #[test]
    fn text_golden() {
        let mut b = body(eth_account());
        b.exp = 2_147_483_648;
        let args = to_hex(&b.args);
        assert_eq!(
            b.text(),
            format!(
                "TMCP step-up: allow tool \"read_file\" on server 00112233445566778899aabbccddeeff, arguments {}, until 2038-01-19T03:14:08Z",
                &args[..16]
            )
        );
        b.server = "\u{e9}\u{e9}".into(); // short, non-ASCII: no panic
        assert!(b.text().contains("on server \\u{E9}\\u{E9},"));
    }

    #[test]
    fn float_args_rejected() {
        let r = StepUp::new(
            eth_account(),
            "s",
            [0; 32],
            "srv",
            "t",
            &json!({"x": 1.5}),
            [0; 16],
            1,
        );
        assert_eq!(r, Err(Error::Float));
    }

    #[test]
    fn canon_body_has_tag_and_text() {
        let b = body(eth_account());
        let s = String::from_utf8(b.canon_body().unwrap()).unwrap();
        assert!(s.contains("\"t\":\"tmcp1/stepup\"") && s.contains("\"text\":\"TMCP step-up"));
    }

    // EIP-712 specification example ("Mail"), ethereum/EIPs assets/eip-712/Example.js.
    #[test]
    fn eip712_mail_vector() {
        let addr_word = |a: &str| {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(&crate::canon::from_hex(&a.to_lowercase()).unwrap());
            w
        };
        let domain_type = keccak(&[
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        ]);
        let domain = keccak(&[
            &domain_type,
            &keccak(&[b"Ether Mail"]),
            &keccak(&[b"1"]),
            &u64_word(1),
            &addr_word("CcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"),
        ]);
        assert_eq!(
            to_hex(&domain),
            "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f"
        );
        let person_type = keccak(&[b"Person(string name,address wallet)"]);
        let person =
            |n: &str, w: &str| keccak(&[&person_type, &keccak(&[n.as_bytes()]), &addr_word(w)]);
        let mail_type = keccak(&[
            b"Mail(Person from,Person to,string contents)Person(string name,address wallet)",
        ]);
        let mail = keccak(&[
            &mail_type,
            &person("Cow", "CD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"),
            &person("Bob", "bBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"),
            &keccak(&[b"Hello, Bob!"]),
        ]);
        let digest = keccak(&[b"\x19\x01", &domain, &mail]);
        assert_eq!(
            to_hex(&digest),
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
    }

    #[test]
    fn eip191_known_hash() {
        let mut m = b"\x19Ethereum Signed Message:\n11hello world".to_vec();
        assert_eq!(eip191_hash(b"hello world"), keccak(&[&m]));
        m.clear();
        assert_eq!(
            to_hex(&eip191_hash(b"")),
            to_hex(&keccak(&[b"\x19Ethereum Signed Message:\n0"]))
        );
    }

    #[test]
    fn eoa_roundtrip_and_failures() {
        let d = keccak(&[b"m"]);
        let sig = eth_sign(&d);
        assert!(verify_eoa(&eth_addr(), &d, &sig).is_ok());
        let mut v01 = sig.clone();
        v01[64] -= 27;
        assert!(verify_eoa(&eth_addr(), &d, &v01).is_ok());
        assert_eq!(verify_eoa(&[0; 20], &d, &sig), Err(Error::BadSignature));
        assert_eq!(
            verify_eoa(&eth_addr(), &keccak(&[b"n"]), &sig),
            Err(Error::BadSignature)
        );
        let mut bad_v = sig.clone();
        bad_v[64] = 29;
        assert_eq!(verify_eoa(&eth_addr(), &d, &bad_v), Err(Error::BadKey));
        assert_eq!(verify_eoa(&eth_addr(), &d, &sig[..64]), Err(Error::BadKey));
        assert_eq!(verify_eoa(&eth_addr(), &d, &[]), Err(Error::BadKey));
        assert_eq!(verify_eoa(&eth_addr(), &d, &[0u8; 65]), Err(Error::BadKey));
        // high-s twin: s' = n - s, v flipped; recovers the same key but must be refused.
        let s = Signature::from_slice(&sig[..64]).unwrap();
        let hi = Signature::from_scalars(s.r(), -*s.s()).unwrap();
        let mut high = hi.to_bytes().to_vec();
        high.push(if sig[64] == 27 { 28 } else { 27 });
        assert_eq!(verify_eoa(&eth_addr(), &d, &high), Err(Error::BadSignature));
    }

    #[test]
    fn stepup_accepts_good_signatures() {
        for acc in [eth_account(), sol_account()] {
            let b = body(acc);
            for (enc, sig) in good_sigs(&b) {
                let c = Mock(true);
                assert_eq!(verify_stepup(&b, enc, &sig, NOW, Some(&c)), Ok(()), "{enc}");
            }
        }
    }

    #[test]
    fn tampering_breaks_every_encoding() {
        for acc in [eth_account(), sol_account()] {
            let b = body(acc.clone());
            let sigs = good_sigs(&b);
            let other_chain = match &acc {
                Account::Eip155 { address, .. } => {
                    Account::parse(&format!("eip155:2:0x{}", to_hex(address))).unwrap()
                }
                Account::Solana { public_key, .. } => Account::parse(&format!(
                    "solana:other:{}",
                    bs58::encode(public_key).into_string()
                ))
                .unwrap(),
            };
            for f in 0..8 {
                let mut x = b.clone();
                match f {
                    0 => x.sid.push('x'),
                    1 => x.ctx[0] ^= 1,
                    2 => x.server.push('x'),
                    3 => x.tool.push('x'),
                    4 => x.args[0] ^= 1,
                    5 => x.nonce[0] ^= 1,
                    6 => x.exp += 1,
                    _ => x.account = other_chain.clone(),
                }
                for (enc, sig) in &sigs {
                    let c = Mock(false);
                    assert!(
                        verify_stepup(&x, enc, sig, NOW, Some(&c)).is_err(),
                        "{enc} field {f}"
                    );
                }
            }
        }
    }

    #[test]
    fn cross_encoding_and_namespace() {
        let b = body(sol_account());
        let s = good_sigs(&b);
        assert!(verify_stepup(&b, "sol-ocm1", &s[1].1, NOW, None).is_err());
        assert!(verify_stepup(&b, "sol-raw", &s[0].1, NOW, None).is_err());
        assert_eq!(
            verify_stepup(&b, "eip712", &s[0].1, NOW, None),
            Err(Error::UnsupportedChain)
        );
        let e = body(eth_account());
        let es = good_sigs(&e);
        assert_eq!(
            verify_stepup(&e, "sol-raw", &es[0].1, NOW, None),
            Err(Error::UnsupportedChain)
        );
        assert_eq!(
            verify_stepup(&e, "nope", &es[0].1, NOW, None),
            Err(Error::UnsupportedChain)
        );
        let Account::Solana { public_key, .. } = b.account else {
            panic!()
        };
        let o = sol_ocm1_bytes(&public_key, b"x").unwrap();
        assert_eq!(o[0], 0xff);
        assert_eq!(&o[1..16], b"solana offchain");
        assert_eq!(sol_raw_bytes(b"x").unwrap(), b"TMCP step-up v1\nx");
        assert_eq!(sol_ocm1_bytes(&public_key, b""), Err(Error::BadKey));
        assert_eq!(sol_raw_bytes(b"\xff"), Err(Error::BadKey));
    }

    #[test]
    fn eip1271_paths() {
        let b = body(eth_account());
        assert_eq!(
            verify_stepup(&b, "eip1271", b"s", NOW, Some(&Mock(true))),
            Ok(())
        );
        assert_eq!(
            verify_stepup(&b, "eip1271", b"s", NOW, Some(&Mock(false))),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify_stepup(&b, "eip1271", b"s", NOW, None),
            Err(Error::UnsupportedChain)
        );
    }

    #[test]
    fn exp_boundaries() {
        let mut b = body(eth_account());
        for (exp, want) in [
            (NOW, Err(Error::Expired)),
            (NOW - 1, Err(Error::Expired)),
            (NOW + 1, Ok(())),
            (NOW + 300, Ok(())),
            (NOW + 301, Err(Error::StaleTimestamp)),
            (u64::MAX, Err(Error::StaleTimestamp)),
        ] {
            b.exp = exp;
            let sig = eth_sign(&eip712_digest(&b).unwrap());
            assert_eq!(verify_stepup(&b, "eip712", &sig, NOW, None), want, "{exp}");
        }
    }

    #[test]
    fn delegation_messages() {
        let m = b"example.com wants you to sign in";
        let e = eth_account();
        let s = sol_account();
        assert!(
            verify_delegation_message(&e, m, "eip191", &eth_sign(&eip191_hash(m)), None).is_ok()
        );
        assert!(verify_delegation_message(
            &e,
            b"other",
            "eip191",
            &eth_sign(&eip191_hash(m)),
            None
        )
        .is_err());
        assert!(verify_delegation_message(&e, m, "eip1271", b"s", Some(&Mock(true))).is_ok());
        assert!(verify_delegation_message(&e, m, "eip1271", b"s", Some(&Mock(false))).is_err());
        assert!(verify_delegation_message(&s, m, "solana:ed25519", &sol_sig(m), None).is_ok());
        assert!(verify_delegation_message(&s, b"x", "solana:ed25519", &sol_sig(m), None).is_err());
        assert_eq!(
            verify_delegation_message(&s, m, "eip191", &sol_sig(m), None),
            Err(Error::UnsupportedChain)
        );
        assert_eq!(
            verify_delegation_message(&e, m, "solana:ed25519", &sol_sig(m), None),
            Err(Error::UnsupportedChain)
        );
        assert_eq!(
            verify_delegation_message(&e, m, "x", b"", None),
            Err(Error::UnsupportedChain)
        );
    }

    // ---- Edge-case tests (D4 test writer): written from the diff and AC only. ----

    use proptest::prelude::*;
    use std::cell::RefCell;

    /// Keccak-256 through the `sha3` crate directly, not through the module's `keccak`
    /// helper, so the recomputations below are independent of it.
    fn k256h(b: &[u8]) -> [u8; 32] {
        Keccak256::digest(b).into()
    }

    fn word_be(n: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        for (i, byte) in n.to_be_bytes().iter().enumerate() {
            w[24 + i] = *byte;
        }
        w
    }

    /// EIP-712 encodeType: `Name(type1 name1,type2 name2,...)`, built from the member list.
    fn stepup_type_string() -> String {
        let members = [
            ("string", "account"),
            ("string", "sid"),
            ("bytes32", "ctx"),
            ("string", "server"),
            ("string", "tool"),
            ("bytes32", "args"),
            ("bytes16", "nonce"),
            ("uint64", "exp"),
            ("string", "text"),
        ];
        let inner: Vec<String> = members.iter().map(|(t, n)| format!("{t} {n}")).collect();
        format!("TmcpStepUp({})", inner.join(","))
    }

    /// Hand-built EIP-712 `encodeData(TmcpStepUp)` (typeHash first): ten 32-byte words.
    fn hand_encode_data(b: &StepUp) -> Vec<u8> {
        let mut e = Vec::new();
        e.extend_from_slice(&k256h(stepup_type_string().as_bytes()));
        e.extend_from_slice(&k256h(b.account.as_str().as_bytes()));
        e.extend_from_slice(&k256h(b.sid.as_bytes()));
        e.extend_from_slice(&b.ctx);
        e.extend_from_slice(&k256h(b.server.as_bytes()));
        e.extend_from_slice(&k256h(b.tool.as_bytes()));
        e.extend_from_slice(&b.args);
        e.extend_from_slice(&b.nonce); // bytes16: left-aligned ...
        e.extend_from_slice(&[0u8; 16]); // ... right-padded with zeros
        e.extend_from_slice(&word_be(b.exp)); // uint64: left-padded big-endian
        e.extend_from_slice(&k256h(b.text().as_bytes()));
        e
    }

    fn hand_digest(b: &StepUp, chain_id: u64) -> [u8; 32] {
        let mut d = Vec::new();
        d.extend_from_slice(&k256h(
            b"EIP712Domain(string name,string version,uint256 chainId)",
        ));
        d.extend_from_slice(&k256h(b"TMCP"));
        d.extend_from_slice(&k256h(b"1"));
        d.extend_from_slice(&word_be(chain_id));
        let mut m = vec![0x19, 0x01];
        m.extend_from_slice(&k256h(&d));
        m.extend_from_slice(&k256h(&hand_encode_data(b)));
        k256h(&m)
    }

    fn eth_account_on(chain: &str) -> Account {
        Account::parse(&format!("eip155:{chain}:0x{}", to_hex(&eth_addr()))).unwrap()
    }

    fn high_s_twin(sig: &[u8]) -> Vec<u8> {
        let s = Signature::from_slice(&sig[..64]).unwrap();
        let hi = Signature::from_scalars(s.r(), -*s.s()).unwrap();
        let mut v = hi.to_bytes().to_vec();
        v.push(if sig[64] == 27 { 28 } else { 27 });
        v
    }

    /// One `is_valid_signature` call: chain id, address, hash, signature.
    type Call = (u64, [u8; 20], [u8; 32], Vec<u8>);

    /// Records every call; answers `answer` (`None` = a host lookup error).
    struct Recorder {
        answer: Option<bool>,
        calls: RefCell<Vec<Call>>,
    }
    impl Recorder {
        fn new(answer: Option<bool>) -> Self {
            Self {
                answer,
                calls: RefCell::new(Vec::new()),
            }
        }
    }
    impl ContractVerifier for Recorder {
        fn is_valid_signature(
            &self,
            chain_id: u64,
            address: [u8; 20],
            hash: [u8; 32],
            sig: &[u8],
        ) -> Result<bool> {
            self.calls
                .borrow_mut()
                .push((chain_id, address, hash, sig.to_vec()));
            self.answer.ok_or(Error::BadKey)
        }
    }

    // AC3. Keccak-256 (not SHA3-256) sanity: keccak256("") is the well-known empty hash, and
    // id("hello world") is the published value in https://docs.ethers.org/v6/api/hashing/#id
    #[test]
    fn keccak_published_vectors() {
        assert_eq!(
            to_hex(&keccak(&[b""])),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            to_hex(&keccak(&[b"hello world"])),
            "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad"
        );
    }

    // AC3. EIP-191 personal-message hash against the published ethers v6 vectors:
    // https://docs.ethers.org/v6/api/hashing/#hashMessage
    //   hashMessage("Hello World")                  -> 0xa1de9886...78f2
    //   hashMessage("0x4243") (six ASCII bytes)       -> 0x6d91b221...3af4
    //   hashMessage(new Uint8Array([0x42, 0x43]))     -> 0x0d3abc18...1438
    #[test]
    fn eip191_ethers_published_vectors() {
        assert_eq!(
            to_hex(&eip191_hash(b"Hello World")),
            "a1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2"
        );
        assert_eq!(
            to_hex(&eip191_hash(b"0x4243")),
            "6d91b221f765224b256762dcba32d62209cf78e9bebb0a1b758ca26c76db3af4"
        );
        assert_eq!(
            to_hex(&eip191_hash(&[0x42, 0x43])),
            "0d3abc18ec299cf9b42ba439ac6f7e3e6ec9f5c048943704e30fc2d9c7981438"
        );
    }

    // AC3. The EIP-191 length is the decimal BYTE length (not chars), with no leading zeros.
    #[test]
    fn eip191_length_is_decimal_bytes() {
        let e = "\u{e9}"; // 1 char, 2 bytes
        assert_eq!(
            eip191_hash(e.as_bytes()),
            k256h(&[b"\x19Ethereum Signed Message:\n2".as_slice(), e.as_bytes()].concat())
        );
        let crab = "\u{1f980}"; // 1 char, 4 bytes
        assert_eq!(
            eip191_hash(crab.as_bytes()),
            k256h(
                &[
                    b"\x19Ethereum Signed Message:\n4".as_slice(),
                    crab.as_bytes()
                ]
                .concat()
            )
        );
        let big = vec![b'a'; 1000];
        assert_eq!(
            eip191_hash(&big),
            k256h(&[b"\x19Ethereum Signed Message:\n1000".as_slice(), &big].concat())
        );
        assert_ne!(eip191_hash(&big), eip191_hash(&big[..999]));
    }

    // AC3. typeHash is keccak256 of exactly the spec's type string; the string itself follows
    // EIP-712 encodeType from the member list (no spaces after commas, member order kept).
    #[test]
    fn stepup_type_hash_is_spec_string() {
        let spec = "TmcpStepUp(string account,string sid,bytes32 ctx,string server,string tool,bytes32 args,bytes16 nonce,uint64 exp,string text)";
        assert_eq!(stepup_type_string(), spec);
        let b = body(eth_account());
        // The full digest only matches if the module used this exact typeHash.
        assert_eq!(eip712_digest(&b).unwrap(), hand_digest(&b, 1));
        // A one-character change of the type string would give another digest.
        let mut wrong = hand_encode_data(&b);
        wrong[..32].copy_from_slice(&k256h(spec.replace("uint64", "uint256").as_bytes()));
        assert_ne!(k256h(&wrong), k256h(&hand_encode_data(&b)));
    }

    // AC3. encodeData byte layout for one body: bytes16 left-aligned, uint64 left-padded.
    #[test]
    fn eip712_encode_data_layout() {
        let mut b = body(eth_account());
        b.nonce = core::array::from_fn(|i| i as u8 + 1); // 01..10
        b.exp = 0x0102_0304_0506_0708;
        let e = hand_encode_data(&b);
        assert_eq!(e.len(), 10 * 32);
        let w = |i: usize| &e[i * 32..(i + 1) * 32];
        assert_eq!(w(3), &b.ctx[..]);
        assert_eq!(w(6), &b.args[..]);
        let nonce_word = w(7);
        assert_eq!(&nonce_word[..16], &b.nonce[..]);
        assert_eq!(&nonce_word[16..], &[0u8; 16][..]);
        let exp_word = w(8);
        assert_eq!(&exp_word[..24], &[0u8; 24][..]);
        assert_eq!(&exp_word[24..], &[1, 2, 3, 4, 5, 6, 7, 8][..]);
        assert_eq!(eip712_digest(&b).unwrap(), hand_digest(&b, 1));
        // The opposite alignments must NOT match the module's digest.
        let mut right_aligned = e.clone();
        right_aligned[7 * 32..8 * 32].copy_from_slice(&[[0u8; 16], b.nonce].concat());
        let mut right_padded = e.clone();
        right_padded[8 * 32..9 * 32]
            .copy_from_slice(&[&b.exp.to_be_bytes()[..], &[0u8; 24]].concat());
        assert_ne!(k256h(&right_aligned), k256h(&e));
        assert_ne!(k256h(&right_padded), k256h(&e));
    }

    // AC3. A chain id change changes the digest, and a chain-1 signature is refused on another
    // chain for the same address (cross-chain replay). u64::MAX encodes as a uint256 word.
    #[test]
    fn eip712_chain_id_binds_digest() {
        let b1 = body(eth_account_on("1"));
        let mut b137 = b1.clone();
        b137.account = eth_account_on("137");
        assert_ne!(eip712_digest(&b1).unwrap(), eip712_digest(&b137).unwrap());
        assert_eq!(eip712_digest(&b137).unwrap(), hand_digest(&b137, 137));
        let sig = eth_sign(&eip712_digest(&b1).unwrap());
        assert_eq!(verify_stepup(&b1, "eip712", &sig, NOW, None), Ok(()));
        assert_eq!(
            verify_stepup(&b137, "eip712", &sig, NOW, None),
            Err(Error::BadSignature)
        );
        let mut bmax = b1.clone();
        bmax.account = eth_account_on("18446744073709551615");
        assert_eq!(eip712_digest(&bmax).unwrap(), hand_digest(&bmax, u64::MAX));
        assert_eq!(
            eip712_digest(&body(sol_account())),
            Err(Error::UnsupportedChain)
        );
    }

    // AC3. EOA recovery against the published EIP-712 example signature (key keccak256("cow")),
    // https://github.com/ethereum/EIPs/blob/master/assets/eip-712/Example.js lines 131-153:
    // digest be609aee..., v = 28, r = 4355c47d..., s = 07299936..., address cd2a3d9f...
    #[test]
    fn eoa_published_eip712_signature() {
        let digest: [u8; 32] = crate::canon::from_hex(
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let cow: [u8; 20] = crate::canon::from_hex("cd2a3d9f938e13cd947ec05abc7fe734df8dd826")
            .unwrap()
            .try_into()
            .unwrap();
        // Address derivation from the private key (independent of the vector's signature).
        let sk = K1Key::from_slice(&k256h(b"cow")).unwrap();
        let pt = sk.verifying_key().to_sec1_point(false);
        assert_eq!(k256h(&pt.as_bytes()[1..])[12..], cow[..]);
        let mut sig = crate::canon::from_hex(
            "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562",
        )
        .unwrap();
        sig.push(28);
        assert_eq!(verify_eoa(&cow, &digest, &sig), Ok(()));
        let mut v1 = sig.clone();
        v1[64] = 1;
        assert_eq!(verify_eoa(&cow, &digest, &v1), Ok(()));
        // Flipped parity recovers another key.
        let mut flipped = sig.clone();
        flipped[64] = 27;
        assert_eq!(
            verify_eoa(&cow, &digest, &flipped),
            Err(Error::BadSignature)
        );
        // Its high-s twin is the same ECDSA signature mathematically, but EIP-2 refuses it.
        assert_eq!(
            verify_eoa(&cow, &digest, &high_s_twin(&sig)),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify_eoa(&eth_addr(), &digest, &sig),
            Err(Error::BadSignature)
        );
    }

    // AC3. 65-byte signatures with v outside {0, 1, 27, 28} are refused (v = 29 is not a
    // legacy value; 2/3 would select the x-reduced recovery ids; 35+ is EIP-155 tx style).
    #[test]
    fn eoa_rejects_other_v_values() {
        let b = body(eth_account());
        let sig = eth_sign(&eip712_digest(&b).unwrap());
        for v in [2u8, 3, 26, 29, 30, 35, 36, 37, 38, 255] {
            let mut s = sig.clone();
            s[64] = v;
            assert_eq!(
                verify_stepup(&b, "eip712", &s, NOW, None),
                Err(Error::BadKey),
                "v={v}"
            );
        }
        // Lengths around 65.
        for len in [0, 1, 64, 66, 130] {
            let s = vec![27u8; len];
            assert_eq!(
                verify_stepup(&b, "eip712", &s, NOW, None),
                Err(Error::BadKey),
                "len={len}"
            );
        }
        // r = 0 / s = 0, and s >= n, are unparsable.
        let mut zero_r = sig.clone();
        zero_r[..32].fill(0);
        assert_eq!(
            verify_stepup(&b, "eip712", &zero_r, NOW, None),
            Err(Error::BadKey)
        );
        let mut zero_s = sig.clone();
        zero_s[32..64].fill(0);
        assert_eq!(
            verify_stepup(&b, "eip712", &zero_s, NOW, None),
            Err(Error::BadKey)
        );
        let mut s_ff = sig.clone();
        s_ff[32..64].fill(0xff);
        assert_eq!(
            verify_stepup(&b, "eip712", &s_ff, NOW, None),
            Err(Error::BadKey)
        );
        // High-s through the full step-up path.
        assert_eq!(
            verify_stepup(&b, "eip712", &high_s_twin(&sig), NOW, None),
            Err(Error::BadSignature)
        );
    }

    // AC1. Uppercase / mixed-case hex is accepted (case-insensitive; no EIP-55 checksum check),
    // `0X` is rejected: the eip155 CAIP-10 profile (ChainAgnostic namespaces, eip155/caip10.md)
    // defines the address as `0x` followed by 40 hex digits, and EIP-55 output always uses a
    // lowercase `0x`, so `0X` is not a valid eip155 address.
    #[test]
    fn caip10_hex_case_and_prefix() {
        let up = "eip155:1:0xABCDEF0123456789ABCDEF0123456789ABCDEF01";
        let acc = Account::parse(up).unwrap();
        assert_eq!(acc.as_str(), up.to_ascii_lowercase());
        // A deliberately wrong EIP-55 checksum casing is still accepted.
        assert!(Account::parse("eip155:1:0xaBCDEF0123456789ABCDEF0123456789ABCDEF01").is_ok());
        for bad in [
            "eip155:1:0XABCDEF0123456789ABCDEF0123456789ABCDEF01",
            "eip155:1:0Xabcdef0123456789abcdef0123456789abcdef01",
            "eip155:1:00abcdef0123456789abcdef0123456789abcdef01",
            "eip155:1:0x0xabcdef0123456789abcdef0123456789abcde",
            "eip155:1:0xg bcdef0123456789abcdef0123456789abcdef01",
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef012",
            "eip155:1:0x",
        ] {
            assert_eq!(Account::parse(bad), Err(Error::UnsupportedChain), "{bad}");
        }
    }

    // AC1. Chain id boundaries: 0 and > u64::MAX rejected, 1 and u64::MAX accepted;
    // leading zero, sign, and whitespace rejected.
    #[test]
    fn caip10_chain_id_boundaries() {
        let a = "0x0123456789abcdef0123456789abcdef01234567";
        let ok = |c: &str| Account::parse(&format!("eip155:{c}:{a}"));
        assert!(matches!(ok("1"), Ok(Account::Eip155 { chain_id: 1, .. })));
        assert!(matches!(
            ok("18446744073709551615"),
            Ok(Account::Eip155 {
                chain_id: u64::MAX,
                ..
            })
        ));
        for c in [
            "0",
            "00",
            "01",
            "18446744073709551616",
            "99999999999999999999",
            "-1",
            "+1",
            " 1",
            "1 ",
            "0x1",
            "1_0",
            "",
        ] {
            assert_eq!(ok(c), Err(Error::UnsupportedChain), "{c:?}");
        }
    }

    // AC1. Other grammar edges: case of the namespace, empty parts, trailing newline,
    // percent and dot in the address (CAIP-10 charset, but not eip155/solana).
    #[test]
    fn caip10_grammar_edges() {
        let a = "0x0123456789abcdef0123456789abcdef01234567";
        for s in [
            format!("Eip155:1:{a}"),
            format!("eip155:1:{a}\n"),
            format!(" eip155:1:{a}"),
            format!("eip155:1:{a} "),
            format!(":1:{a}"),
            "eip155:1:".to_string(),
            "::".to_string(),
            ":".to_string(),
            format!("eip155:1:{}%41", &a[..40]),
            format!("eip155:1:{}.1", &a[..40]),
            "Solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:11111111111111111111111111111111".into(),
            format!("solana:{}:{}", "a".repeat(33), sol_b58()),
            format!("bip122:000000000019d6689c085ae165831e93:{a}"),
        ] {
            assert_eq!(Account::parse(&s), Err(Error::UnsupportedChain), "{s:?}");
        }
        // Reference length 32 (CAIP-2 maximum) is fine.
        assert!(Account::parse(&format!("solana:{}:{}", "a".repeat(32), sol_b58())).is_ok());
    }

    // AC1. Solana addresses: 31 and 33 decoded bytes rejected, 32 accepted; base58 alphabet
    // excludes 0 O I l; a leading zero byte (leading '1') round-trips.
    #[test]
    fn caip10_solana_lengths_and_alphabet() {
        let pk = sol_key().verifying_key().to_bytes();
        let enc = |b: &[u8]| format!("solana:abc:{}", bs58::encode(b).into_string());
        assert!(Account::parse(&enc(&pk)).is_ok());
        assert_eq!(
            Account::parse(&enc(&pk[..31])),
            Err(Error::UnsupportedChain)
        );
        assert_eq!(
            Account::parse(&enc(&[5u8; 31])),
            Err(Error::UnsupportedChain)
        );
        let mut p33 = pk.to_vec();
        p33.push(0);
        assert_eq!(Account::parse(&enc(&p33)), Err(Error::UnsupportedChain));
        let mut z33 = vec![0u8];
        z33.extend_from_slice(&pk);
        assert_eq!(Account::parse(&enc(&z33)), Err(Error::UnsupportedChain));
        for c in ['0', 'O', 'I', 'l'] {
            let mut s = sol_b58();
            s.replace_range(0..1, &c.to_string());
            assert_eq!(
                Account::parse(&format!("solana:abc:{s}")),
                Err(Error::UnsupportedChain),
                "{c}"
            );
        }
        let lead0 = (0..=255u8)
            .map(|i| {
                let mut k = [0u8; 32];
                k[1] = i;
                k[2] = 1;
                k
            })
            .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_ok())
            .unwrap();
        let s = enc(&lead0);
        assert!(s.starts_with("solana:abc:1"));
        let Ok(Account::Solana { public_key, .. }) = Account::parse(&s) else {
            panic!("{s}")
        };
        assert_eq!(public_key, lead0);
    }

    // AC4/AC5. A small-order ("weak") Solana key: the identity point (y = 1) parses as a valid
    // point, but the forged signature (R = identity, s = 0) that satisfies the cofactorless
    // equation for it must not verify (verify_strict refuses weak keys).
    #[test]
    fn solana_weak_key_forgery_refused() {
        let mut id = [0u8; 32];
        id[0] = 1;
        let s = format!("solana:abc:{}", bs58::encode(id).into_string());
        let mut forged = [0u8; 64];
        forged[0] = 1;
        match Account::parse(&s) {
            Ok(acc) => {
                let b = body(acc.clone());
                for enc in ["sol-ocm1", "sol-raw"] {
                    assert_eq!(
                        verify_stepup(&b, enc, &forged, NOW, None),
                        Err(Error::BadKey),
                        "{enc}"
                    );
                }
                assert_eq!(
                    verify_delegation_message(&acc, b"m", "solana:ed25519", &forged, None),
                    Err(Error::BadKey)
                );
            }
            Err(e) => assert_eq!(e, Error::UnsupportedChain),
        }
    }

    // AC4. Solana off-chain message v1, byte for byte against the layout of
    // https://docs.anza.xyz/proposals/off-chain-message-signing (v1: signing domain 16 B
    // "ff 73 6f 6c 61 6e 61 20 6f 66 66 63 68 61 69 6e", version 0x01 at 0x10, signer count at
    // 0x11, signers at 0x12, then the UTF-8 content, non-empty, no length prefix) and the
    // fixed vectors of @solana/offchain-messages
    // https://github.com/anza-xyz/kit/blob/main/packages/offchain-messages/src/__tests__/message-v1-codec-test.ts
    // (SIGNER_A, "Hello\nworld", "\u{270c}\u{1f3ff}cool"); kit's vectors use two signers, so the
    // single-signer bytes are that layout with signer count 0x01.
    #[test]
    fn sol_ocm1_kit_vector() {
        let domain: [u8; 16] = [
            0xff, 0x73, 0x6f, 0x6c, 0x61, 0x6e, 0x61, 0x20, 0x6f, 0x66, 0x66, 0x63, 0x68, 0x61,
            0x69, 0x6e,
        ];
        let signer_a: [u8; 32] = [
            0x0c, 0xfe, 0x2c, 0xc9, 0x52, 0x55, 0x0e, 0x94, 0xc7, 0x25, 0x63, 0x9a, 0x4b, 0xd1,
            0x1d, 0x4e, 0xa5, 0xa6, 0x38, 0x36, 0x51, 0xc3, 0x08, 0xb7, 0x18, 0xc3, 0xae, 0xf2,
            0x86, 0xbc, 0xa1, 0xaf,
        ];
        assert_eq!(
            bs58::decode("signerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .into_vec()
                .unwrap(),
            signer_a
        );
        let hello = [
            0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x0a, 0x77, 0x6f, 0x72, 0x6c, 0x64,
        ];
        let mut want = domain.to_vec();
        want.extend_from_slice(&[0x01, 0x01]);
        want.extend_from_slice(&signer_a);
        want.extend_from_slice(&hello);
        let got = sol_ocm1_bytes(&signer_a, "Hello\nworld".as_bytes()).unwrap();
        assert_eq!(got, want);
        assert_eq!(got.len(), 0x12 + 32 + hello.len());
        assert_eq!(got[0x10], 1); // version
        assert_eq!(got[0x11], 1); // signer count
        assert_eq!(&got[0x12..0x32], &signer_a[..]);
        let peace = [
            0xe2, 0x9c, 0x8c, 0xf0, 0x9f, 0x8f, 0xbf, 0x63, 0x6f, 0x6f, 0x6c,
        ];
        let got = sol_ocm1_bytes(&signer_a, "\u{270c}\u{1f3ff}cool".as_bytes()).unwrap();
        assert_eq!(&got[..16], &domain[..]);
        assert_eq!(&got[0x32..], &peace[..]);
        // kit preserves NUL and a leading BOM: they are valid UTF-8 content.
        assert!(sol_ocm1_bytes(&signer_a, "\u{feff}Hi\u{0}there\u{0}".as_bytes()).is_ok());
        // Invalid UTF-8: an encoded surrogate (ED A0 80), an overlong '/', a lone continuation.
        for bad in [
            &[0xed, 0xa0, 0x80][..],
            &[0xc0, 0xaf],
            &[0x80],
            &[b'a', 0xff],
        ] {
            assert_eq!(sol_ocm1_bytes(&signer_a, bad), Err(Error::BadKey));
            assert_eq!(sol_raw_bytes(bad), Err(Error::BadKey));
        }
        assert_eq!(sol_raw_bytes(b""), Err(Error::BadKey));
    }

    // AC4. Full step-up message bytes built by hand from the spec (content = text ‖ "\n" ‖
    // canon_body), signed with the account key, accepted; the same bytes with another signer
    // field in the ocm1 header are refused.
    #[test]
    fn sol_stepup_bytes_from_spec() {
        let b = body(sol_account());
        let pk = sol_key().verifying_key().to_bytes();
        let mut content = b.text().into_bytes();
        content.push(b'\n');
        content.extend_from_slice(&b.canon_body().unwrap());
        let mut ocm1 = b"\xffsolana offchain\x01\x01".to_vec();
        ocm1.extend_from_slice(&pk);
        ocm1.extend_from_slice(&content);
        let mut raw = b"TMCP step-up v1\n".to_vec();
        raw.extend_from_slice(&content);
        assert_eq!(
            verify_stepup(&b, "sol-ocm1", &sol_sig(&ocm1), NOW, None),
            Ok(())
        );
        assert_eq!(
            verify_stepup(&b, "sol-raw", &sol_sig(&raw), NOW, None),
            Ok(())
        );
        // Signing the content alone (no prefix) is not accepted by either encoding.
        let bare = sol_sig(&content);
        assert!(verify_stepup(&b, "sol-ocm1", &bare, NOW, None).is_err());
        assert!(verify_stepup(&b, "sol-raw", &bare, NOW, None).is_err());
        // ocm1 with a different signer in the header.
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let wrong = sol_ocm1_bytes(&other, &content).unwrap();
        assert!(verify_stepup(&b, "sol-ocm1", &sol_sig(&wrong), NOW, None).is_err());
        // Signature lengths around 64.
        let good = sol_sig(&raw);
        for len in [0, 63, 65] {
            let mut s = good.clone();
            s.resize(len, 0);
            assert_eq!(
                verify_stepup(&b, "sol-raw", &s, NOW, None),
                Err(Error::BadKey),
                "{len}"
            );
        }
    }

    // AC2. text() is exactly the spec format; `arguments` = first 16 hex of SHA-256("{}").
    #[test]
    fn text_exact_for_empty_object() {
        let b = StepUp::new(
            eth_account(),
            "s",
            [0; 32],
            "00112233445566778899aabbccddeeff",
            "t",
            &json!({}),
            [0; 16],
            0,
        )
        .unwrap();
        assert_eq!(
            to_hex(&b.args),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert_eq!(
            b.text(),
            "TMCP step-up: allow tool \"t\" on server 00112233445566778899aabbccddeeff, arguments 44136fa355b3678a, until 1970-01-01T00:00:00Z"
        );
    }

    // RC AC2 (test writer): the whole server id is shown, every quote, backslash, bidi,
    // zero-width and control character escaped, nothing cut (also past 8 and 32 chars); two
    // ids with a common 8-char prefix give different texts (the grinding the cut allowed).
    #[test]
    fn text_shows_the_whole_escaped_server_id() {
        let mut b = body(eth_account());
        b.server = "00112233\"\\\u{202E}\u{200B}\u{7}\n\u{7F}tail-after-eight".into();
        let t = b.text();
        assert!(
            t.contains(
                "on server 00112233\\u{22}\\u{5C}\\u{202E}\\u{200B}\\u{7}\\u{A}\\u{7F}tail-after-eight, arguments "
            ),
            "{t}"
        );
        // no raw quote/backslash/control/bidi char from the server id reaches the text
        let shown = &t[t.find("on server ").unwrap()..t.find(", arguments").unwrap()];
        assert!(shown.chars().all(|c| matches!(c, ' '..='~') && c != '"'));
        // longer than a 32-hex id: not cut
        b.server = "a".repeat(200);
        assert!(b
            .text()
            .contains(&format!("on server {},", "a".repeat(200))));
        // exactly 8 and 9 characters
        b.server = "01234567".into();
        assert!(b.text().contains("on server 01234567,"));
        b.server = "012345678".into();
        assert!(b.text().contains("on server 012345678,"));
        // a common 8-char prefix no longer gives the same text, nor the same digest
        let mut c = b.clone();
        b.server = "00112233445566778899aabbccddeeff".into();
        c.server = "00112233ffffffffffffffffffffffff".into();
        assert_ne!(b.text(), c.text());
        assert_ne!(eip712_digest(&b).unwrap(), eip712_digest(&c).unwrap());
        // the signed `server` field keeps the raw value (only the display is escaped)
        b.server = "a\"b\u{202E}".into();
        assert!(b.text().contains("on server a\\u{22}b\\u{202E},"));
        let canon = String::from_utf8_lossy(&b.canon_body().unwrap()).into_owned();
        assert!(canon.contains("\"server\":\"a\\\"b\u{202E}\""), "{canon}");
    }

    // AC2. Unicode / emoji in tool and server: no panic, tool kept verbatim, the whole server
    // id shown (every character escaped, never cut); empty tool and server too.
    #[test]
    fn text_unicode_tool_and_server() {
        let mut b = body(eth_account());
        b.tool = "\u{1f980}\u{200d}\u{1f525} r\u{e9}sum\u{e9} \u{202e}gnp.exe".into();
        b.server = "\u{1f980}".repeat(10);
        let t = b.text();
        assert!(t.contains(
            "allow tool \"\\u{1F980}\\u{200D}\\u{1F525} r\\u{E9}sum\\u{E9} \\u{202E}gnp.exe\""
        ));
        assert!(t.contains(&format!("on server {},", "\\u{1F980}".repeat(10))));
        // Combining sequences are escaped per char.
        b.server = "e\u{301}".repeat(5);
        assert!(b
            .text()
            .contains(&format!("on server {},", "e\\u{301}".repeat(5))));
        b.server = "1234567\u{1f980}9".into(); // a 4-byte char inside the id
        assert!(b.text().contains("on server 1234567\\u{1F980}9,"));
        b.tool = String::new();
        b.server = String::new();
        assert!(b
            .text()
            .starts_with("TMCP step-up: allow tool \"\" on server , arguments "));
        // The full digest and the Solana bytes are computable for such a body.
        assert_eq!(eip712_digest(&b).unwrap(), hand_digest(&b, 1));
        b.tool = "\u{1f980}".into();
        let sig = eth_sign(&eip712_digest(&b).unwrap());
        assert_eq!(verify_stepup(&b, "eip712", &sig, NOW, None), Ok(()));
        let mut s = body(sol_account());
        s.tool = "\u{1f980}\u{0}".into();
        s.server = "\u{1f980}".repeat(9);
        let (_, sig) = good_sigs(&s).remove(0);
        assert_eq!(verify_stepup(&s, "sol-ocm1", &sig, NOW, None), Ok(()));
    }

    // AC2. args = SHA-256(canon(arguments)): `{}`, `null`, `[]`, `""`, `0` are distinct;
    // key order does not matter; nested float rejected.
    #[test]
    fn stepup_args_distinct_shapes() {
        let mk = |v: Value| {
            StepUp::new(eth_account(), "s", [0; 32], "srv", "t", &v, [0; 16], 1)
                .unwrap()
                .args
        };
        let empty_obj = mk(json!({}));
        let null = mk(Value::Null);
        assert_eq!(empty_obj, sha256(b"{}"));
        assert_eq!(null, sha256(b"null"));
        let all = [
            empty_obj,
            null,
            mk(json!([])),
            mk(json!("")),
            mk(json!(0)),
            mk(json!({"": null})),
        ];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                assert_ne!(all[i], all[j], "{i} vs {j}");
            }
        }
        assert_eq!(mk(json!({"a": 1, "b": 2})), mk(json!({"b": 2, "a": 1})));
        assert_eq!(
            StepUp::new(
                eth_account(),
                "s",
                [0; 32],
                "srv",
                "t",
                &json!({"a": [1, {"b": 0.5}]}),
                [0; 16],
                1
            ),
            Err(Error::Float)
        );
    }

    // AC2. The canon body carries exactly the spec members with the right values and forms.
    #[test]
    fn canon_body_members_exact() {
        let b = body(sol_account());
        let v: Value = serde_json::from_slice(&b.canon_body().unwrap()).unwrap();
        let o = v.as_object().unwrap();
        let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "account", "args", "chain", "ctx", "exp", "nonce", "server", "sid", "t", "text",
                "tool"
            ]
        );
        assert_eq!(o["t"], "tmcp1/stepup");
        assert_eq!(o["account"], b.account.as_str());
        assert_eq!(o["chain"], "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
        assert_eq!(o["ctx"], to_hex(&[1; 32]));
        assert_eq!(o["args"], to_hex(&b.args));
        assert_eq!(o["nonce"].as_str().unwrap().len(), 32);
        assert_eq!(o["exp"], NOW + 100);
        assert_eq!(o["text"], b.text());
    }

    // AC5. Order: namespace fit is checked before the time window; window edges at the
    // extremes of u64 do not overflow.
    #[test]
    fn verify_stepup_order_and_u64_edges() {
        let mut e = body(eth_account());
        e.exp = 0; // expired
        assert_eq!(
            verify_stepup(&e, "sol-raw", b"", NOW, None),
            Err(Error::UnsupportedChain)
        );
        e.exp = u64::MAX; // too far
        assert_eq!(
            verify_stepup(&e, "sol-ocm1", b"", NOW, None),
            Err(Error::UnsupportedChain)
        );
        for enc in [
            "", "EIP712", " eip712", "eip712 ", "eip-712", "sol_raw", "eip191",
        ] {
            assert_eq!(
                verify_stepup(&body(eth_account()), enc, b"", NOW, None),
                Err(Error::UnsupportedChain),
                "{enc:?}"
            );
        }
        let mut b = body(eth_account());
        for (now, exp, want) in [
            (u64::MAX, u64::MAX, Err(Error::Expired)),
            (u64::MAX - 1, u64::MAX, Ok(())),
            (u64::MAX - 300, u64::MAX, Ok(())),
            (u64::MAX - 301, u64::MAX, Err(Error::StaleTimestamp)),
            (0, 0, Err(Error::Expired)),
            (0, 300, Ok(())),
            (0, 301, Err(Error::StaleTimestamp)),
        ] {
            b.exp = exp;
            let sig = eth_sign(&eip712_digest(&b).unwrap());
            assert_eq!(
                verify_stepup(&b, "eip712", &sig, now, None),
                want,
                "{now} {exp}"
            );
        }
        // The time check also gates eip1271: the verifier is not consulted.
        let r = Recorder::new(Some(true));
        b.exp = NOW;
        assert_eq!(
            verify_stepup(&b, "eip1271", b"s", NOW, Some(&r)),
            Err(Error::Expired)
        );
        assert!(r.calls.borrow().is_empty());
    }

    // AC5. eip1271 passes (chain id, address, EIP-712 hash, sig) to the verifier unchanged and
    // accepts only Ok(true); a verifier error is a failure; a Solana account never reaches it.
    #[test]
    fn eip1271_inputs_and_errors() {
        let b = body(eth_account_on("137"));
        let r = Recorder::new(Some(true));
        assert_eq!(
            verify_stepup(&b, "eip1271", b"\x00sig", NOW, Some(&r)),
            Ok(())
        );
        let calls = r.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, 137);
        assert_eq!(calls[0].1, eth_addr());
        assert_eq!(calls[0].2, eip712_digest(&b).unwrap());
        assert_eq!(calls[0].3, b"\x00sig");
        drop(calls);
        let r = Recorder::new(None);
        assert_eq!(
            verify_stepup(&b, "eip1271", b"s", NOW, Some(&r)),
            Err(Error::BadKey)
        );
        let r = Recorder::new(Some(false));
        assert_eq!(
            verify_stepup(&b, "eip1271", b"", NOW, Some(&r)),
            Err(Error::BadSignature)
        );
        let r = Recorder::new(Some(true));
        let s = body(sol_account());
        assert_eq!(
            verify_stepup(&s, "eip1271", b"s", NOW, Some(&r)),
            Err(Error::UnsupportedChain)
        );
        // Delegation over eip1271 hands the EIP-191 hash of the message to the verifier.
        let m = b"example.com wants you to sign in";
        assert_eq!(
            verify_delegation_message(&eth_account(), m, "eip1271", b"s", Some(&r)),
            Ok(())
        );
        assert_eq!(r.calls.borrow()[0].2, eip191_hash(m));
        assert_eq!(
            verify_delegation_message(&s.account, m, "eip1271", b"s", Some(&r)),
            Err(Error::UnsupportedChain)
        );
        assert_eq!(r.calls.borrow().len(), 1);
    }

    // AC3. A step-up EIP-712 signature is not a valid EIP-191 delegation signature and back.
    #[test]
    fn eip712_and_eip191_do_not_cross() {
        let b = body(eth_account());
        let d = eip712_digest(&b).unwrap();
        let s712 = eth_sign(&d);
        assert!(verify_delegation_message(&b.account, &d, "eip191", &s712, None).is_err());
        let text = b.text();
        let s191 = eth_sign(&eip191_hash(text.as_bytes()));
        assert_eq!(
            verify_stepup(&b, "eip712", &s191, NOW, None),
            Err(Error::BadSignature)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        // AC1. Account::parse never panics; on success the id is kept and chain() is the
        // CAIP-2 prefix.
        #[test]
        fn prop_parse_never_panics(s in any::<String>()) {
            if let Ok(a) = Account::parse(&s) {
                prop_assert_eq!(a.as_str(), s.as_str());
                prop_assert!(s.starts_with(a.chain()));
            }
        }

        #[test]
        fn prop_parse_shaped_never_panics(
            s in "(eip155|solana|cosmos|EIP155|)(:|::)?[0-9A-Za-z_-]{0,34}:(0x|0X)?[0-9a-fA-FOIl%.-]{0,46}"
        ) {
            if let Ok(a) = Account::parse(&s) {
                prop_assert_eq!(a.as_str(), s.as_str());
                prop_assert_eq!(a.chain().matches(':').count(), 1);
            }
        }

        // AC1. eip155 round trip for any address and any chain id 1..=u64::MAX, either case.
        #[test]
        fn prop_eip155_roundtrip(addr in any::<[u8; 20]>(), chain in 1u64.., upper in any::<bool>()) {
            let hex = if upper { to_hex(&addr).to_uppercase() } else { to_hex(&addr) };
            let a = Account::parse(&format!("eip155:{chain}:0x{hex}")).unwrap();
            prop_assert_eq!(a, Account::Eip155 {
                raw: format!("eip155:{chain}:0x{}", to_hex(&addr)),
                chain_id: chain,
                address: addr,
            });
        }

        // AC1. A 32-byte Solana key parses iff it is a valid Ed25519 point encoding.
        #[test]
        fn prop_solana_key_iff_point(k in any::<[u8; 32]>()) {
            let s = format!("solana:abc:{}", bs58::encode(k).into_string());
            let point = ed25519_dalek::VerifyingKey::from_bytes(&k).is_ok_and(|v| !v.is_weak());
            prop_assert_eq!(Account::parse(&s).is_ok(), point);
        }

        // AC5. verify_stepup never panics on random enc / sig / now / exp, and never accepts a
        // random signature for eip712, sol-ocm1 or sol-raw.
        #[test]
        fn prop_verify_stepup_never_panics(
            enc in prop_oneof![
                Just("eip712".to_string()), Just("eip1271".to_string()),
                Just("sol-ocm1".to_string()), Just("sol-raw".to_string()), any::<String>()
            ],
            sig in proptest::collection::vec(any::<u8>(), 0..130),
            now in any::<u64>(),
            exp in prop_oneof![any::<u64>(), Just(NOW + 1)],
            sol in any::<bool>(),
            tool in any::<String>(),
            server in any::<String>(),
        ) {
            let mut b = body(if sol { sol_account() } else { eth_account() });
            b.exp = exp;
            b.tool = tool;
            b.server = server;
            let _ = b.text();
            let r = verify_stepup(&b, &enc, &sig, now, None);
            let r2 = verify_stepup(&b, &enc, &sig, NOW, Some(&Mock(false)));
            prop_assert!(r.is_err());
            prop_assert!(r2.is_err());
        }

        // AC3. Random 65-byte signatures never panic verify_eoa; none verifies for our address.
        #[test]
        fn prop_verify_eoa_never_panics(
            mut sig in proptest::collection::vec(any::<u8>(), 65),
            v in prop_oneof![Just(0u8), Just(1), Just(27), Just(28), any::<u8>()],
            d in any::<[u8; 32]>(),
        ) {
            sig[64] = v;
            prop_assert!(verify_eoa(&eth_addr(), &d, &sig).is_err());
        }
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use crate::crypto::SigningKey;
    use serde_json::json;

    fn eth(addr: &str) -> Account {
        Account::parse(&format!("eip155:1:{addr}")).unwrap()
    }
    fn step(account: Account, tool: &str) -> StepUp {
        StepUp::new(account, "s", [0; 32], "srv", tool, &json!({}), [0; 16], 10).unwrap()
    }

    #[test]
    fn text_escapes_spoofing_chars() {
        let b = step(
            eth("0xabcdef0123456789abcdef0123456789abcdef01"),
            "a\u{202E}b\u{200D}c\nd\"e\\f",
        );
        assert!(b
            .text()
            .contains(r#"tool "a\u{202E}b\u{200D}c\u{A}d\u{22}e\u{5C}f" on"#));
        assert!(step(
            eth("0xabcdef0123456789abcdef0123456789abcdef01"),
            "read_file 1"
        )
        .text()
        .contains("tool \"read_file 1\" on"));
        // The signed field stays raw.
        assert!(String::from_utf8(b.canon_body().unwrap())
            .unwrap()
            .contains("\"tool\":\"a\u{202e}b"));
        let mut c = b.clone();
        c.server = "\u{202E}x".into();
        assert!(c.text().contains("server \\u{202E}x,"));
    }

    #[test]
    fn weak_solana_keys_refused_at_parse() {
        let mut id = [0u8; 32];
        id[0] = 1; // identity point
                   // y = 0 gives a point of order 4; the order-8 point has y = 0x7a03ac92...c05 (bytes below).
        let order4 = [0u8; 32];
        let order8 = crate::canon::from_hex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        )
        .unwrap();
        for k in [id.to_vec(), order4.to_vec(), order8] {
            let k: [u8; 32] = k.try_into().unwrap();
            assert!(ed25519_dalek::VerifyingKey::from_bytes(&k)
                .unwrap()
                .is_weak());
            assert_eq!(
                Account::parse(&format!("solana:abc:{}", bs58::encode(k).into_string())),
                Err(Error::UnsupportedChain)
            );
        }
        let ok = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        assert!(Account::parse(&format!("solana:abc:{}", bs58::encode(ok).into_string())).is_ok());
    }

    #[test]
    fn eip155_case_insensitive_canonical() {
        let lo = eth("0xabcdef0123456789abcdef0123456789abcdef01");
        let up = eth("0xABCDEF0123456789ABCDEF0123456789ABCDEF01");
        assert_eq!(lo, up);
        assert_eq!(
            up.as_str(),
            "eip155:1:0xabcdef0123456789abcdef0123456789abcdef01"
        );
        assert_eq!(
            step(lo, "t").canon_body().unwrap(),
            step(up, "t").canon_body().unwrap()
        );
    }
}

/// D7b: EIP-55 and the CAIP-122 delegation message (spec-pq section 5.2).
#[cfg(test)]
mod deleg_message_tests {
    use super::*;

    const SERVER: &str = "abababababababababababababababab";
    const NC: &str = "00112233445566778899aabbccddeeff";
    const RES: &str = "d06c3f14d99b4eedc83cde89da84147586565693111a96218e144d8a95df74f1";
    /// Same for the scope `["echo"]`.
    const RES_ECHO: &str = "5f13ba8e393ce121a4fb93b00c170fed4ac0e2e6c6bb9cb74f53b3fa8ebfe869";

    fn token(scope: &[&str]) -> DelegationToken {
        DelegationToken {
            from: "u".into(),
            to: "a".into(),
            scope: scope.iter().map(|s| (*s).into()).collect(),
            exp: 1_700_003_600,
            sig: String::new(),
        }
    }

    fn unhex(s: &str) -> [u8; 20] {
        let mut a = [0u8; 20];
        for (o, p) in a.iter_mut().zip(s.as_bytes().chunks(2)) {
            *o = (hex_nibble(p[0]).unwrap() << 4) | hex_nibble(p[1]).unwrap();
        }
        a
    }

    /// The vectors of https://eips.ethereum.org/EIPS/eip-55.
    #[test]
    fn eip55_vectors() {
        for v in [
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(eip55(&unhex(&v[2..].to_ascii_lowercase())), v);
        }
    }

    /// Exact ERC-4361 text for fixed values (written out, not built with the function).
    #[test]
    fn erc4361_golden_message() {
        let a = Account::parse("eip155:1:0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        let m =
            delegation_message(&a, SERVER, NC, &token(&["echo", "vault"]), 1_700_000_000).unwrap();
        let want = format!(
            "{SERVER} wants you to sign in with your Ethereum account:\n\
             0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n\
             \n\
             Delegate TMCP tools to agent a: echo, vault\n\
             \n\
             URI: tmcp://{SERVER}\n\
             Version: 1\n\
             Chain ID: 1\n\
             Nonce: {NC}\n\
             Issued At: 2023-11-14T22:13:20Z\n\
             Expiration Time: 2023-11-14T23:13:20Z\n\
             Resources:\n\
             - urn:tmcp:deleg:{RES}"
        );
        assert_eq!(m, want);
    }

    /// Solana text: the same layout, "Solana account", base58 address, CAIP-2 reference as chain id.
    #[test]
    fn solana_message_layout() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let b58 = bs58::encode(k.verifying_key().to_bytes()).into_string();
        let a = Account::parse(&format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{b58}")).unwrap();
        let m = delegation_message(&a, SERVER, NC, &token(&["echo"]), 1_700_000_000).unwrap();
        let want = format!(
            "{SERVER} wants you to sign in with your Solana account:\n{b58}\n\n\
             Delegate TMCP tools to agent a: echo\n\n\
             URI: tmcp://{SERVER}\nVersion: 1\nChain ID: 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp\n\
             Nonce: {NC}\nIssued At: 2023-11-14T22:13:20Z\n\
             Expiration Time: 2023-11-14T23:13:20Z\nResources:\n- urn:tmcp:deleg:{RES_ECHO}"
        );
        assert_eq!(m, want);
    }

    /// A line break, a bidi override, a quote or a backslash in a scope name or the agent id is
    /// refused (the statement is not escaped, ERC-4361 grammar).
    #[test]
    fn scope_and_agent_with_special_characters_are_refused() {
        let a = Account::parse("eip155:1:0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        for bad in ["a\nb", "c\u{202e}d", "e\"f", "g\\", "x\r\ny"] {
            let t = token(&[bad]);
            assert_eq!(
                delegation_message(&a, SERVER, NC, &t, 1_700_000_000),
                Err(Error::BadKey)
            );
            let mut t = token(&["echo"]);
            t.to = bad.into();
            assert_eq!(
                delegation_message(&a, SERVER, NC, &t, 1_700_000_000),
                Err(Error::BadKey)
            );
        }
    }

    /// Every input the verifier checks changes the bytes.
    #[test]
    fn each_input_changes_the_message() {
        let a = Account::parse("eip155:1:0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        let b = Account::parse("eip155:10:0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap();
        let t = token(&["echo"]);
        let base = delegation_message(&a, SERVER, NC, &t, 5).unwrap();
        let mut t2 = t.clone();
        t2.scope.push("shell".into());
        let mut t3 = t.clone();
        t3.exp += 1;
        for m in [
            delegation_message(&b, SERVER, NC, &t, 5).unwrap(),
            delegation_message(&a, "cd", NC, &t, 5).unwrap(),
            delegation_message(&a, SERVER, "ff", &t, 5).unwrap(),
            delegation_message(&a, SERVER, NC, &t2, 5).unwrap(),
            delegation_message(&a, SERVER, NC, &t3, 5).unwrap(),
            delegation_message(&a, SERVER, NC, &t, 6).unwrap(),
        ] {
            assert_ne!(m, base);
        }
    }
}

/// D7b test-writer: ERC-4361 ABNF conformance and edge cases of the delegation message.
#[cfg(test)]
mod deleg_message_edge_tests {
    use super::*;
    use crate::crypto::{sign, SigningKey};
    use k256::ecdsa::SigningKey as K1Key;
    use proptest::prelude::*;

    const SERVER: &str = "abababababababababababababababab";
    const NC: &str = "00112233445566778899aabbccddeeff";
    /// 9999-12-31T23:59:59Z, the last second RFC 3339 `date-fullyear = 4DIGIT` can write.
    const LAST_4DIGIT: u64 = 253_402_300_799;

    struct Yes;
    impl ContractVerifier for Yes {
        fn is_valid_signature(&self, _: u64, _: [u8; 20], _: [u8; 32], _: &[u8]) -> Result<bool> {
            Ok(true)
        }
    }

    fn token(to: &str, scope: &[&str], exp: u64) -> DelegationToken {
        DelegationToken {
            from: "u".into(),
            to: to.into(),
            scope: scope.iter().map(|s| (*s).into()).collect(),
            exp,
            sig: String::new(),
        }
    }

    fn eth_key() -> K1Key {
        K1Key::from_slice(&[0x42; 32]).unwrap()
    }
    fn eth_account() -> Account {
        let pt = eth_key().verifying_key().to_sec1_point(false);
        let a: [u8; 20] = keccak(&[&pt.as_bytes()[1..]])[12..].try_into().unwrap();
        Account::parse(&format!("eip155:1:0x{}", to_hex(&a))).unwrap()
    }
    fn eth_sig(msg: &[u8]) -> Vec<u8> {
        let (s, r) = eth_key().sign_prehash_recoverable(&eip191_hash(msg));
        let mut v = s.to_bytes().to_vec();
        v.push(27 + r.to_byte());
        v
    }
    fn sol_key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }
    fn sol_account() -> Account {
        let b58 = bs58::encode(sol_key().verifying_key().to_bytes()).into_string();
        Account::parse(&format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{b58}")).unwrap()
    }

    fn unreserved(c: char) -> bool {
        c.is_ascii_alphanumeric() || "-._~".contains(c)
    }
    fn reserved(c: char) -> bool {
        ":/?#[]@!$&'()*+,;=".contains(c)
    }
    fn digits(s: &str, n: usize) -> Option<u32> {
        (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().unwrap())
    }
    /// RFC 3339 `date-time` (section 5.6), offsets `Z` or `+hh:mm` / `-hh:mm`.
    fn rfc3339(s: &str) -> bool {
        let Some((date, time)) = s.split_once('T') else {
            return false;
        };
        let d: Vec<&str> = date.split('-').collect();
        let ok_date = d.len() == 3
            && digits(d[0], 4).is_some()
            && digits(d[1], 2).is_some_and(|m| (1..=12).contains(&m))
            && digits(d[2], 2).is_some_and(|x| (1..=31).contains(&x));
        let (clock, off) = if let Some(c) = time.strip_suffix('Z') {
            (c, "")
        } else if time.len() > 6 && time.is_ascii() {
            time.split_at(time.len() - 6)
        } else {
            return false;
        };
        let ok_off = off.is_empty()
            || (off.starts_with(['+', '-'])
                && digits(&off[1..3], 2).is_some_and(|h| h <= 23)
                && &off[3..4] == ":"
                && digits(&off[4..6], 2).is_some_and(|m| m <= 59));
        let clock = clock.split_once('.').map_or(clock, |(c, frac)| {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                "bad"
            } else {
                c
            }
        });
        let t: Vec<&str> = clock.split(':').collect();
        let ok_time = t.len() == 3
            && digits(t[0], 2).is_some_and(|h| h <= 23)
            && digits(t[1], 2).is_some_and(|m| m <= 59)
            && digits(t[2], 2).is_some_and(|x| x <= 60);
        ok_date && ok_off && ok_time
    }
    /// RFC 3986 `URI` at the level ERC-4361 needs: a scheme, `:`, then only URI characters.
    fn uri(s: &str) -> bool {
        let Some((scheme, rest)) = s.split_once(':') else {
            return false;
        };
        let mut sc = scheme.chars();
        sc.next().is_some_and(|c| c.is_ascii_alphabetic())
            && sc.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
            && !rest.is_empty()
            && rest
                .chars()
                .all(|c| unreserved(c) || reserved(c) || c == '%')
    }

    /// Every line of the ERC-4361 ABNF (https://eips.ethereum.org/EIPS/eip-4361) our message
    /// uses; returns the violations (empty = conforms).
    fn erc4361_violations(m: &str) -> Vec<String> {
        let mut v = Vec::new();
        let mut bad = |what: &str, line: &str| v.push(format!("{what}: {line:?}"));
        let l: Vec<&str> = m.split('\n').collect();
        if l.len() != 13 {
            bad("13 lines", m);
            return v;
        }
        match l[0].strip_suffix(" wants you to sign in with your Ethereum account:") {
            Some(d)
                if !d.is_empty()
                    && d.chars()
                        .all(|c| unreserved(c) || "!$&'()*+,;=:@%".contains(c)) => {}
            _ => bad("domain line", l[0]),
        }
        let addr_ok = l[1].len() == 42
            && l[1].starts_with("0x")
            && l[1][2..].bytes().all(|b| b.is_ascii_hexdigit());
        let mut raw = [0u8; 20];
        if addr_ok {
            for (o, p) in raw.iter_mut().zip(l[1].as_bytes()[2..].chunks(2)) {
                *o = (hex_nibble(p[0]).unwrap() << 4) | hex_nibble(p[1]).unwrap();
            }
        }
        if !addr_ok || eip55(&raw) != l[1] {
            bad("address (EIP-55)", l[1]);
        }
        if !l[2].is_empty() {
            bad("blank after address", l[2]);
        }
        if !l[3]
            .chars()
            .all(|c| unreserved(c) || reserved(c) || c == ' ')
        {
            bad("statement (reserved / unreserved / SP)", l[3]);
        }
        if !l[4].is_empty() {
            bad("blank after statement", l[4]);
        }
        if !l[5].strip_prefix("URI: ").is_some_and(uri) {
            bad("URI", l[5]);
        }
        if l[6] != "Version: 1" {
            bad("Version", l[6]);
        }
        if !l[7]
            .strip_prefix("Chain ID: ")
            .is_some_and(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
        {
            bad("Chain ID (1*DIGIT)", l[7]);
        }
        if !l[8]
            .strip_prefix("Nonce: ")
            .is_some_and(|n| n.len() >= 8 && n.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            bad("Nonce (8*ALPHA/DIGIT)", l[8]);
        }
        if !l[9].strip_prefix("Issued At: ").is_some_and(rfc3339) {
            bad("Issued At (RFC 3339)", l[9]);
        }
        if !l[10].strip_prefix("Expiration Time: ").is_some_and(rfc3339) {
            bad("Expiration Time (RFC 3339)", l[10]);
        }
        if l[11] != "Resources:" {
            bad("Resources:", l[11]);
        }
        if !l[12].strip_prefix("- ").is_some_and(uri) {
            bad("resource (\"- \" URI)", l[12]);
        }
        v
    }

    /// The checker itself: each single-line mutation of a conforming message is caught.
    #[test]
    fn conformance_checker_rejects_known_bad_lines() {
        let a = eth_account();
        let good =
            delegation_message(&a, SERVER, NC, &token("a", &["echo"], 2_000), 1_000).unwrap();
        assert_eq!(erc4361_violations(&good), Vec::<String>::new(), "{good}");
        let addr = good.split('\n').nth(1).unwrap().to_string();
        let mutations = [
            (addr.clone(), addr.to_ascii_lowercase()),
            ("Version: 1".into(), "Version: 2".into()),
            ("Chain ID: 1".into(), "Chain ID: 0x1".into()),
            (format!("Nonce: {NC}"), "Nonce: abc1234".into()),
            ("1970-01-01T00:16:40Z".into(), "1970-1-01T00:16:40Z".into()),
            ("1970-01-01T00:33:20Z".into(), "1970-01-01 00:33:20Z".into()),
            ("- urn".into(), "-urn".into()),
            ("Resources:".into(), "Resources: ".into()),
            ("agent a".into(), "agent \\a".into()),
        ];
        for (from, to) in mutations {
            assert!(good.contains(from.as_str()), "{from}");
            assert!(
                !erc4361_violations(&good.replacen(from.as_str(), &to, 1)).is_empty(),
                "{to}"
            );
        }
    }

    /// AC1 / ERC-4361: typical values conform line by line (EIP-55 address, `Version: 1`,
    /// decimal chain id, 32-hex nonce, RFC 3339 times, `Resources:` list).
    #[test]
    fn erc4361_abnf_conformance_for_typical_values() {
        for chain in ["1", "10", "137", "18446744073709551615"] {
            let a = Account::parse(&format!(
                "eip155:{chain}:0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359"
            ))
            .unwrap();
            for (iat, exp) in [
                (0, 1),
                (1_700_000_000, 1_700_003_600),
                (LAST_4DIGIT - 1, LAST_4DIGIT),
            ] {
                let agent = "ab".repeat(16);
                let t = token(&agent, &["echo", "fs.read", "vault_get", "a-b~c"], exp);
                let m = delegation_message(&a, SERVER, NC, &t, iat).unwrap();
                assert_eq!(erc4361_violations(&m), Vec::<String>::new(), "{m}");
                assert!(m.contains(&format!("\nChain ID: {chain}\n")));
            }
        }
        // the epoch, leap-day and century boundaries print as RFC 3339
        let a = eth_account();
        for (t, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (4_107_542_399, "2100-02-28T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (LAST_4DIGIT, "9999-12-31T23:59:59Z"),
        ] {
            let m = delegation_message(&a, SERVER, NC, &token("a", &[], t), t).unwrap();
            assert!(
                m.contains(&format!("Issued At: {want}\nExpiration Time: {want}\n")),
                "{m}"
            );
        }
    }

    /// ERC-4361 `date-time` is RFC 3339, whose `date-fullyear` is exactly 4 digits: a time
    /// from year 10000 on is refused, 9999-12-31T23:59:59Z is the last accepted one.
    #[test]
    fn times_from_year_10000_are_refused() {
        let a = eth_account();
        let t = token("a", &["echo"], LAST_4DIGIT);
        let ok = delegation_message(&a, SERVER, NC, &t, LAST_4DIGIT).unwrap();
        assert_eq!(erc4361_violations(&ok), Vec::<String>::new());
        for (iat, exp) in [
            (1, LAST_4DIGIT + 1),
            (LAST_4DIGIT + 1, 2),
            (u64::MAX, 2),
            (1, u64::MAX),
        ] {
            let t = token("a", &["echo"], exp);
            assert_eq!(
                delegation_message(&a, SERVER, NC, &t, iat),
                Err(Error::BadKey)
            );
        }
    }

    /// No overflow or panic with the largest chain id, and at both ends of the time range.
    #[test]
    fn extreme_times_do_not_panic_and_keep_13_lines() {
        let a = Account::parse(
            "eip155:18446744073709551615:0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359",
        )
        .unwrap();
        for (iat, exp) in [(0, 0), (LAST_4DIGIT, LAST_4DIGIT), (0, LAST_4DIGIT)] {
            let t = token("a", &["echo"], exp);
            let m = delegation_message(&a, SERVER, NC, &t, iat).unwrap();
            assert_eq!(m.split('\n').count(), 13);
            assert_eq!(m, delegation_message(&a, SERVER, NC, &t, iat).unwrap());
        }
    }

    /// ERC-4361 `statement = *( reserved / unreserved / " " )`: names outside it (the `,`
    /// separator and the empty name included) are refused; the allowed set passes the strict check.
    #[test]
    fn statement_conforms_to_erc4361_abnf_or_is_refused() {
        let a = eth_account();
        let msg = |name: &str, agent: &str| {
            delegation_message(&a, SERVER, NC, &token(agent, &[name], 2), 1)
        };
        for name in [
            "a\nb",
            "c\u{202e}d",
            "e\"f",
            "g<h>",
            "100%",
            "x|y",
            "{z}",
            "a,b",
            "a b",
            "\\",
            "^",
            "`",
            "\u{e9}",
            "",
            "a\r",
            "\0",
        ] {
            assert_eq!(msg(name, "a"), Err(Error::BadKey), "{name:?}");
            assert_eq!(msg("ok", name), Err(Error::BadKey), "agent {name:?}");
        }
        let all = "AZaz09-._~:/?#[]@!$&'()*+;=";
        let m = msg(all, all).unwrap();
        assert_eq!(erc4361_violations(&m), Vec::<String>::new(), "{m}");
        assert_eq!(m.split('\n').count(), 13);
    }

    /// A scope list with an empty name, and the empty list: no panic, 13 lines, deterministic;
    /// the statement looks the same, the resource hash still separates them.
    #[test]
    fn empty_scope_name_and_empty_scope_list() {
        let a = eth_account();
        let msg = |s: &[&str]| delegation_message(&a, SERVER, NC, &token("a", s, 2), 1);
        // an empty name is refused; the empty list is a valid, deterministic message
        assert_eq!(msg(&[""]), Err(Error::BadKey));
        assert_eq!(msg(&["", ""]), Err(Error::BadKey));
        assert_eq!(msg(&["echo", ""]), Err(Error::BadKey));
        let none = msg(&[]).unwrap();
        assert_eq!(none.split('\n').count(), 13);
        assert_eq!(erc4361_violations(&none), Vec::<String>::new(), "{none}");
        assert!(none.contains("\nDelegate TMCP tools to agent a: \n"));
        assert_eq!(none, msg(&[]).unwrap());
    }

    /// `,` is the separator, so a name holding one is refused: `["echo, shell"]` can never show
    /// the same statement as `["echo", "shell"]`.
    #[test]
    fn scope_join_ambiguity_is_refused() {
        let a = eth_account();
        let msg = |s: &[&str]| delegation_message(&a, SERVER, NC, &token("a", s, 2), 1);
        assert_eq!(msg(&["echo, shell"]), Err(Error::BadKey));
        assert_eq!(msg(&["echo,shell"]), Err(Error::BadKey));
        assert!(msg(&["echo", "shell"]).is_ok());
    }

    /// 1000 scope names: no panic, deterministic, every name in the statement in order.
    #[test]
    fn a_thousand_scope_names() {
        let names: Vec<String> = (0..1000).map(|i| format!("tool_{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let a = eth_account();
        let t = token("a", &refs, 2);
        let m = delegation_message(&a, SERVER, NC, &t, 1).unwrap();
        assert_eq!(m, delegation_message(&a, SERVER, NC, &t, 1).unwrap());
        assert_eq!(m.split('\n').count(), 13);
        assert!(m.contains(&format!("agent a: {}\n", refs.join(", "))));
        assert_eq!(erc4361_violations(&m), Vec::<String>::new());
        // the order of the names is part of the bytes
        let mut rev = t.clone();
        rev.scope.reverse();
        assert_ne!(m, delegation_message(&a, SERVER, NC, &rev, 1).unwrap());
    }

    /// The domain and URI take `server_id` verbatim: an uppercase id gives other bytes, so a
    /// wallet that signed for the canonical (lowercase) id fails against a mixed-case one.
    #[test]
    fn server_id_case_is_not_normalized() {
        let a = eth_account();
        let t = token("a", &["echo"], 2);
        let up = SERVER.to_ascii_uppercase();
        let lower = delegation_message(&a, SERVER, NC, &t, 1).unwrap();
        let upper = delegation_message(&a, &up, NC, &t, 1).unwrap();
        assert_ne!(lower, upper);
        assert!(upper.contains(&format!("\nURI: tmcp://{up}\n")));
        let sig = eth_sig(lower.as_bytes());
        assert!(verify_delegation_message(&a, upper.as_bytes(), "eip191", &sig, None).is_err());
    }

    /// The cert may write the address in any case: the account is canonical lowercase and the
    /// message carries the EIP-55 form computed from the bytes, so all spellings sign alike.
    #[test]
    fn address_case_in_the_account_id_does_not_change_the_message() {
        let t = token("a", &["echo"], 2);
        let spellings = [
            "eip155:1:0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "eip155:1:0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED",
            "eip155:1:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "eip155:1:0x5aaeb6053F3E94C9B9A09F33669435E7EF1BEAED",
        ];
        let msg =
            |s: &str| delegation_message(&Account::parse(s).unwrap(), SERVER, NC, &t, 1).unwrap();
        let want = msg(spellings[0]);
        for s in spellings {
            assert_eq!(Account::parse(s).unwrap().as_str(), spellings[0], "{s}");
            assert_eq!(msg(s), want, "{s}");
        }
        assert!(want.contains("\n0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n"));
        // an uppercase `0X` prefix is no CAIP-10 eip155 address
        assert!(Account::parse("eip155:1:0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").is_err());
    }

    /// A wallet that reformats the text to `\r\n` (or adds a trailing newline) signed other
    /// bytes: the verifier fails closed for every type.
    #[test]
    fn crlf_or_trailing_newline_signatures_fail_closed() {
        let t = token("a", &["echo"], 2);
        let sol = sol_account();
        let m = delegation_message(&sol, SERVER, NC, &t, 1).unwrap();
        for variant in [
            m.replace('\n', "\r\n"),
            format!("{m}\n"),
            format!("{m}\r\n"),
        ] {
            let sig = sign(&sol_key(), variant.as_bytes()).to_vec();
            let ty = "solana:ed25519";
            assert!(verify_delegation_message(&sol, m.as_bytes(), ty, &sig, None).is_err());
            // control: the same signature verifies over the bytes it was made for
            assert!(verify_delegation_message(&sol, variant.as_bytes(), ty, &sig, None).is_ok());
        }
        let eth = eth_account();
        let m = delegation_message(&eth, SERVER, NC, &t, 1).unwrap();
        let crlf = eth_sig(m.replace('\n', "\r\n").as_bytes());
        assert!(verify_delegation_message(&eth, m.as_bytes(), "eip191", &crlf, None).is_err());
        let exact = eth_sig(m.as_bytes());
        assert!(verify_delegation_message(&eth, m.as_bytes(), "eip191", &exact, None).is_ok());
    }

    /// A type that does not fit the account namespace is refused, even with an accepting
    /// EIP-1271 contract and a signature that is valid under the other scheme.
    #[test]
    fn type_and_namespace_must_match() {
        let t = token("a", &["echo"], 2);
        let eth = eth_account();
        let sol = sol_account();
        let me = delegation_message(&eth, SERVER, NC, &t, 1).unwrap();
        let ms = delegation_message(&sol, SERVER, NC, &t, 1).unwrap();
        let ed = sign(&sol_key(), me.as_bytes()).to_vec();
        assert_eq!(
            verify_delegation_message(&eth, me.as_bytes(), "solana:ed25519", &ed, None),
            Err(Error::UnsupportedChain)
        );
        for typ in ["eip191", "eip1271"] {
            let sig = eth_sig(ms.as_bytes());
            assert_eq!(
                verify_delegation_message(&sol, ms.as_bytes(), typ, &sig, Some(&Yes)),
                Err(Error::UnsupportedChain),
                "{typ}"
            );
        }
        // types are exact strings
        let sig = eth_sig(me.as_bytes());
        for typ in [
            "EIP191",
            "eip191 ",
            "solana:Ed25519",
            "solana",
            "eip-191",
            "",
        ] {
            assert!(
                verify_delegation_message(&eth, me.as_bytes(), typ, &sig, Some(&Yes)).is_err(),
                "{typ}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Any agent id, scope list, times: no panic; a message is ASCII, exactly 13 lines,
        /// deterministic; anything else is `BadKey`.
        #[test]
        fn delegation_message_is_total_and_line_stable(
            to in any::<String>(),
            scope in proptest::collection::vec(any::<String>(), 0..20),
            exp in any::<u64>(),
            iat in any::<u64>(),
            sol in any::<bool>(),
        ) {
            let a = if sol { sol_account() } else { eth_account() };
            let t = DelegationToken { from: "u".into(), to, scope, exp, sig: String::new() };
            match delegation_message(&a, SERVER, NC, &t, iat) {
                Ok(m) => {
                    prop_assert!(m.is_ascii());
                    prop_assert_eq!(m.split('\n').count(), 13);
                    prop_assert!(!m.contains('\r'));
                    prop_assert_eq!(&m, &delegation_message(&a, SERVER, NC, &t, iat).unwrap());
                }
                Err(e) => prop_assert_eq!(e, Error::BadKey),
            }
        }
    }
}

/// D7b F3 (ADR-018): the EIP-712 digest binds the account, so an EIP-1271 signature made for one
/// contract account cannot be replayed for another.
#[cfg(test)]
mod account_binding_tests {
    use super::*;

    /// A contract that accepts a hash only if it is the digest of the step-up for ITS account
    /// (a wallet owner who signs the same typed data for both accounts would be such a pair).
    struct OwnerOf {
        digest_for_me: [u8; 32],
    }
    impl ContractVerifier for OwnerOf {
        fn is_valid_signature(
            &self,
            _: u64,
            _: [u8; 20],
            hash: [u8; 32],
            _: &[u8],
        ) -> Result<bool> {
            Ok(hash == self.digest_for_me)
        }
    }

    fn step(account: &str) -> StepUp {
        StepUp::new(
            Account::parse(account).unwrap(),
            "sid",
            [1; 32],
            "srv",
            "echo",
            &json!({}),
            [2; 16],
            1000,
        )
        .unwrap()
    }

    #[test]
    fn eip1271_signature_for_one_contract_account_fails_for_another() {
        let (a, b) = (
            step("eip155:1:0x1111111111111111111111111111111111111111"),
            step("eip155:1:0x2222222222222222222222222222222222222222"),
        );
        let (da, db) = (eip712_digest(&a).unwrap(), eip712_digest(&b).unwrap());
        assert_ne!(da, db);
        let (ca, cb) = (OwnerOf { digest_for_me: da }, OwnerOf { digest_for_me: db });
        let sig = b"same signature";
        // the signature made for A is accepted for A ...
        verify_stepup(&a, "eip1271", sig, 990, Some(&ca)).unwrap();
        // ... but the same signature, body and contract-side check for B fail
        assert_eq!(
            verify_stepup(&b, "eip1271", sig, 990, Some(&ca)),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify_stepup(&a, "eip1271", sig, 990, Some(&cb)),
            Err(Error::BadSignature)
        );
        verify_stepup(&b, "eip1271", sig, 990, Some(&cb)).unwrap();
    }
}
