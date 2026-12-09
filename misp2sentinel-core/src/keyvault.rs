//! Azure Key Vault secrets over plain HTTPS, without the Azure SDK.
//!
//! A token for `https://vault.azure.net` is taken from the first credential
//! that works, unless `keyvault.credential` names one:
//!
//! 1. `client_secret`: the Sentinel app registration (tenant, client ID and
//!    client secret are all set), for example when only the MISP API key is
//!    kept in Key Vault.
//! 2. `managed_identity`: the identity endpoint of Azure Container Apps, App
//!    Service and Functions (`IDENTITY_ENDPOINT` and `IDENTITY_HEADER`), or else
//!    the instance metadata service of Azure VMs.
//! 3. `azure_cli`: `az account get-access-token`, for local runs after `az login`.

use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;
use tracing::{debug, info};

use crate::config::{KeyVaultConfig, SentinelConfig};
use crate::error::{Error, Result};

const RESOURCE: &str = "https://vault.azure.net";
const SECRETS_API_VERSION: &str = "7.4";
const IMDS_ENDPOINT: &str = "http://169.254.169.254/metadata/identity/oauth2/token";

/// Reads secrets from one vault with a token obtained once.
pub struct KeyVaultClient {
    http: Client,
    vault_url: String,
    token: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct SecretBundle {
    value: Option<String>,
}

impl KeyVaultClient {
    /// Get a token for Key Vault with the configured (or first working) credential.
    pub async fn connect(kv: &KeyVaultConfig, sentinel: &SentinelConfig) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| Error::KeyVault(format!("Failed to create HTTP client: {}", e)))?;

        let mode = kv.credential.as_deref().unwrap_or("auto");
        let mi_client_id = kv.managed_identity_client_id.as_deref();
        let has_client_secret = !sentinel.tenant_id.is_empty()
            && !sentinel.client_id.is_empty()
            && !sentinel.client_secret.is_empty();

        let (token, source) = match mode {
            "client_secret" => (client_secret_token(&http, sentinel).await?, "client secret"),
            "managed_identity" => (
                managed_identity_token(&http, mi_client_id).await?,
                "managed identity",
            ),
            "azure_cli" => (azure_cli_token()?, "Azure CLI"),
            "auto" => {
                let mut errors = Vec::new();
                let mut found = None;
                if has_client_secret {
                    match client_secret_token(&http, sentinel).await {
                        Ok(t) => found = Some((t, "client secret")),
                        Err(e) => errors.push(format!("client secret: {}", detail(&e))),
                    }
                }
                if found.is_none() {
                    match managed_identity_token(&http, mi_client_id).await {
                        Ok(t) => found = Some((t, "managed identity")),
                        Err(e) => errors.push(format!("managed identity: {}", detail(&e))),
                    }
                }
                if found.is_none() {
                    match azure_cli_token() {
                        Ok(t) => found = Some((t, "Azure CLI")),
                        Err(e) => errors.push(format!("Azure CLI: {}", detail(&e))),
                    }
                }
                found.ok_or_else(|| {
                    Error::KeyVault(format!(
                        "No credential for Key Vault worked: {}",
                        errors.join("; ")
                    ))
                })?
            }
            other => {
                return Err(Error::Config(format!(
                    "keyvault.credential must be auto, client_secret, managed_identity or azure_cli, not {:?}",
                    other
                )))
            }
        };
        info!("Authenticated to Key Vault with {}", source);

        Ok(Self {
            http,
            vault_url: kv.vault_url.trim_end_matches('/').to_string(),
            token,
        })
    }

    /// Current value of a secret.
    pub async fn get_secret(&self, name: &str) -> Result<String> {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(Error::Config(format!(
                "Invalid Key Vault secret name {:?}: use letters, digits and dashes",
                name
            )));
        }
        let url = format!(
            "{}/secrets/{}?api-version={}",
            self.vault_url, name, SECRETS_API_VERSION
        );
        let response = self
            .http
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| Error::KeyVault(format!("Request for secret {} failed: {}", name, e)))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::KeyVault(format!(
                "Reading secret {} failed ({}): {}",
                name,
                status,
                error_message(&body)
            )));
        }
        let bundle: SecretBundle = response.json().await.map_err(|e| {
            Error::KeyVault(format!("Unexpected response for secret {}: {}", name, e))
        })?;
        bundle
            .value
            .ok_or_else(|| Error::KeyVault(format!("Secret {} has no value", name)))
    }
}

/// OAuth2 client credentials flow with the Sentinel app registration.
async fn client_secret_token(http: &Client, sentinel: &SentinelConfig) -> Result<String> {
    let url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        sentinel.tenant_id
    );
    let scope = format!("{}/.default", RESOURCE);
    let response = http
        .post(&url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", sentinel.client_id.as_str()),
            ("client_secret", sentinel.client_secret.as_str()),
            ("scope", scope.as_str()),
        ])
        .send()
        .await
        .map_err(|e| Error::KeyVault(format!("token request failed: {}", e)))?;
    read_token(response).await
}

/// Managed identity: the App Service style endpoint when present (Container
/// Apps, App Service, Functions), else the VM instance metadata service.
async fn managed_identity_token(http: &Client, client_id: Option<&str>) -> Result<String> {
    let client_id_param = client_id
        .map(|id| format!("&client_id={}", encode(id)))
        .unwrap_or_default();

    if let (Ok(endpoint), Ok(header)) = (
        std::env::var("IDENTITY_ENDPOINT"),
        std::env::var("IDENTITY_HEADER"),
    ) {
        debug!("Using managed identity endpoint {}", endpoint);
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        let url = format!(
            "{}{}api-version=2019-08-01&resource={}{}",
            endpoint,
            sep,
            encode(RESOURCE),
            client_id_param
        );
        let response = http
            .get(&url)
            .header("X-IDENTITY-HEADER", header)
            .send()
            .await
            .map_err(|e| Error::KeyVault(format!("identity endpoint request failed: {}", e)))?;
        return read_token(response).await;
    }

    debug!("No IDENTITY_ENDPOINT, trying the instance metadata service");
    let url = format!(
        "{}?api-version=2018-02-01&resource={}{}",
        IMDS_ENDPOINT,
        encode(RESOURCE),
        client_id_param
    );
    let response = http
        .get(&url)
        .header("Metadata", "true")
        // Off Azure the address does not answer; do not wait long for it.
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(|e| {
            Error::KeyVault(format!(
                "no IDENTITY_ENDPOINT and instance metadata service not reachable: {}",
                e
            ))
        })?;
    read_token(response).await
}

/// Token from a logged-in Azure CLI.
fn azure_cli_token() -> Result<String> {
    let az = if cfg!(windows) { "az.cmd" } else { "az" };
    let output = std::process::Command::new(az)
        .args([
            "account",
            "get-access-token",
            "--resource",
            RESOURCE,
            "--query",
            "accessToken",
            "--output",
            "tsv",
        ])
        .output()
        .map_err(|e| Error::KeyVault(format!("could not run az: {}", e)))?;
    if !output.status.success() {
        return Err(Error::KeyVault(format!(
            "az account get-access-token failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if token.is_empty() {
        return Err(Error::KeyVault("az returned an empty token".into()));
    }
    Ok(token)
}

async fn read_token(response: reqwest::Response) -> Result<String> {
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        return Err(Error::KeyVault(format!(
            "token request returned {}: {}",
            status,
            error_message(&body)
        )));
    }
    let token: TokenResponse = response
        .json()
        .await
        .map_err(|e| Error::KeyVault(format!("unexpected token response: {}", e)))?;
    Ok(token.access_token)
}

/// The message of an error without the "Key Vault error:" prefix.
fn detail(e: &Error) -> String {
    match e {
        Error::KeyVault(m) => m.clone(),
        other => other.to_string(),
    }
}

/// The useful part of an Azure error body, or the body itself (shortened).
fn error_message(body: &str) -> String {
    let parsed: Option<serde_json::Value> = serde_json::from_str(body).ok();
    let msg = parsed.as_ref().and_then(|v| {
        v.pointer("/error/message")
            .or_else(|| v.get("error_description"))
            .or_else(|| v.get("message"))
            .and_then(|m| m.as_str())
            .map(str::to_string)
    });
    let mut text = msg.unwrap_or_else(|| body.to_string());
    if text.len() > 300 {
        let mut cut = 300;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push('…');
    }
    text
}

/// Percent-encode a query value.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_query_values() {
        assert_eq!(encode(RESOURCE), "https%3A%2F%2Fvault.azure.net");
        assert_eq!(
            encode("00000000-aaaa-1111"),
            "00000000-aaaa-1111".to_string()
        );
    }

    #[test]
    fn extracts_azure_error_messages() {
        assert_eq!(
            error_message(r#"{"error":{"code":"Forbidden","message":"Caller is not authorized"}}"#),
            "Caller is not authorized"
        );
        assert_eq!(
            error_message(r#"{"error":"invalid_client","error_description":"AADSTS7000215"}"#),
            "AADSTS7000215"
        );
        assert_eq!(error_message("plain"), "plain");
    }
}
