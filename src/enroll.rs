//! Joining a tailnet without anybody signing in: with an auth key, or with the secret of an OAuth
//! client, which gets an auth key from Tailscale's API as Go's `tailscale up` does. A secret does not
//! expire as auth keys do, and one can enroll any number of nodes.

use std::{path::Path, time::Duration};

use anyhow::{Context, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::json;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

use crate::config::OAuth;

/// What an OAuth client's secret starts with.
const SECRET: &str = "tskey-client-";
const TIMEOUT: Duration = Duration::from_secs(30);
const LARGEST_ANSWER: usize = 64 << 10;
/// The auth key is used at once, and only once.
const KEY_SECS: u64 = 600;

/// What `auth_key_file` holds.
pub enum Credential {
    AuthKey(String),
    OAuthSecret(String),
}

impl Credential {
    /// Reads it; `None` if there is no such file, as after the node has joined. The file has to
    /// be this user's (root's) alone, as an SSH key has to: what it holds lets anybody into the
    /// tailnet, and a secret does so for ever.
    pub fn read(path: &Path) -> anyhow::Result<Option<Self>> {
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        // The file that is read, not what the path names a moment later.
        let meta = file
            .metadata()
            .with_context(|| format!("reading {}", path.display()))?;
        private(&meta, rustix::process::geteuid().as_raw())
            .with_context(|| format!("{} is not private", path.display()))?;
        let mut text = String::new();
        std::io::Read::read_to_string(&mut file, &mut text)
            .with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    fn parse(text: &str) -> anyhow::Result<Option<Self>> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        if !text.starts_with(SECRET) {
            return Ok(Some(Self::AuthKey(text.to_owned())));
        }
        if text.contains('?') {
            bail!("leave out what follows the `?`: the settings for it are under `oauth`");
        }
        Ok(Some(Self::OAuthSecret(text.to_owned())))
    }
}

/// Whether a file is `owner`'s, and nobody else may read or change it.
fn private(meta: &std::fs::Metadata, owner: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != owner {
        bail!(
            "it belongs to user {}, not {owner}: chown {owner}",
            meta.uid()
        );
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        bail!("others may read or change it (mode {mode:04o}): chmod 600");
    }
    Ok(())
}

/// Gets an auth key for one node with these tags.
pub async fn auth_key(secret: &str, tags: &[String], oauth: &OAuth) -> anyhow::Result<String> {
    let url = &oauth.api_url;
    let host = url.host_str().context("oauth.api_url has no host")?;
    let port = url.port_or_known_default().unwrap_or(443);
    timeout(TIMEOUT, async {
        let tcp = TcpStream::connect((host, port))
            .await
            .with_context(|| format!("connecting to {host}"))?;
        let name = ts_tls_util::server_name(url).context("oauth.api_url has no valid host")?;
        let tls = ts_tls_util::connect(name, tcp)
            .await
            .with_context(|| format!("TLS with {host}"))?;
        exchange(tls, host, secret, tags, oauth).await
    })
    .await
    .with_context(|| format!("{host} did not answer"))?
}

/// The two requests: an access token for the secret, then an auth key for that.
async fn exchange(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    host: &str,
    secret: &str,
    tags: &[String],
    oauth: &OAuth,
) -> anyhow::Result<String> {
    #[derive(Deserialize)]
    struct Token {
        access_token: String,
    }
    #[derive(Deserialize)]
    struct Key {
        key: String,
    }

    let (mut sender, connection) = http1::handshake(TokioIo::new(io)).await?;
    let _connection = abort_on_drop(tokio::spawn(connection));

    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "client_credentials")
        // The middle of the secret is the client's ID.
        .append_pair(
            "client_id",
            secret[SECRET.len()..].split('-').next().unwrap_or_default(),
        )
        .append_pair("client_secret", secret);
    let request = Request::post("/api/v2/oauth/token")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(form.finish())))?;
    let token: Token = answer(&mut sender, request)
        .await
        .context("asking for an access token")?;

    let key = json!({
        "capabilities": {"devices": {"create": {
            "reusable": false,
            "ephemeral": oauth.ephemeral,
            "preauthorized": oauth.preauthorized,
            "tags": tags,
        }}},
        "expirySeconds": KEY_SECS,
        "description": "taillightd",
    });
    let request = Request::post("/api/v2/tailnet/-/keys")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", token.access_token),
        )
        .body(Full::new(Bytes::from(key.to_string())))?;
    let key: Key = answer(&mut sender, request)
        .await
        .context("asking for an auth key")?;
    Ok(key.key)
}

/// Ends the connection's task with the exchange.
fn abort_on_drop<T>(task: tokio::task::JoinHandle<T>) -> impl Drop {
    struct Abort<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for Abort<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    Abort(task)
}

async fn answer<T: serde::de::DeserializeOwned>(
    sender: &mut http1::SendRequest<Full<Bytes>>,
    request: Request<Full<Bytes>>,
) -> anyhow::Result<T> {
    #[derive(Deserialize)]
    struct Refusal {
        message: String,
    }
    sender.ready().await?;
    let response = sender.send_request(request).await?;
    let status = response.status();
    let body = Limited::new(response.into_body(), LARGEST_ANSWER)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("reading the answer: {e}"))?
        .to_bytes();
    if !status.is_success() {
        // Only the message: nothing else of the answer is logged, in case it holds a secret.
        match serde_json::from_slice::<Refusal>(&body) {
            Ok(refusal) => bail!("{status}: {}", refusal.message),
            Err(_) => bail!("{status}"),
        }
    }
    // serde's errors can quote a value.
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("the answer can't be read"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hyper::{Response, StatusCode, body::Incoming, server, service::service_fn};

    use super::*;

    const MADE_UP: &str = "tskey-client-kExample-madeup";

    type Seen = Arc<Mutex<Vec<(String, String, String)>>>;

    /// Tailscale's API as far as it is needed; it knows one secret. Writes down what it was asked.
    async fn api(request: Request<Incoming>, seen: Seen) -> hyper::Result<Response<Full<Bytes>>> {
        let path = request.uri().path().to_owned();
        let auth = request.headers().get(header::AUTHORIZATION);
        let auth = auth.map_or("", |auth| auth.to_str().unwrap()).to_owned();
        let body = request.into_body().collect().await?.to_bytes();
        let body = String::from_utf8(body.to_vec()).unwrap();
        let (status, answer) = match path.as_str() {
            "/api/v2/oauth/token"
                if body.contains("client_secret=tskey-client-kExample-madeup") =>
            {
                (
                    StatusCode::OK,
                    r#"{"access_token": "t1", "expires_in": 3600}"#,
                )
            }
            "/api/v2/tailnet/-/keys" if auth == "Bearer t1" => {
                (StatusCode::OK, r#"{"id": "k1", "key": "made-up-auth-key"}"#)
            }
            _ => (
                StatusCode::UNAUTHORIZED,
                r#"{"message": "API token invalid"}"#,
            ),
        };
        seen.lock().unwrap().push((path, auth, body));
        let mut response = Response::new(Full::new(Bytes::from(answer)));
        *response.status_mut() = status;
        Ok(response)
    }

    async fn ask(secret: &str) -> (anyhow::Result<String>, Vec<(String, String, String)>) {
        let (ours, theirs) = tokio::io::duplex(4096);
        let seen = Seen::default();
        tokio::spawn({
            let seen = seen.clone();
            server::conn::http1::Builder::new().serve_connection(
                TokioIo::new(theirs),
                service_fn(move |request| api(request, seen.clone())),
            )
        });
        let tags = ["tag:exit".to_owned()];
        let key = exchange(ours, "api.example.com", secret, &tags, &OAuth::default()).await;
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        (key, seen)
    }

    #[tokio::test]
    async fn a_secret_becomes_an_auth_key() {
        let (key, seen) = ask(MADE_UP).await;
        assert_eq!(key.unwrap(), "made-up-auth-key");
        assert!(seen[0].2.contains("client_id=kExample&"));
        let asked: serde_json::Value = serde_json::from_str(&seen[1].2).unwrap();
        let create = &asked["capabilities"]["devices"]["create"];
        assert_eq!(
            *create,
            json!({"reusable": false, "ephemeral": false, "preauthorized": false, "tags": ["tag:exit"]})
        );
    }

    #[tokio::test]
    async fn a_refusal_says_why_without_the_secret() {
        let (key, _) = ask("tskey-client-other-madeup").await;
        let error = format!("{:#}", key.unwrap_err());
        assert!(error.contains("API token invalid"), "{error}");
        assert!(!error.contains("tskey"), "{error}");
    }

    #[test]
    fn the_file_has_to_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth-key");
        assert!(matches!(Credential::read(&path), Ok(None)));
        std::fs::write(&path, format!("{MADE_UP}\n")).unwrap();
        for mode in [0o644, 0o640, 0o604, 0o620, 0o602] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let error = format!("{:#}", Credential::read(&path).err().unwrap());
            assert!(error.contains("chmod 600"), "{mode:o}: {error}");
        }
        for mode in [0o600, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let read = Credential::read(&path).unwrap();
            assert!(matches!(read, Some(Credential::OAuthSecret(s)) if s == MADE_UP));
        }
        // Somebody else's file, as root sees one.
        let meta = std::fs::metadata(&path).unwrap();
        let me = rustix::process::geteuid().as_raw();
        let error = private(&meta, me + 1).unwrap_err().to_string();
        assert!(error.contains("chown"), "{error}");
    }

    #[test]
    fn keys_and_secrets_are_told_apart() {
        let parse = |text| Credential::parse(text);
        assert!(matches!(parse(" \n"), Ok(None)));
        assert!(
            matches!(parse("made-up\n"), Ok(Some(Credential::AuthKey(key))) if key == "made-up")
        );
        assert!(
            matches!(parse(MADE_UP), Ok(Some(Credential::OAuthSecret(secret))) if secret == MADE_UP)
        );
        assert!(parse("tskey-client-kExample-madeup?ephemeral=true").is_err());
    }
}
