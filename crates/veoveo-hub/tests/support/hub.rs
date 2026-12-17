//! The Hub binary on a disposable PostgreSQL database with a generated local
//! installation, and the OAuth requests its acceptance callers send.
#![allow(dead_code, reason = "Each integration test uses part of the fixture")]

use std::{
    net::{Ipv4Addr, TcpListener},
    os::fd::AsRawFd as _,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use secrecy::ExposeSecret;
use tokio::process::{Child, Command};
use veoveo_fixtures::store::TestDb;
use veoveo_hub::local::{LocalCaller, LocalInstallation};
use veoveo_oauth::{CLIENT_ASSERTION_TYPE, ClientAssertionSigner};
use veoveo_types::OAuthClientId;

/// The Hub binary, its local installation and its log.
pub struct Hub {
    /// The Hub's issuer, `http://127.0.0.1:<port>`.
    pub base: String,
    pub installation: LocalInstallation,
    secrets: Vec<(String, String)>,
    log: PathBuf,
    child: Child,
    command: Command,
    /// The socket every Hub process of this fixture listens on, held while the fixture
    /// lives, so no other process can take its port, not even between two Hub processes.
    _listener: TcpListener,
}

/// Passes `listener` to each process `command` starts as its listening socket, by the
/// socket activation protocol of sd_listen_fds(3): at file descriptor 3, with
/// `LISTEN_FDS=1`.
fn pass_listener(command: &mut Command, listener: &TcpListener) {
    let fd = listener.as_raw_fd();
    command.env("LISTEN_FDS", "1");
    // SAFETY: between fork and exec the closure calls only dup2 and fcntl, which are
    // async-signal-safe, on a descriptor the parent keeps open.
    unsafe {
        command.pre_exec(move || {
            // The copy dup2 makes stays open across exec; a socket that is descriptor 3
            // already only needs its close-on-exec flag cleared.
            let result = if fd == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, 3)
            };
            if result == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
}

/// The number of times the Hub logged that it listens.
fn listening(log: &Path) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .matches(r#""message":"listening""#)
        .count()
}

impl Hub {
    /// Generate a local installation in `directory` and start the Hub on `db`. A
    /// registration without a live process lasts `registration_grace`.
    pub async fn start(directory: &Path, db: &TestDb, registration_grace: Duration) -> Self {
        Self::start_with(directory, db, registration_grace, &[], |_| {}).await
    }

    /// [`Self::start`] with additional `VEOVEO_*` settings, after `configure` changes the
    /// generated installation configuration.
    pub async fn start_with(
        directory: &Path,
        db: &TestDb,
        registration_grace: Duration,
        settings: &[(&str, String)],
        configure: impl FnOnce(&mut serde_json::Value),
    ) -> Self {
        Self::start_with_public_scheme(
            directory,
            db,
            registration_grace,
            settings,
            "http",
            configure,
        )
        .await
    }

    /// An ingress can publish HTTPS while the Hub listener remains private HTTP.
    pub async fn start_with_public_scheme(
        directory: &Path,
        db: &TestDb,
        registration_grace: Duration,
        settings: &[(&str, String)],
        scheme: &str,
        configure: impl FnOnce(&mut serde_json::Value),
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let public = format!("{scheme}://{}", listener.local_addr().unwrap());
        let installation = veoveo_hub::local::generate(directory, &public).unwrap();
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&installation.config).unwrap()).unwrap();
        // These fixtures publish control-plane changes as the acceptance administrator.
        // A business admin role does not itself authorize kernel administration.
        let issuer = config["authorizationServers"][0]["issuer"]
            .as_str()
            .unwrap()
            .to_owned();
        config["policies"][0]["rules"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "fixture-control-plane", "effect": "allow",
                "actions": ["admin_read", "admin_write"], "profiles": ["local"],
                "principalIds": [format!("{issuer}#acceptance-admin")], "tenantIds": ["local"]
            }));
        configure(&mut config);
        std::fs::write(
            &installation.config,
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
        let secrets: Vec<(String, String)> = std::fs::read_to_string(&installation.secrets)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        let log = directory.join("hub.log");
        let output = std::fs::File::create(&log).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_veoveo-hub"));
        command
            .arg("serve")
            .current_dir(directory)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("RUST_LOG", "warn,veoveo_hub=info")
            .env("NO_COLOR", "1")
            .env("VEOVEO_ISSUER", &public)
            .env("VEOVEO_CONFIG", &installation.config)
            .env("VEOVEO_DATABASE_URL", db.url())
            .env("VEOVEO_DATABASE_PASSWORD", db.password().expose_secret())
            .env(
                "VEOVEO_REGISTRATION_GRACE_SECONDS",
                registration_grace.as_secs().to_string(),
            )
            .envs(secrets.iter().cloned())
            .envs(settings.iter().map(|(name, value)| (*name, value)))
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .kill_on_drop(true);
        pass_listener(&mut command, &listener);
        let child = command.spawn().unwrap();
        let mut hub = Self {
            base,
            installation,
            secrets,
            log,
            child,
            command,
            _listener: listener,
        };
        hub.ready(0).await;
        hub
    }

    /// The fields of every JSON log event the Hub wrote whose message is `message`.
    pub fn logged(&self, message: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .map(|event| event.get("fields").cloned().unwrap_or(event))
            .filter(|fields| fields["message"] == message)
            .collect()
    }

    /// Restart this fixture's owned process with the same seed, database and keys.
    pub async fn restart(&mut self) {
        self.child.kill().await.unwrap();
        self.child.wait().await.unwrap();
        let before = listening(&self.log);
        self.child = self.command.spawn().unwrap();
        self.ready(before).await;
    }

    /// Wait until this fixture's own process, which logged `listening` `before` times
    /// already, listens on its socket and reports ready. A probe sent before then would
    /// wait in the socket's queue, whether or not that process ever serves it.
    async fn ready(&mut self, before: usize) {
        let http = reqwest::Client::new();
        for _ in 0..300 {
            if self.child.try_wait().unwrap().is_some() {
                break;
            }
            if listening(&self.log) > before
                && let Ok(response) = http.get(format!("{}/readyz", self.base)).send().await
                && response.status() == reqwest::StatusCode::OK
            {
                let live = http
                    .get(format!("{}/livez", self.base))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(live.status(), reqwest::StatusCode::NO_CONTENT);
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "the Hub did not become ready:\n{}",
            std::fs::read_to_string(&self.log).unwrap_or_default()
        );
    }

    /// Whether the Hub process is still running.
    pub fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// What the Hub logged so far.
    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// A secret the installation generated, by its environment variable.
    pub fn secret(&self, name: &str) -> &str {
        self.secrets
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .unwrap_or_else(|| panic!("the installation generates {name}"))
    }

    pub fn caller(&self, role: &str) -> &LocalCaller {
        self.installation
            .callers
            .iter()
            .find(|caller| caller.role == role)
            .unwrap()
    }

    pub fn client(caller: &LocalCaller) -> OAuthClientId {
        OAuthClientId::parse(caller.client_id.clone()).unwrap()
    }

    pub async fn control_plane(&self) -> serde_json::Value {
        let http = reqwest::Client::new();
        let token = self.access_token(&http, self.caller("admin")).await;
        let response = http
            .get(format!("{}/admin/local/control-plane", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.json::<serde_json::Value>().await.unwrap()["controlPlane"].take()
    }

    /// The active revision's entity tag, which a publication names in `If-Match`.
    pub async fn control_plane_tag(&self) -> String {
        let http = reqwest::Client::new();
        let token = self.access_token(&http, self.caller("admin")).await;
        let response = http
            .get(format!("{}/admin/local/control-plane", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.headers()[reqwest::header::ETAG]
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// Publishes `document` over the revision active now.
    pub async fn publish_control_plane(&self, document: &serde_json::Value) {
        let tag = self.control_plane_tag().await;
        let http = reqwest::Client::new();
        let token = self.access_token(&http, self.caller("admin")).await;
        let response = http
            .put(format!("{}/admin/local/control-plane", self.base))
            .bearer_auth(token)
            .header(reqwest::header::IF_MATCH, tag)
            .json(document)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "{}",
            response.text().await.unwrap()
        );
    }

    /// The caller's RFC 7523 assertion signer, under its key's thumbprint.
    pub fn signer(&self, caller: &LocalCaller) -> ClientAssertionSigner {
        let signer =
            ClientAssertionSigner::from_pkcs8_pem(&std::fs::read(&caller.key).unwrap()).unwrap();
        assert_eq!(signer.key_id().as_str(), caller.key_id);
        signer
    }

    pub fn token_endpoint(&self) -> url::Url {
        url::Url::parse(&self.installation.token_endpoint).unwrap()
    }

    /// A client-credentials token request of `client`, authenticated by `assertion`,
    /// for the local profile's MCP resource and scope.
    pub fn client_credentials(&self, client: &OAuthClientId, assertion: &str) -> TokenForm {
        TokenForm(vec![
            ("grant_type", "client_credentials".to_owned()),
            ("client_id", client.to_string()),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE.to_owned()),
            ("client_assertion", assertion.to_owned()),
            ("resource", self.installation.resource.clone()),
            ("scope", self.installation.scope.to_owned()),
        ])
    }

    /// Send a form to the token endpoint and return the status, headers and JSON body.
    pub async fn request_token(
        &self,
        http: &reqwest::Client,
        form: &TokenForm,
    ) -> (
        reqwest::StatusCode,
        reqwest::header::HeaderMap,
        serde_json::Value,
    ) {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in &form.0 {
            body.append_pair(name, value);
        }
        let response = http
            .post(self.token_endpoint())
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body.finish())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.json().await.unwrap();
        (status, headers, body)
    }

    /// Send one JSON-RPC request to the local profile's MCP endpoint, with the HTTP
    /// headers and request `_meta` its protocol version requires.
    pub async fn mcp(
        &self,
        http: &reqwest::Client,
        authorization: Option<&str>,
        request: Mcp,
    ) -> reqwest::Response {
        let mut params = serde_json::json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": request.version,
                "io.modelcontextprotocol/clientInfo": { "name": "hub-qualification", "version": "0.1.0" },
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        });
        let mut builder = http
            .post(&self.installation.resource)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .header("MCP-Protocol-Version", request.version)
            .header("Mcp-Method", request.method);
        if let Some(uri) = request.uri {
            params["uri"] = serde_json::json!(uri);
            builder = builder.header("Mcp-Name", uri);
        }
        if let Some(authorization) = authorization {
            builder = builder.header(reqwest::header::AUTHORIZATION, authorization);
        }
        builder
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": request.method,
                "params": params
            }))
            .send()
            .await
            .unwrap()
    }

    /// An access token for `caller` from an RFC 7523 client-credentials exchange.
    pub async fn access_token(&self, http: &reqwest::Client, caller: &LocalCaller) -> String {
        let client = Self::client(caller);
        let assertion = self
            .signer(caller)
            .assertion(&client, &self.token_endpoint())
            .unwrap();
        let form = self.client_credentials(&client, assertion.expose_secret());
        let (status, _, body) = self.request_token(http, &form).await;
        assert_eq!(status, reqwest::StatusCode::OK, "token response: {body}");
        body["access_token"].as_str().unwrap().to_owned()
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        if std::thread::panicking() {
            eprintln!(
                "Hub log:\n{}",
                std::fs::read_to_string(&self.log).unwrap_or_default()
            );
        }
    }
}

/// The MCP protocol version the Hub serves.
pub const MCP_VERSION: &str = "2026-07-28";

/// `server/discover`, the 2026-07-28 lifecycle request.
pub const DISCOVER: Mcp = Mcp {
    method: "server/discover",
    uri: None,
    version: MCP_VERSION,
};

/// One MCP request: its method, the resource URI it names, and the protocol version
/// it declares.
#[derive(Clone, Copy)]
pub struct Mcp {
    pub method: &'static str,
    pub uri: Option<&'static str>,
    pub version: &'static str,
}

/// The parameters of one token request, in the order they are sent.
#[derive(Clone)]
pub struct TokenForm(Vec<(&'static str, String)>);

impl TokenForm {
    /// The same request with `name` set to `value`.
    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.0.retain(|(key, _)| *key != name);
        self.0.push((name, value.into()));
        self
    }

    /// The same request without `name`.
    pub fn without(mut self, name: &str) -> Self {
        self.0.retain(|(key, _)| *key != name);
        self
    }
}
