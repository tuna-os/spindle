//! The Unix socket `spindle issue-admin-token` asks for a token on.
//!
//! One JSON line in, one JSON line out, then the connection closes. It is
//! not HTTP and shares nothing with the router, so no proxy rule or bind
//! address can put it on the network.
//!
//! Who may ask is decided by the kernel's word on the peer (its uid), not
//! only by the file mode: the mode is set after the socket exists, and a
//! directory a deployment mounted too open would otherwise be the whole
//! defence.

use std::io::{self, BufRead as _, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

use super::{MAX_LIVE, MAX_TTL_MS};
use crate::AppState;
use crate::accounts::Accounts;
use crate::admin::{audit, now_ms};

/// The longest request line read. A user ID is at most 255 bytes.
const MAX_REQUEST_BYTES: u64 = 4096;

/// How long one connection may take. Connections are answered in turn, so
/// this is also how long a peer that says nothing can hold up the next.
const PATIENCE: Duration = Duration::from_secs(5);

/// Who the audit log names for what was done from the host: there is no
/// account behind a shell, so the record has the peer's uid beside it.
const HOST_ACTOR: &str = "host";

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// `user` is a localpart, or the full ID of a user of this server.
    Issue {
        user: String,
        ttl_ms: u64,
    },
    Revoke {
        token_id: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Issued {
        access_token: String,
        token_id: String,
        user_id: String,
    },
    Revoked {
        user_id: String,
    },
    Refused {
        reason: String,
    },
}

/// The bound socket, not yet answering.
pub struct Listener {
    accepting: UnixListener,
    path: PathBuf,
    own_uid: u32,
}

impl Listener {
    /// Bind `path`, readable and writable by this user only. A socket that
    /// a killed server left behind is replaced; one that something still
    /// answers on, or any other file, is not.
    ///
    /// # Errors
    ///
    /// When the path is taken, its directory lets anyone replace the socket,
    /// or the system refuses.
    pub fn bind(path: &Path) -> io::Result<Self> {
        let parent = path.parent().unwrap_or(Path::new("/"));
        let mode = std::fs::metadata(parent)?.permissions().mode();
        if mode & 0o002 != 0 && mode & 0o1000 == 0 {
            return Err(io::Error::other(format!(
                "{} is writable by every user",
                parent.display()
            )));
        }
        match std::fs::symlink_metadata(path) {
            Ok(found) if !found.file_type().is_socket() => {
                return Err(io::Error::other("the path exists and is not a socket"));
            }
            Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => return Err(io::Error::from(io::ErrorKind::AddrInUse)),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)?;
                }
                Err(error) => return Err(error),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // This process's own uid, as the kernel reports it to a peer.
        let own_uid = UnixStream::pair()?.0.peer_cred()?.uid();
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            accepting: listener,
            path: path.to_owned(),
            own_uid,
        })
    }

    /// Answer requests until [`Serving::close`].
    #[must_use]
    pub fn serve(self, state: AppState) -> Serving {
        let Self {
            accepting,
            path,
            own_uid,
        } = self;
        tracing::info!("admin token socket listening on {}", path.display());
        let task = tokio::spawn(async move {
            loop {
                let stream = match accepting.accept().await {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        // Out of descriptors, most likely: it passes, and
                        // retrying at once would only spin until it does.
                        tracing::warn!("admin token socket cannot accept: {error}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                match tokio::time::timeout(PATIENCE, converse(&state, stream, own_uid)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::debug!("admin token socket: {error}"),
                    Err(_) => tracing::debug!("admin token socket: a peer took too long"),
                }
            }
        });
        Serving { task, path }
    }
}

/// The socket while it answers. Its task holds the server's state, and
/// through it the store, so it is closed before the store is.
pub struct Serving {
    task: tokio::task::JoinHandle<()>,
    path: PathBuf,
}

impl Serving {
    pub async fn close(self) {
        self.task.abort();
        let _ = self.task.await;
        if let Err(error) = std::fs::remove_file(&self.path) {
            tracing::warn!("cannot remove {}: {error}", self.path.display());
        }
    }
}

/// Root owns the host already; the server's own user owns the store.
fn may_ask(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == own_uid
}

async fn converse(state: &AppState, mut stream: UnixStream, own_uid: u32) -> io::Result<()> {
    let peer_uid = stream.peer_cred()?.uid();
    let response = if may_ask(peer_uid, own_uid) {
        let mut line = Vec::new();
        tokio::io::BufReader::new((&mut stream).take(MAX_REQUEST_BYTES))
            .read_until(b'\n', &mut line)
            .await?;
        match serde_json::from_slice(&line) {
            Ok(request) => answer(state, request, peer_uid),
            Err(error) => Err(format!("not a request: {error}")),
        }
    } else {
        tracing::warn!(peer_uid, "refused a user on the admin token socket");
        Err("only root and the server's own user may ask".to_owned())
    }
    .unwrap_or_else(|reason| Response::Refused { reason });
    let mut line = serde_json::to_vec(&response)?;
    line.push(b'\n');
    stream.write_all(&line).await?;
    stream.shutdown().await
}

fn answer(state: &AppState, request: Request, peer_uid: u32) -> Result<Response, String> {
    match request {
        Request::Issue { user, ttl_ms } => issue(state, &user, ttl_ms, peer_uid),
        Request::Revoke { token_id } => {
            let grant = state
                .host_admin
                .revoke(&token_id, now_ms())
                .ok_or_else(|| format!("no live token has the ID {token_id}"))?;
            let user_id = user_id(state, &grant.localpart);
            audit(
                state,
                HOST_ACTOR,
                "revoke_admin_token",
                &user_id,
                &json!({ "token_id": token_id, "peer_uid": peer_uid }),
            )
            .map_err(|error| format!("revoked, but not audited: {}", error.error))?;
            Ok(Response::Revoked { user_id })
        }
    }
}

/// The localpart `user` names on this server, given as a localpart or as a
/// full ID. An ID of another server is refused, never read as the local
/// account of the same name: that is not whom the operator asked for.
fn local_account_name(user: &str, server_name: &str) -> Result<String, String> {
    let localpart = if user.contains(['@', ':']) {
        crate::user_ids::local_localpart(user, server_name)
    } else {
        Some(user)
    };
    localpart
        .filter(|localpart| !localpart.is_empty())
        .map(str::to_lowercase)
        .ok_or_else(|| format!("{user} is not a user of {server_name}"))
}

fn issue(state: &AppState, user: &str, ttl_ms: u64, peer_uid: u32) -> Result<Response, String> {
    if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
        return Err("a token lives more than nothing and at most 1h".to_owned());
    }
    let localpart = &local_account_name(user, &state.config.server.name)?;
    let account = Accounts::new(state.store.as_ref(), &state.config.server.name)
        .account(localpart)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("no account named {localpart}"))?;
    for (refused, why) in [
        (account.deactivated, "is deactivated"),
        (account.locked, "is locked"),
        (account.suspended, "is suspended"),
        (!account.admin, "is not a server admin"),
    ] {
        if refused {
            return Err(format!("{localpart} {why}"));
        }
    }
    let user_id = user_id(state, localpart);
    let (access_token, grant) = state
        .host_admin
        .mint(localpart, ttl_ms, now_ms())
        .ok_or_else(|| format!("{MAX_LIVE} tokens are live; revoke one or let one expire"))?;
    // Recorded before it is handed over: a token nobody can account for is
    // taken back rather than issued.
    if let Err(error) = audit(
        state,
        HOST_ACTOR,
        "issue_admin_token",
        &user_id,
        &json!({
            "token_id": grant.token_id,
            "ttl_ms": ttl_ms,
            "expires_at_ms": grant.expires_at_ms,
            "peer_uid": peer_uid,
        }),
    ) {
        state.host_admin.revoke(&grant.token_id, 0);
        return Err(format!("cannot write the audit log: {}", error.error));
    }
    Ok(Response::Issued {
        access_token,
        token_id: grant.token_id,
        user_id,
    })
}

fn user_id(state: &AppState, localpart: &str) -> String {
    format!("@{localpart}:{}", state.config.server.name)
}

/// Ask the server listening on `path`: the command line's half.
///
/// # Errors
///
/// When nothing answers there, or not with a [`Response`].
pub fn ask(path: &Path, request: &Request) -> io::Result<Response> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    // Twice the server's patience: another peer may be ahead of this one.
    stream.set_read_timeout(Some(PATIENCE * 2))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut answer = Vec::new();
    io::BufReader::new(stream.take(MAX_REQUEST_BYTES)).read_until(b'\n', &mut answer)?;
    Ok(serde_json::from_slice(&answer)?)
}

#[cfg(test)]
mod tests {
    use super::{Listener, may_ask};

    #[test]
    fn only_root_and_the_servers_own_user_may_ask() {
        assert!(may_ask(0, 1000));
        assert!(may_ask(1000, 1000));
        assert!(!may_ask(1001, 1000));
        // The uid an unmapped user of another namespace shows up as.
        assert!(!may_ask(65534, 1000));
    }

    #[tokio::test]
    async fn bind_replaces_only_a_dead_socket_in_a_safe_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("admin.sock");

        std::fs::write(&path, "an operator's file").unwrap();
        assert!(Listener::bind(&path).is_err());
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();

        let live = Listener::bind(&path).unwrap();
        assert!(Listener::bind(&path).is_err());
        drop(live);
        drop(Listener::bind(&path).unwrap());

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Listener::bind(&path).is_err());
    }
}
