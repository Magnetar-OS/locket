//! How the browser's native host reaches the app: a Unix socket in a folder
//! only this user can open, speaking the native messaging frames as they are.

use std::io::{BufReader, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use locket_web::protocol::{self, Request, Response};

use crate::engine::Engine;

/// Browsers start one host each. More than this is something else.
const MAX_CONNECTIONS: usize = 32;

/// Where the socket is: `$LOCKET_HOST_SOCKET`, for tests, or the app's own
/// folder. Never the vault's folder, which a file synchroniser may be watching.
pub fn path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("LOCKET_HOST_SOCKET") {
        return Some(path.into());
    }
    let home = std::env::home_dir()?;
    Some(home.join("Library/Application Support/com.magnetaros.locket/host.sock"))
}

/// Start answering on `path`, on threads of their own.
pub fn serve(path: &Path, engine: Arc<Engine>) -> std::io::Result<()> {
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    match UnixStream::connect(path) {
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "locket is already running",
            ));
        }
        // Left by an app that did not get to clean up.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => std::fs::remove_file(path)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

    let connections = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("locket-socket".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let stream = match stream {
                    Ok(stream) => stream,
                    Err(e) => {
                        tracing::warn!("could not accept a browser: {e}");
                        // Out of file descriptors, most likely: not a loop to
                        // spin in.
                        std::thread::sleep(std::time::Duration::from_secs(1));
                        continue;
                    }
                };
                if connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    connections.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let (engine, count) = (engine.clone(), connections.clone());
                let spawned = std::thread::Builder::new()
                    .name("locket-browser".into())
                    .spawn(move || {
                        if let Err(e) = converse(stream, &engine) {
                            tracing::warn!("lost a browser: {e}");
                        }
                        count.fetch_sub(1, Ordering::SeqCst);
                    });
                if let Err(e) = spawned {
                    tracing::warn!("could not answer a browser: {e}");
                    connections.fetch_sub(1, Ordering::SeqCst);
                }
            }
        })?;
    Ok(())
}

fn converse(stream: UnixStream, engine: &Engine) -> Result<(), protocol::Error> {
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    loop {
        let response = match protocol::read_message::<Request>(&mut reader) {
            Ok(Some(request)) => engine.answer(request),
            Ok(None) => return Ok(()),
            // The frame was read whole, so the next one starts where it should.
            Err(protocol::Error::Malformed(message)) => Response::Error { message },
            Err(e) => return Err(e),
        };
        protocol::write_message(&mut writer, &response)?;
    }
}

/// Put one request to the app. `None` when it is not running.
pub fn ask(path: &Path, request: &Request) -> Result<Option<Response>, protocol::Error> {
    let mut stream = match UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    protocol::write_message(&mut stream, request)?;
    stream.flush()?;
    protocol::read_message(&mut stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_reaches_the_app_and_says_when_there_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app/host.sock");
        assert_eq!(ask(&path, &Request::Status).unwrap(), None);

        let engine = Arc::new(Engine::new(
            dir.path().join("none.vault"),
            Box::new(|_| None),
        ));
        serve(&path, engine.clone()).unwrap();
        assert_eq!(
            ask(&path, &Request::Status).unwrap(),
            Some(Response::Status {
                unlocked: false,
                daemon: true
            })
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert!(serve(&path, engine).is_err(), "a second app steps aside");
    }

    #[test]
    fn a_socket_left_behind_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host.sock");
        drop(UnixListener::bind(&path).unwrap());
        assert_eq!(ask(&path, &Request::Status).unwrap(), None);
        let engine = Engine::new(dir.path().join("none.vault"), Box::new(|_| None));
        serve(&path, Arc::new(engine)).unwrap();
        assert!(ask(&path, &Request::Status).unwrap().is_some());
    }
}
