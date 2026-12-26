//! What a browser starts to reach locket's menu bar app.
//!
//! It holds nothing and decides nothing: a request goes to the app's socket
//! and the app's answer comes back.

use locket_mac::socket;
use locket_web::protocol::{self, Request, Response};

fn main() {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    loop {
        let response = match protocol::read_message::<Request>(&mut stdin) {
            Ok(None) => return,
            Ok(Some(request)) => pass_on(&request),
            Err(protocol::Error::Malformed(message)) => Response::Error { message },
            Err(e) => {
                eprintln!("locket: {e}");
                return;
            }
        };
        if let Err(e) = protocol::write_message(&mut stdout, &response) {
            eprintln!("locket: could not reply: {e}");
            return;
        }
    }
}

fn pass_on(request: &Request) -> Response {
    let Some(path) = socket::path() else {
        return Response::Error {
            message: "this user has no home folder".into(),
        };
    };
    match socket::ask(&path, request) {
        Ok(Some(response)) => response,
        Ok(None) if *request == Request::Status => Response::Status {
            unlocked: false,
            daemon: false,
        },
        Ok(None) => Response::Error {
            message: "Locket is not running".into(),
        },
        Err(e) => Response::Error {
            message: format!("could not reach Locket: {e}"),
        },
    }
}
