//! Spike: does a temporary system-proxy entry work, and vanish on kill?
//!
//! Run as root (writing the dynamic store needs it):
//!   sudo ./target/debug/examples/proxy_override_spike --target own|primary [--port 39443]
//! Writes the override, prints `scutil --proxy`, and logs the first request
//! line of every connection to 127.0.0.1:<port> (then closes it). Runs until
//! Ctrl-C or kill.

use netsec_dns::sysdns::{ProxyOverride, ProxyTarget};
use tokio::io::{AsyncBufReadExt, BufReader};

#[tokio::main]
async fn main() {
    let mut target = None;
    let mut port: u16 = 39443;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--target" => {
                target = match args.next().as_deref() {
                    Some("own") => Some(ProxyTarget::OwnService),
                    Some("primary") => Some(ProxyTarget::PrimaryService),
                    _ => None,
                }
            }
            "--port" => match args.next().and_then(|p| p.parse().ok()) {
                Some(p) => port = p,
                None => {
                    eprintln!("--port needs a number from 0 to 65535");
                    std::process::exit(2);
                }
            },
            _ => {}
        }
    }
    let Some(target) = target else {
        eprintln!("usage: proxy_override_spike --target own|primary [--port N]");
        std::process::exit(2);
    };
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind listener");
    let o = match ProxyOverride::start(target, port) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("override failed: {e}");
            std::process::exit(1);
        }
    };
    println!("override written to {}", o.key());
    match std::process::Command::new("scutil").arg("--proxy").output() {
        Ok(out) => println!("{}", String::from_utf8_lossy(&out.stdout)),
        Err(e) => eprintln!("scutil failed: {e}"),
    }
    println!("listening on 127.0.0.1:{port}; Ctrl-C to stop");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            acc = listener.accept() => {
                let Ok((conn, _)) = acc else { continue };
                tokio::spawn(async move {
                    let mut line = String::new();
                    if BufReader::new(conn).read_line(&mut line).await.is_ok() {
                        println!("{}", line.trim_end());
                    }
                    // Dropping the connection closes it.
                });
            }
        }
    }
    // Ctrl-C: Drop removes the value (the clean path).
    o.stop();
    println!("override removed");
}
