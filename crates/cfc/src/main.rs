//! Colony Firewall Control - CLI control tool.

mod blocked;
mod commands;
mod confinement;
mod error;
mod events;
mod humantime;
mod inbound;
mod live;
mod output;
mod prompts;
mod rules;
mod status;
mod tty;

/// `cfc log | head` closes the pipe after ten lines, and `println!` panics at
/// the next one. Ends as a program does that the signal ends. SIGPIPE itself
/// stays off, or a daemon that closes its socket would end cfc without a word.
fn end_quietly_on_a_closed_pipe() {
    const ENDED_BY_SIGPIPE: i32 = 128 + 13;
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let why = panic.payload_as_str().unwrap_or_default();
        if why.contains("Broken pipe") {
            std::process::exit(ENDED_BY_SIGPIPE);
        }
        report(panic);
    }));
}

fn main() {
    end_quietly_on_a_closed_pipe();
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("__cfc_application_gate")) {
        let id = args.next();
        let result = match (id.as_deref().and_then(std::ffi::OsStr::to_str), args.next()) {
            (Some(id), None) => confinement::gate(id),
            _ => Err(anyhow::anyhow!("invalid application gate invocation")),
        };
        // The unit sends this stream to the journal; the launcher points there.
        if let Err(error) = result {
            eprintln!("cfc: {}", output::terminal_safe(&format!("{error:#}")));
        }
        std::process::exit(confinement::GATE_REFUSED);
    }
    commands::cli_main();
}
