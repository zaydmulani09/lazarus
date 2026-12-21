mod core;
mod fds;
mod manifest;
mod modules;
mod plan;
mod ptrace;
mod restore;
mod inspect;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "inspect" {
        inspect::inspect(&args[2], plan::Mode::Auto).unwrap();
        return;
    }
    let opts = restore::Opts {
        core: args[1].clone(),
        manifest: None,
        fds: args[2..].to_vec(),
        mode: plan::Mode::Auto,
        same_pid: None,
        stdio_inherit: false,
        lazy: false,
        retval: 0,
        verbose: true,
        dry_run: false,
        keep_sigpipe: false,
        wait: std::env::var("LZ_WAIT").is_ok(),
        stolen: vec![],
        quiet: false,
    };
    if let Err(e) = restore::restore(&opts) {
        eprintln!("lazarus: {e:#}");
        std::process::exit(1);
    }
}
