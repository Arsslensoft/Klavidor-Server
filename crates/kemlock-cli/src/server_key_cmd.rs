//! `klavidor-cli server-key rotate`.

use kemlock_server::Config;
use kemlock_server::healthcheck::healthy;
use kemlock_server::rotate::{RotateOptions, Rotated, rotate_server_key};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerKeyArgs {
    options: RotateOptions,
}

const HELP: &str = "server-key takes: rotate (--dry-run | --yes) [--new-key-file <path>] [--force]";

const FORCED: &str = "--force: going ahead although the database may name a running server. If one \
                      is in fact still running, what it writes until it restarts can't be opened \
                      afterwards.";

pub(crate) fn parse_args(rest: &[String]) -> Result<ServerKeyArgs, String> {
    let Some((verb, rest)) = rest.split_first() else {
        return Err(HELP.to_owned());
    };
    if verb != "rotate" {
        return Err(HELP.to_owned());
    }
    let mut options = RotateOptions::default();
    let mut yes = false;
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dry-run" => options.dry_run = true,
            "--yes" => yes = true,
            "--force" => options.force = true,
            "--new-key-file" => match args.next() {
                Some(path) => options.new_key_file = Some(PathBuf::from(path)),
                None => return Err("--new-key-file needs a path".to_owned()),
            },
            _ => return Err(HELP.to_owned()),
        }
    }
    if options.dry_run == yes {
        return Err("server-key rotate needs either --dry-run or --yes".to_owned());
    }
    Ok(ServerKeyArgs { options })
}

fn print(done: &Rotated, dry_run: bool) {
    let report = &done.report;
    if dry_run {
        println!(
            "dry run: {} sealed values would move to a new key ({} are under it already)",
            report.resealed, report.already
        );
    } else {
        println!(
            "{} sealed values moved to the new key ({} were under it already)",
            report.resealed, report.already
        );
    }
    for what in &report.unreadable {
        println!("doesn't open with either key, left as it is: {what}");
    }
    for warning in &done.warnings {
        println!("warning: {warning}");
    }
    if dry_run {
        return;
    }
    if let Some(path) = &done.old_key_kept {
        println!(
            "the old key is in {}: backups made before now need it. Move it somewhere safe, away \
             from this machine.",
            path.display()
        );
    }
    if let Some(path) = &done.new_key_file {
        println!("{}", handing_over(&path.display().to_string()));
    }
    println!(
        "take a new backup, then start the servers. Signed-in apps renew their sessions by \
         themselves."
    );
}

/// How the server is given the new key, whose text is in `path`. A mounted secret is read-only,
/// so the rotation can't write it itself.
fn handing_over(path: &str) -> String {
    format!(
        "now give the server the new key, whose text is in {path}. Keep the old one for the \
         backups made before now. (docs/backups.md has each of these from start to end.)\n\
         - a key file of your own: KEMLOCK_SERVER_KEY_FILE={path}\n\
         - the setting itself: put the file's text in KEMLOCK_SERVER_KEY\n\
         - a Kubernetes Secret (names as your chart has them):\n    \
         kubectl -n <namespace> create secret generic <secret> --from-file=<key>={path} \
         --dry-run=client -o yaml | kubectl apply -f -\n    \
         then scale the server up again\n\
         - a Docker secret, with Compose: put the file where the secret's `file:` names it, then \
         docker compose up -d --force-recreate\n\
         - a Docker secret, in a swarm:\n    \
         docker secret create <new name> {path}\n    \
         docker service update --secret-rm <old name> --secret-add \
         source=<new name>,target=<old name> <service>\n\
         - a Podman secret: podman secret create --replace <name> {path}, then make the container \
         again"
    )
}

pub(crate) async fn run(config: &Config, args: ServerKeyArgs) -> u8 {
    let dry_run = args.options.dry_run;
    if !dry_run && healthy(config.port) {
        eprintln!(
            "klavidor-cli: a server answers on port {}: stop every server on this database first",
            config.port
        );
        return 1;
    }
    if !dry_run && args.options.force {
        eprintln!("klavidor-cli: {FORCED}");
    }
    match rotate_server_key(config, &args.options).await {
        Ok(done) => {
            print(&done, dry_run);
            0
        }
        Err(e) => {
            eprintln!("klavidor-cli: server-key rotate failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn rotate_needs_to_be_told_to_look_or_to_act() {
        assert!(parse_args(&args(&["rotate"])).is_err());
        assert!(parse_args(&args(&["rotate", "--dry-run", "--yes"])).is_err());
        assert!(parse_args(&args(&["print"])).is_err());
        let dry = parse_args(&args(&["rotate", "--dry-run"])).expect("parsed");
        assert!(dry.options.dry_run);
        let real = parse_args(&args(&["rotate", "--yes", "--new-key-file", "k"])).expect("parsed");
        assert_eq!(real.options.new_key_file, Some(PathBuf::from("k")));
        assert!(!real.options.force);
        let forced = parse_args(&args(&["rotate", "--yes", "--force"])).expect("parsed");
        assert!(forced.options.force);
    }

    #[test]
    fn a_key_from_a_setting_comes_with_the_steps_for_each_kind_of_secret() {
        let steps = handing_over("/data/next.key");
        for kind in ["Kubernetes", "Docker", "Podman", "KEMLOCK_SERVER_KEY_FILE"] {
            assert!(steps.contains(kind), "{kind}");
        }
        assert!(steps.contains("--from-file=<key>=/data/next.key"));
    }
}
