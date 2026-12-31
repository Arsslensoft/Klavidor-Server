//! `klavidor-cli opaque-epoch`: list, rotate, and purge versioned OPRF `ServerSetup` epochs.

use kemlock_app::MAX_OFFERED_EPOCHS;
use kemlock_app::ports::OpaqueEpochRepo;
use kemlock_crypto::opaque::OpaqueServer;
use kemlock_crypto::opaque2::Opaque2ServerSetup;
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::{OpaqueEpoch, OpaqueEpochStatus};
use kemlock_server::Config;
use kemlock_server::adapters::{seal_opaque_epoch, seal_opaque2_epoch};
use kemlock_server::backups::checked_server_key;
use kemlock_server::keys::{load_opaque_server, load_opaque2_server};
use kemlock_store_sql::SqlStore;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OpaqueEpochArgs {
    List,
    Rotate,
    Purge { epoch: u32, yes: bool },
}

pub(crate) fn parse_args(args: &[String]) -> Result<OpaqueEpochArgs, String> {
    let (sub, rest) = args.split_first().ok_or_else(|| {
        "opaque-epoch needs a subcommand: list, rotate or purge <epoch> --yes".to_owned()
    })?;
    match sub.as_str() {
        "list" if rest.is_empty() => Ok(OpaqueEpochArgs::List),
        "rotate" if rest.is_empty() => Ok(OpaqueEpochArgs::Rotate),
        "purge" => {
            let mut epoch: Option<u32> = None;
            let mut yes = false;
            for item in rest {
                if item == "--yes" {
                    yes = true;
                } else if epoch.is_none() {
                    let parsed: u32 = item
                        .parse()
                        .map_err(|_| format!("invalid epoch number {item:?}"))?;
                    if parsed == 0 {
                        return Err("epoch numbers start at 1".to_owned());
                    }
                    epoch = Some(parsed);
                } else {
                    return Err(format!("unexpected argument {item:?}"));
                }
            }
            let epoch = epoch.ok_or_else(|| "purge needs an <epoch> number".to_owned())?;
            Ok(OpaqueEpochArgs::Purge { epoch, yes })
        }
        _ => {
            Err("usage: klavidor-cli opaque-epoch <list | rotate | purge <epoch> --yes>".to_owned())
        }
    }
}

pub(crate) async fn run(config: &Config, cmd: OpaqueEpochArgs) -> u8 {
    let store = match kemlock_server::backups::open_store(config).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("klavidor-cli: database: {e}");
            return 1;
        }
    };
    let code = match keyed(&store, config).await {
        Ok(seal) => exec(&store, &seal, config, cmd).await,
        Err(e) => {
            eprintln!("klavidor-cli: {e}");
            1
        }
    };
    let _ = store.close().await;
    code
}

/// The seal the server works with. A key is never made here: the epochs would be sealed under one
/// the server doesn't have.
async fn keyed(store: &SqlStore, config: &Config) -> Result<ServerSeal, String> {
    let key = checked_server_key(config, store).await?;
    if store
        .rotation_under_way()
        .await
        .map_err(|e| e.to_string())?
    {
        return Err("a server key rotation is under way on this database".to_owned());
    }
    Ok(ServerSeal::new(&key))
}

async fn exec(store: &SqlStore, seal: &ServerSeal, config: &Config, cmd: OpaqueEpochArgs) -> u8 {
    let mut rows = match store.list_opaque_epochs().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("klavidor-cli: couldn't list opaque epochs: {e}");
            return 1;
        }
    };
    if rows.is_empty() {
        let initial = match load_opaque_server(&config.data_folder, seal) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("klavidor-cli: couldn't load initial opaque-setup: {e}");
                return 1;
            }
        };
        let initial2 = match load_opaque2_server(&config.data_folder, seal) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("klavidor-cli: couldn't load initial opaque2-setup: {e}");
                return 1;
            }
        };
        let meta = OpaqueEpoch {
            epoch: 1,
            status: OpaqueEpochStatus::Active,
            created_at: OffsetDateTime::now_utc(),
            retired_at: None,
        };
        let sealed = seal_opaque_epoch(seal, 1, &initial);
        let sealed2 = seal_opaque2_epoch(seal, 1, &initial2);
        if let Err(e) = store.put_opaque_epoch(&meta, &sealed).await {
            eprintln!("klavidor-cli: couldn't seed epoch 1: {e}");
            return 1;
        }
        if let Err(e) = store.put_opaque2_epoch(1, &sealed2).await {
            eprintln!("klavidor-cli: couldn't seed opaque2 epoch 1: {e}");
            return 1;
        }
        rows.push((meta, sealed));
    }

    match cmd {
        OpaqueEpochArgs::List => {
            for (meta, _) in &rows {
                let users = store
                    .count_users_in_opaque_epoch(meta.epoch)
                    .await
                    .unwrap_or(0);
                println!(
                    "epoch {}\t{}\taccounts={}",
                    meta.epoch,
                    meta.status.as_str(),
                    users
                );
            }
            0
        }
        OpaqueEpochArgs::Rotate => {
            // A sign-in asks about every epoch the server has loaded, and about 8 at most: a
            // ninth would leave the accounts on the oldest one unable to sign in.
            if rows.len() >= MAX_OFFERED_EPOCHS {
                let oldest = rows.iter().map(|(m, _)| m.epoch).min().unwrap_or(1);
                return refuse_ninth(store, oldest).await;
            }
            let now = OffsetDateTime::now_utc();
            let next_epoch = rows.iter().map(|(m, _)| m.epoch).max().unwrap_or(0) + 1;
            for (meta, _) in &rows {
                if meta.status == OpaqueEpochStatus::Active
                    && let Err(e) = store
                        .set_opaque_epoch_status(meta.epoch, OpaqueEpochStatus::Retiring, Some(now))
                        .await
                {
                    eprintln!(
                        "klavidor-cli: couldn't mark epoch {} retiring: {e}",
                        meta.epoch
                    );
                    return 1;
                }
            }
            let fresh = OpaqueServer::generate();
            let fresh2 = match Opaque2ServerSetup::generate(next_epoch) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("klavidor-cli: couldn't generate opaque2 epoch {next_epoch}: {e}");
                    return 1;
                }
            };
            let new_meta = OpaqueEpoch {
                epoch: next_epoch,
                status: OpaqueEpochStatus::Active,
                created_at: now,
                retired_at: None,
            };
            let sealed = seal_opaque_epoch(seal, next_epoch, &fresh);
            let sealed2 = seal_opaque2_epoch(seal, next_epoch, &fresh2);
            if let Err(e) = store.put_opaque_epoch(&new_meta, &sealed).await {
                eprintln!("klavidor-cli: couldn't store epoch {next_epoch}: {e}");
                return 1;
            }
            if let Err(e) = store.put_opaque2_epoch(next_epoch, &sealed2).await {
                eprintln!("klavidor-cli: couldn't store opaque2 epoch {next_epoch}: {e}");
                return 1;
            }
            println!(
                "rotated OPRF keyring to active epoch {next_epoch}; restart klavidor-server so active nodes pick it up"
            );
            0
        }
        OpaqueEpochArgs::Purge { epoch, yes } => {
            if !yes {
                eprintln!("klavidor-cli: refusing to purge epoch {epoch} without --yes");
                return 2;
            }
            let Some((meta, _)) = rows.iter().find(|(m, _)| m.epoch == epoch) else {
                eprintln!("klavidor-cli: epoch {epoch} does not exist");
                return 1;
            };
            if meta.status == OpaqueEpochStatus::Active {
                eprintln!("klavidor-cli: cannot purge the active epoch ({epoch}); rotate first");
                return 1;
            }
            let remaining = match store.count_users_in_opaque_epoch(epoch).await {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("klavidor-cli: couldn't count accounts in epoch {epoch}: {e}");
                    return 1;
                }
            };
            if remaining > 0 {
                eprintln!(
                    "klavidor-cli: refusing to purge epoch {epoch}: {remaining} account(s) still reference it"
                );
                return 1;
            }
            if let Err(e) = store.delete_opaque_epoch(epoch).await {
                eprintln!("klavidor-cli: couldn't delete epoch {epoch}: {e}");
                return 1;
            }
            println!("purged OPRF epoch {epoch}");
            0
        }
    }
}

/// Says why `rotate` adds no epoch, naming the oldest one and the accounts still on it.
async fn refuse_ninth(store: &SqlStore, oldest: u32) -> u8 {
    let accounts = match store.emails_in_opaque_epoch(oldest).await {
        Ok(accounts) => accounts,
        Err(e) => {
            eprintln!("klavidor-cli: couldn't list the accounts in epoch {oldest}: {e}");
            return 1;
        }
    };
    eprintln!(
        "klavidor-cli: the server has {MAX_OFFERED_EPOCHS} OPRF epochs, which is as many as a \
         sign-in can use, so none is added. Epoch {oldest} is the oldest."
    );
    if accounts.is_empty() {
        eprintln!(
            "No account is on it: remove it with `klavidor-cli opaque-epoch purge {oldest} --yes`, \
             then rotate again."
        );
    } else {
        eprintln!("These accounts are still on it:");
        for account in &accounts {
            eprintln!("  {account}");
        }
        eprintln!(
            "Ask each person to change their master password, which moves the account; signing \
             in alone isn't always enough. Enable a disabled account first. Delete only accounts \
             nobody needs. Then run `klavidor-cli opaque-epoch purge {oldest} --yes` and rotate \
             again."
        );
    }
    1
}
