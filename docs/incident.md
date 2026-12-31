# If someone got into your server

For the person who runs a Klavidor server, after someone may have reached the machine, the
database, a backup or `server.key`.

## What a thief has, and what you can still do

Vault items are encrypted on people's devices, and the server never has the keys. Someone who has
the database alone sees email addresses, names, which spaces and devices exist, sizes and times,
and the event log. With `server.key` as well, they can also read the second-step secrets and the
mail and single sign-on passwords, and they can try master passwords against each account at their
own pace. A weak master password can then be guessed.

**Nothing you do on the server takes back what was copied.** A new key or a new password protects
what happens from now on. Passwords and other secrets that people stored in their vaults are safe
only as far as their master password is; where that is in doubt, they must change those passwords
at the websites themselves.

## 1. Close the way in

- Take the server off the network, or block the address it came from.
- Keep a copy of the machine's logs and disk for later, away from the machine.
- Find how they got in and close it: update the system and Klavidor, replace SSH keys and the
  database password, check the reverse proxy and what else runs on the host.
- If they may have changed the server itself, install it again from a release you verified
  (`docs/self-hosting.md`, "Verify what you downloaded") and restore the data into it. A server
  someone else controlled can serve the web vault with code of their own.

## 2. Replace the server's keys

Take a backup, stop every server on the database, then:

```bash
klavidor-cli server-key rotate --dry-run
klavidor-cli server-key rotate --yes
```

This seals everything under a new `server.key`. The key of access tokens is derived from it, so
every access token ends. `docs/backups.md`, "Replace `server.key`", says the rest, including what to do with the
old key. How to run these commands in a container, or on Home Assistant, is in the same file,
"The command-line tool".

With a key from `KEMLOCK_SERVER_KEY` or `KEMLOCK_SERVER_KEY_FILE`, add `--new-key-file <path>` and
point the setting at the new key now, before the next command: it refuses a key that doesn't open
what the database holds.

Then give the password exchange a new key:

```bash
klavidor-cli opaque-epoch rotate      # then restart the server
klavidor-cli opaque-epoch list        # how many accounts still use each epoch
```

Accounts move to the new epoch as people sign in or change their master password. Once `list` shows no account on an old one,
remove it with `klavidor-cli opaque-epoch purge <epoch> --yes`. Never delete the `opaque` or
`opaque2` files by hand: no password would work again.

A server keeps at most eight epochs, as many as one sign-in can use. With eight, `rotate` adds no
ninth: it names the accounts still on the oldest one. Ask each person to change their master
password, which moves the account; signing in alone isn't always enough. Enable a disabled account
first. Delete only accounts nobody needs. Then purge that epoch and rotate again.

Make a new backup key (`klavidor-cli backup keygen <file>`, `docs/backups.md`) if the identity file
was on the machine, and set `KEMLOCK_BACKUP_RECIPIENT` to it.

## 3. Replace the secrets the server holds for others

Change each of these where it was issued, then enter the new value in the console or the
environment:

- the SMTP password;
- the single sign-on client secret;
- the access keys of S3 buckets (files and backups);
- the database password;
- push credentials (APNs keys), and the push relay registration if you use it;
- the TLS key of the reverse proxy.

With federation, open the console's security page for peers and choose **Rotate identity key**. If
a peer may be affected, choose **Revoke and pair again** for it, and tell the person who runs it:
their copy of a vault is as exposed as yours.

## 4. Sign everyone out

In the console, under users, choose **Sign out everywhere** for each account. Administrators go
first. Remove any account you do not recognise, and check the list of administrators.

## 5. Tell people, and what they should do

Say what happened and when, and ask each person, in this order:

1. Change the master password. Use a long one that is used nowhere else.
2. In account security, replace the vault key.
3. Set up the second step again: its secret was readable with `server.key`. You can remove the old
   one with **Reset two-step** in the console.
4. Look through their devices, passkeys, emergency contacts and Sends, and remove what they do not
   know.
5. Change the passwords stored in the vault at each website, starting with email, banks and
   anything that can reset other passwords. This is the step that protects them if their master
   password is guessed later.
6. Make a new recovery kit and destroy the old one.

## 6. Afterwards

- Keep `server.key` apart from the data (`docs/self-hosting.md`, "Keep server.key apart").
- Delete old copies of the database and old backups once you no longer need them.
- Look at the event log for what was done while they had access.
