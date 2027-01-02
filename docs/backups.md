# Backups and restore

A backup is one archive, encrypted in the [age](https://age-encryption.org) format to a key you hold, with
every row of the database, the sealed secrets of the data folder, `config.json`, the configuration
file and the attachments kept on disk. It works the same on SQLite, PostgreSQL and MySQL.

Two things are never in it, so keep them yourself:

- **`server.key`** (or the value of `KEMLOCK_SERVER_KEY`). It opens the server's secrets and
  authenticates the archive. Store it somewhere else than the backups.
- **The identity file**, the private half of the backup key. Without it no archive opens.

Attachments and Sends kept in an S3 bucket (`KEMLOCK_BLOB_*`) are not copied into the archive:
back the bucket up with its own versioning or replication.

### A restore without `server.key`

The password records, the wrapped vault keys and the sealed copies of Secret Keys are kept in the
database under `server.key`, and so are the second-step secrets and the mail and single sign-on
secrets. Without it they can't be read, by you or by anyone else who has the archive or the
database: no account can sign in with its password, and there is no way to make the records again
from what is left. Vaults are still there, as ciphertext, for whoever can open them another way: a
recovery kit, a passkey that unlocks the vault, or a device that still holds the vault. Treat
losing `server.key` as losing every account's password sign-in.

### What can still be read without `server.key`

Sealing changes the rows as they are now. Copies of what they held before are not changed:

- On SQLite the copy taken before the upgrade that began sealing
  (`/data/backups/pre-<version>.sqlite3`) holds the records unsealed until it is deleted, 14 days
  later. Delete the `pre-*` files sooner, once you know the upgrade works and you won't go back.
- PostgreSQL keeps old row versions until they are vacuumed, and in its write-ahead log; MySQL keeps
  them in its undo and binary logs. `VACUUM FULL` (PostgreSQL) and purging the binary logs (MySQL)
  remove them there, not from copies already made of those files.
- Dumps, disk snapshots and backup archives made before the upgrade hold them unsealed.

After a new `server.key` it is the same with the old one: what those places keep still opens with
it.

### Replace `server.key`

If someone may have read the key, give the server a new one. Take a backup, stop every server on
the database, then:

```bash
klavidor-cli server-key rotate --dry-run   # says what would move, and changes nothing
klavidor-cli server-key rotate --yes
```

Everything the database and the data folder keep sealed moves to the new key, in one transaction.
The data folder's files keep their owner and mode, so the command can be run as root or as the
server's user. Before anything changes it checks that it can write them that way. The key files must
be plain files: one that is a symbolic link stops the command, and no setuid, execute or
other-user bit is kept. A second rotation on the same data folder is refused while one runs.

A running server says so in the database every half minute, and the rotation refuses while one has
said so in the last three minutes. After a server was killed or lost power, wait that long, or add
`--force` if you are sure that none is running: what a server that is still running writes until it
restarts can't be opened afterwards. A server does not start while a rotation is under way. Servers
of a release before this one don't say that they run, so stop those by hand.

If it stops half way, both keys are kept and the message says what to run: put right what stopped
it and run that command again. Until it finishes, the server does not start. A dry run keeps
nothing, but like every `klavidor-cli` command it brings the database up to this release first. If
the message says the database is still under the old key, you may instead give up by deleting
`server.key.new`.

Where the key comes from `KEMLOCK_SERVER_KEY` or `KEMLOCK_SERVER_KEY_FILE`, add
`--new-key-file <path>`: the new key is written there, or read from there if you made it already
(`openssl rand -hex 32`), and you give it to the server before you start it again. The path may be a
link, as a mounted secret's files are, on a read-only mount or in a folder outside the data folder
that only root or whoever runs the command can write in; anywhere else name the file itself. A
file the rotation makes is readable by the server's user alone, or by its group too where the old
key file was; if it can't be given to that user it stays with whoever ran the command, and the
output says so. Don't call it `server.key.new`: the server takes that for a rotation that stopped.

Backups made before the change still need the old key. It is kept beside the new one as
`server.key.old-<time>`; move it somewhere safe, away from the machine, and delete it when the
last backup made under it is gone. To restore such a backup, stop the server, move the new
`server.key` aside (or point the setting back at the old key), restore with
`--server-key <the old key>`, then rotate again. A new key does not take back what someone already
copied: they can still open the old records with the old key.

### When the key is a mounted secret

A mounted secret is read-only, so the rotation can't put the new key where the old one is. Make the
new key yourself, give the rotation both, then put the new one in the secret. Keep a copy of the
old key first: backups made before now need it. `kemlock-tools` is the image of
[the command-line tool](#the-command-line-tool).

**Kubernetes** (the Helm chart's `serverKey.existingSecret`):

```bash
(umask 077; openssl rand -hex 32 > next.key)
kubectl create secret generic kemlock-next-key --from-file=next.key
kubectl scale deployment <release> --replicas=0
kubectl apply -f rotate.yaml && kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/kemlock-rotate
kubectl logs kemlock-rotate
kubectl create secret generic <secret> --from-file=server-key=next.key \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl scale deployment <release> --replicas=<as before>
kubectl delete pod kemlock-rotate && kubectl delete secret kemlock-next-key && rm next.key
```

`rotate.yaml` is one pod with what the server's pod has: the same variables, the data volume (leave
it out if the release has none) and the key's Secret. Push `kemlock-tools` to a registry the
cluster reads.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: kemlock-rotate
spec:
  restartPolicy: Never
  securityContext: { runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532 }
  containers:
    - name: rotate
      image: <registry>/kemlock-tools
      command: ["/usr/local/bin/klavidor-cli"]
      args: ["server-key", "rotate", "--yes", "--new-key-file", "/keys/next.key"]
      env:
        - { name: KEMLOCK_DATA_FOLDER, value: /data }
        - { name: KEMLOCK_SERVER_KEY_FILE, value: /run/server-key/server.key }
        # and every other KEMLOCK_* variable of the server, the database URL among them
      volumeMounts:
        - { name: data, mountPath: /data }
        - { name: server-key, mountPath: /run/server-key, readOnly: true }
        - { name: next-key, mountPath: /keys, readOnly: true }
  volumes:
    - name: data
      persistentVolumeClaim: { claimName: <release> }
    - name: server-key
      secret:
        secretName: <secret>
        items: [{ key: server-key, path: server.key }]
    - name: next-key
      secret: { secretName: kemlock-next-key }
```

**Docker** with Compose, the key in `./secrets/server.key` as `compose.yaml` suggests:

```bash
(umask 077; openssl rand -hex 32 > secrets/next.key) && sudo chown 65532 secrets/next.key
docker compose stop
docker run --rm -v ./kemlock-data:/data -v ./secrets:/run/secrets:ro \
  -e KEMLOCK_SERVER_KEY_FILE=/run/secrets/server.key \
  --entrypoint /usr/local/bin/klavidor-cli kemlock-tools \
  server-key rotate --yes --new-key-file /run/secrets/next.key
sudo cp secrets/server.key secrets/server.key.old
sudo cp secrets/next.key secrets/server.key   # keeps the owner and mode server.key had
sudo rm secrets/next.key
docker compose up -d --force-recreate
```

In a swarm a secret can't be changed: run the rotation the same way on the node that has the data,
then `docker secret create <new name> secrets/next.key` and `docker service update --secret-rm
<old name> --secret-add source=<new name>,target=server.key <service>`.

**Podman** (the Quadlet unit's `Secret=`):

```bash
(umask 077; openssl rand -hex 32 > next.key)
podman secret create kemlock-next-key next.key
systemctl --user stop kemlock
podman run --rm -v kemlock-data:/data \
  --secret kemlock-server-key,type=mount,target=server.key,uid=65532,gid=65532,mode=0400 \
  --secret kemlock-next-key,type=mount,target=next.key,uid=65532,gid=65532,mode=0400 \
  -e KEMLOCK_SERVER_KEY_FILE=/run/secrets/server.key \
  --entrypoint /usr/local/bin/klavidor-cli kemlock-tools \
  server-key rotate --yes --new-key-file /run/secrets/next.key
podman secret create --replace kemlock-server-key next.key
systemctl --user start kemlock
podman secret rm kemlock-next-key && rm next.key
```

`kemlock-data` is the volume of `deploy/podman/kemlock-data.volume`. Add the database's settings and
network to any of these when it is PostgreSQL or MySQL.

## Turn backups on

Make a backup key on a machine of your own, or anywhere `klavidor-cli` runs:

```bash
klavidor-cli backup keygen kemlock-backup-identity.txt    # keep this file away from the server
```

It writes the secret half to the file, which must not exist yet, and prints the public half,
`klavidor1-backup-…`. That key is hybrid, ML-KEM-1024 and X25519, so an archive somebody copies
today stays closed to a quantum computer later. The server holds only the public half and cannot
open its own archives.

An age key (`age1…`) protects against today's computers only, so the admin console and first
set-up no longer take a new one. One that is already in use keeps working, whether it was saved in
the console or comes from `KEMLOCK_BACKUP_RECIPIENT` or `--recipient`: backups go on, the server's
log and `klavidor-cli` warn, and archives made to it stay readable with it. Replace it with a key
made as above, and keep the age identity file while an archive made to it is left.

An archive made to a `klavidor1-backup-…` key is opened by `klavidor-cli restore` and not by the
`age` tool. It starts with the line `klavidor-backup/1`, then four bytes of length, then a sealed
box holding the passphrase of the age file that follows. A release older than the one that added
this key can't restore such an archive.

Then, in the admin console (Settings, Backups) or with variables:

| Setting | Default | Meaning |
|---|---|---|
| `KEMLOCK_BACKUP_SCHEDULE` | `off` | `nightly` (03:00 UTC) or `6h` (03:00, 09:00, 15:00, 21:00 UTC) |
| `KEMLOCK_BACKUP_RECIPIENT` | | the public key of the backup key, `klavidor1-backup-…` (an `age1…` key in use still works) |
| `KEMLOCK_BACKUP_KEEP` | `30` | 7, 14 or 30 archives |
| `KEMLOCK_BACKUP_DEST` | `<data folder>/backups` | a folder, or `s3://bucket/prefix` |

A bucket also needs `KEMLOCK_BACKUP_S3_ACCESS_KEY_ID` and `KEMLOCK_BACKUP_S3_SECRET_ACCESS_KEY`,
and takes `KEMLOCK_BACKUP_S3_ENDPOINT`, `KEMLOCK_BACKUP_S3_REGION` (default `us-east-1`) and
`KEMLOCK_BACKUP_S3_PATH_STYLE` (default `true`). A folder inside the data folder is lost with the
disk it is on: send backups to another machine or a bucket.

Only the archives this server wrote count when old ones are pruned. The names are kept in the
database; the first run after an upgrade takes in the archives already at the destination. Any
other file, including one whose name is dated ahead of the clock, is left where it is, and the log
says so. Anyone who can write to the destination can still delete what is there, so give it a
bucket or a share that keeps earlier versions.

A scheduled backup that fails is tried twice more, five minutes apart, and a server that was off
when one was due makes it a couple of minutes after it starts. On PostgreSQL and MySQL an archive
is also written before an upgrade migrates the database, when a recipient is set.

## The command-line tool

`klavidor-cli` reads the same variables as the server and needs the same database and data folder.
It is in every release archive (`klavidor-server-<version>-<target>.tar.gz`), and in the `tools` target of
the image, which is not published: build it from a checkout with
`tools/third-party-notices.sh` and then
`docker build -f docker/Dockerfile --target tools -t kemlock-tools .`:

```bash
docker run --rm -v ./kemlock-data:/data \
  --entrypoint /usr/local/bin/klavidor-cli kemlock-tools <command>
```

The image runs as user 65532. Where the server runs as another, add `--user` with the same one, or
the command can't read the data: `--user 99:100` for the Unraid template, `--user 568:568` for
TrueNAS, and whatever you set yourself.

Give it what the server has: every `KEMLOCK_*` variable you set (`-e` or `--env-file`), the key
file mounted at the same path when `KEMLOCK_SERVER_KEY_FILE` names one, and `--network` of the
database when it is PostgreSQL or MySQL. For `server-key rotate --new-key-file /keys/<file>` mount
a folder at `/keys` that the image's user (65532) can write. The container has a network of its
own, so it can't see a running server by its port: stop the server first for the commands that need
it stopped.

A binary run on the host instead needs `KEMLOCK_DATA_FOLDER` pointing at the data folder, the
other `KEMLOCK_*` variables the server has, and to run as the user that owns the files (65532 for
the image) or as root. With the systemd unit's `LoadCredential`, the key file is root's, so run it
as root and name the file:

```bash
sudo env KEMLOCK_DATA_FOLDER=/var/lib/kemlock KEMLOCK_SERVER_KEY_FILE=/etc/kemlock/server.key \
  klavidor-cli server-key rotate --yes --new-key-file /etc/kemlock/server.key.next
```

and then put the new file where `LoadCredential` reads it, keeping the old one.

The Home Assistant add-on carries the server alone, without `klavidor-cli`, and keeps its files
where other add-ons can't reach them. Running a command there needs access to the host: stop the
add-on and run the `klavidor-cli` of the release archive against the add-on's `data/kemlock` folder,
as uid 10001 or root. We have not tried this.

## Take one now

```bash
klavidor-cli backup
klavidor-cli backup --to /mnt/nas/kemlock --recipient klavidor1-backup-…
```

The server may be running.

## Check that it restores

```bash
klavidor-cli restore --check <archive> --identity kemlock-backup-identity.txt --server-key server.key
```

This restores into a scratch folder, starts a read-only server there, checks it answers and removes
it. It touches nothing of the running server. Add `--record` to show the result in the console. Do
it after setting backups up, and again from time to time.

## Restore

`<archive>` is a file: fetch it from the bucket first.

1. Stop the server, every replica of it.
2. Give the tool the same configuration the server has (and, for PostgreSQL or MySQL, an existing
   database, which may be empty).
3. Run

   ```bash
   klavidor-cli restore <archive> --identity kemlock-backup-identity.txt \
     --server-key server.key --yes
   ```

4. Start the server.

The restore replaces every table in one transaction, then puts back the files. It refuses an archive
whose authentication code is missing or wrong (`--allow-unauthenticated` takes one made before
archives carried a code; check it with the drill first).

If a restore is cut off (a power cut, a stopped container) or can't put a file in its place, it
leaves `restore.unfinished` in the data folder and the server doesn't start: the rows and the key
files may not belong together. Once the rows are back the database says so too, so another server
on it with a data folder of its own doesn't start either. Run the same restore again; `restore
--pre-migration` does not stand in for a restore of an archive.

A restore brings the server back as it was when the archive was made, so whatever was taken away
since is back: an account disabled or removed, a member taken out of a space, a passkey or a
two-step method removed, a trusted device whose copy was removed, a password changed. Check these
after a restore and do them again. Because a device or an agent may have been signed out since, a
restore ends every session: every device signs in again, and every agent has to be paired again.

Every device reads everything again after a restore, because it may have seen changes the archive
doesn't have. A device that holds newer signed records than the restored server asks its owner
before going back to them. Both depend on `klavidor-cli restore`: a volume snapshot or a database
dump put back by hand does not tell devices anything, and they can miss later changes. Restore from
an archive where you can.

## Go back after an upgrade

A release that has migrated the database can't be followed by an older one (see "Upgrades" in
[self-hosting.md](self-hosting.md)). On SQLite:

```bash
klavidor-cli restore --pre-migration <the version you upgraded to> --yes
```

puts the copy taken before that upgrade back and moves the database it replaces to
`backups/replaced-<time>.sqlite3`. On PostgreSQL and MySQL, restore the
`kemlock-premigration-…` archive with the previous release's `klavidor-cli` into an empty database.
