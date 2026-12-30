# Listing files

What an app catalogue or a home server platform asks for when Klavidor Server is submitted to it. Take
the files and texts from here, so that every listing says the same thing.

| File | What it is |
|---|---|
| `icon.svg`, `icon.png` | The icon: a square SVG, and a 512 × 512 PNG with transparent corners. It works on light and dark backgrounds |
| `screenshots/` | Five pictures of the web vault, 1600 × 1000, with made-up data |
| `compose.yaml` | The smallest Compose file: one container, one volume, one port |

## Facts

| Field | Value |
|---|---|
| Name | Klavidor Server |
| Identifier | `klavidor-server` |
| Category | Security, or Password managers |
| Licence | AGPL-3.0-only |
| Price | Free. No paid plan |
| Source | https://github.com/Arsslensoft/Klavidor-Server |
| Documentation | https://github.com/Arsslensoft/Klavidor-Server/blob/main/docs/self-hosting.md |
| Problems and questions | https://github.com/Arsslensoft/Klavidor-Server/issues |
| Image | `ghcr.io/arsslensoft/klavidor-server`, tags `0.7` (the series) and `0.7.1` (one release) |
| Processors | amd64, arm64, arm/v7, arm/v6, 386, ppc64le, riscv64 |
| Port | 8080 (HTTP: the platform or a reverse proxy adds HTTPS) |
| Data | `/data`: the database, the files and `server.key` |
| User | 65532, not root. Any other works with `user:` if it can write to `/data` |
| Database | SQLite in `/data`. PostgreSQL or MySQL with `KEMLOCK_DATABASE_URL` |
| Health check | In the image. From outside: `GET /alive` answers 200 |
| Required setting | `KEMLOCK_DOMAIN`, the `https://` address people open |
| Default account | None. The first start writes a one-time setup code to the log |

## Texts

One line:

> Self-hosted, end-to-end encrypted server for the Klavidor password manager and authenticator.

Short:

> Klavidor Server keeps the vault of the Klavidor password manager and authenticator on your own
> machine. It syncs logins, one-time codes, passkeys and files between the mobile app, the browser
> extension and its built-in web vault, and shares them with family or a team. Everything is encrypted
> on your device before it reaches the server.

What it does:

- Syncs logins, one-time codes, passkeys, cards, notes and files.
- Shares vaults with family or a team, with a role for each person.
- Has a web vault and an admin console built in.
- Signs people in with a password, a passkey or single sign-on (OpenID Connect).
- Makes encrypted backups on a schedule.
- Runs as one small container, with SQLite by default.

## Say this in every listing

1. **It needs HTTPS.** Browsers turn off the encryption functions on a plain `http://` address, so the
   web vault does not open there. On a platform without HTTPS, link the
   [reverse proxy guide](../../docs/self-hosting.md#reverse-proxies).
2. **The first start needs the log.** The setup page asks for the code that the server wrote there.
3. **Back up `server.key` apart from the data.** If it is lost, people can't sign in any more.
4. **It works with Klavidor's own apps only.** It is not a server for other password managers.
5. **It has had no independent security audit yet.** Say so when a form asks.

Some catalogues want to know how AI tools were used, or accept only text that a person wrote. Read each
one's rules first. Parts of Klavidor Server are written with AI tools: say so when a form asks.
