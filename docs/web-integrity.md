# The signed web vault

The web vault is code the server sends to the browser each time, so a server that was taken over can
send other code, and that code can read a password as it is typed. A release signs a list of the web
vault's files, so that something that does not come from the server, the Klavidor browser extension,
can compare what a server sends with what was released.

## What this does and does not show

- A match shows that the files the extension was sent are the released ones.
- The server can answer the extension differently from the page you opened. Nothing run by the server
  can rule that out.
- The pages the API renders itself (the passkey connector, the sign-up pages) are not part of the web
  vault and are not covered.
- A release made without the signing keys, the `edge` and `testing` images and a server you build
  yourself are not signed. The extension says it cannot check them.

## The two files

Both are at the root of the server's web vault.

`/web-manifest.json`:

```json
{
  "version": 1,
  "release": "0.6.0",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "files": {
    "assets/index-Ab12Cd34.js": { "sha256": "<hex>", "sha384": "<base64>" },
    "index.html": { "sha256": "<hex>", "sha384": "<base64>" }
  }
}
```

`files` holds every file of the web build, by its path from the root, with the hashes of its bytes as
they are once any `Content-Encoding` is undone. `web-manifest.json`, `web-manifest.sig.json`,
`web-build.json` and the compressed copies are not listed.

`/web-manifest.sig.json`, in signed releases only:

```json
{ "keyId": "<32 hex characters>", "ed25519": "<base64>", "mldsa65": "<base64>" }
```

Both signatures are over the same bytes: the ASCII text `klavidor-web-manifest-v1` followed by one
line feed, then the bytes of `web-manifest.json` exactly as served. `ed25519` is Ed25519 (RFC 8032).
`mldsa65` is ML-DSA-65 (FIPS 204, pure, with an empty context). A manifest is accepted only when both
verify.

`keyId` is the first 32 hex characters of the SHA-256 of the raw Ed25519 public key (32 bytes)
followed by the raw ML-DSA-65 public key (1952 bytes). Base64 is the standard alphabet with padding.

## Public keys

The keys that may sign a release, one line each, as `make-web-manifest-keys.mjs` prints them. The
extension carries the same lines.

```text
(none yet)
```

## Making and rotating the keys

The private keys are the owner's. They are made once, on the owner's machine, and stored in the
`web-signing` environment of the repository, which only version tags can use and which asks for a
reviewer (`tools/repo-settings.sh`).

1. `node .github/scripts/make-web-manifest-keys.mjs <new folder>`
2. Add the printed line above, and to the extension, and merge both.
3. Store the two private keys with the `gh secret set` commands it prints.

To change keys, add the new line beside the old one, release the extension with both, then replace the
secrets. Remove the old line once no supported server release was signed with it.

While the secrets are missing, a release goes on unsigned: the workflow warns and the release notes
say so. With the secrets set, a manifest that does not match the files, the version or the commit, or a
key that is not listed above, stops the release.

## How a release is signed

`release.yml` builds the web vault once (the `web-dist` job, which holds no secret). The `web-sign`
job, in the `web-signing` environment, installs nothing and runs
`.github/scripts/sign-web-manifest.mjs`, which checks every file against the manifest and signs it.
The tag's version must be the one in `web/package.json`, a pre-release suffix included, or the release
stops there, signed or not: a release candidate such as `-rc.1` needs its own version bump.
Every platform's binary then embeds that build and its signature. The two files are also assets of the
GitHub release, which is where `tools/verify.sh` takes the signature from when it rebuilds a tag.
