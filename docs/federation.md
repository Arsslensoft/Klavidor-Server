# Klavidor federation formats, version 1

This file fixes the bytes two Klavidor Servers agree on when they federate: the signed descriptor,
the post-quantum session handshake, sealed frames, pairing, and the records that replicate vaults.
`kemlock-federation` implements it, and `test-vectors/federation-*.json` (CC0) pin each format with
generated vectors. Change a format here only with a new version label: released bytes never change.

The design behind it is "Klavidor Server: design and architecture", Federation and replication, and
its Decisions table: federation is open to any operator, every vault is Local by default, files over
50 MB are fetched on first use, the two event-log switches (Send and Pull) are off by default,
padding is on by default, and servers never share `rsa_key.pem`.

## Conventions

- `‖` is concatenation. `u8`, `u16be`, `u32be`, `u64be` are unsigned big-endian integers.
- `lp(x)` is `u32be(len(x)) ‖ x`, as in `docs/crypto.md`. Labels are ASCII strings in double quotes,
  used as bytes with no terminator.
- UUIDs (server ids, item ids) are their 16 raw bytes. An owner is `u8(type) ‖ uuid`, 17 bytes, as in
  `docs/crypto.md` (`0x01` user, `0x02` space).
- Times are Unix seconds, except a change record's write time, which is Unix milliseconds, and HLC
  times, which are `u64`: milliseconds in the high 48 bits and a logical counter in the low 16.
- HKDF is HKDF-SHA256 (RFC 5869). Every expansion here asks for at most 32 bytes, so
  `HKDF-Expand(prk, info, L)` is the first `L` bytes of `HMAC-SHA256(prk, info ‖ 0x01)`, and
  `HKDF-Extract(salt, ikm)` is `HMAC-SHA256(salt, ikm)`.
- `kx1` and `sig1` are the suites of `docs/crypto.md`: ML-KEM-1024 + X25519 and ML-DSA-65 + Ed25519.
  `sig1(ctx, m)` is a signature over `"kemlock/v1/sig1" ‖ lp(ctx) ‖ lp(m)`, 3373 bytes.
- A decoder checks every length before it decrypts or verifies anything, and refuses unknown
  versions, unknown fields and trailing bytes.

### Deterministic CBOR, and why

Every structured message is deterministic CBOR (RFC 8949 section 4.2.1) restricted to unsigned
integers, byte strings, text strings, arrays and maps whose keys are unsigned integers. There are
no floats, tags, simple values (booleans are the integers 0 and 1), negative numbers or indefinite
lengths. The encoder writes the shortest head for every integer and length and sorts map keys
ascending; a decoder refuses a longer head, an unsorted or repeated key, a nesting deeper than 6, a
count larger than the bytes left, text that is not UTF-8 and trailing bytes.

Why CBOR rather than canonical JSON (RFC 8785): the messages carry kilobytes of binary (keys of 1600
and 1984 bytes, signatures of 3373 bytes, ciphertexts) that JSON would have to base64 and a verifier
would then have to re-serialise to check a signature. With CBOR every signed object is a byte string
inside an envelope and the signature covers those exact bytes, so nothing is ever re-encoded;
integer keys give one ordering with no locale or Unicode-normalisation questions; and the subset's
parser is about 150 lines, which is what a fuzz target wants. A decoder still re-encodes what it
parsed and compares, so one record has exactly one encoding.

### The signed envelope

```
envelope = CBOR { 0: body (bytes), 1: signature (bytes, 3373) }
signature = sig1(context, body)
```

Which `sig1` context and which key sign a body is fixed per object (below). The reply of the
handshake is the one exception: its signature covers the transcript hash, not the body.

## Suites

A suite is named by an ASCII string. Descriptors and hellos carry names, so a name this build has
never heard of can be carried, hashed into the transcript and skipped.

| Suite | Exchange | Frames | Signatures | Preferred by |
| --- | --- | --- | --- | --- |
| `kfed1-mlkem1024x25519-aes256gcm` | ML-KEM-1024 + X25519 (`kx1`) | AES-256-GCM | ML-DSA-65 + Ed25519 (`sig1`) | Servers with AES instructions |
| `kfed1-mlkem1024x25519-chacha20poly1305` | `kx1` | ChaCha20-Poly1305 | `sig1` | Servers without them (Raspberry Pi 4) |
| `kfed1-mlkem1024p384-aes256gcm` | ML-KEM-1024 + ECDH P-384 | AES-256-GCM | ML-DSA-65 + ECDSA P-384 | FIPS images |

Every suite is post-quantum and authenticated; nothing weaker exists to fall back to.

**Choosing.** The connecting server reads the other's descriptor and takes the first suite in that
list that it also supports and that its build implements. A name it doesn't know is skipped, never
approximated. With no match the connection fails, and the error says whether a known suite was
refused only because it isn't implemented. The responder repeats the choice from the two lists in
the hello and refuses a hello that picked another.

**The FIPS suite is defined and refused.** The id is reserved so descriptors can list it, but this
build does not implement it: the P-384 hybrid exchange key and the ECDSA P-384 signatures have no
encoding or code yet. The ML-KEM seed is not the obstacle: `kemlock-crypto` expands it on
RustCrypto's `ml-kem` for that one step on every backend, and a FIPS build runs ML-DSA on
RustCrypto too, outside the FIPS module ("Crypto library" in `crypto.md`). A server
whose only common suite is this one fails with "not available in this build". It will get its own
exchange-key and signature encodings (P-384 points, ECDSA) when it is implemented; no byte of the
suites above changes.

## The descriptor

Published at `GET /fed/v1/descriptor` and `GET /.well-known/kemlock-federation` as an envelope
(media type `application/vnd.kemlock.federation-descriptor+cbor`). The body is:

| Key | Field | Value |
| --- | --- | --- |
| 0 | version | `1` |
| 1 | server id | 16 bytes |
| 2 | identity key | `sig1` public key, 1984 bytes. Pinned by every peer at pairing |
| 3 | KEM key | `kx1` public key, 1600 bytes. Replaced every 30 days |
| 4 | suites | array of at most 16 texts of at most 64 bytes, most preferred first |
| 5 | addresses | array of at most 8 texts of at most 256 bytes, base URLs |
| 6 | operator | text of at most 128 bytes, shown in the peer's console: `KEMLOCK_OPERATOR_NAME`, or `Kemlock Server` for a server with none, which the console shows as not named |
| 7 | not before | Unix seconds |
| 8 | not after | Unix seconds |

- The signature is `sig1("federation-descriptor", body)` by the identity key in field 2: a
  descriptor is self-signed, and a verifier compares field 2 with the key it pinned.
- Valid when `not_before - 300 <= now <= not_after` and `not_after - not_before <= 37 days` (the
  30-day KEM rotation plus a week of overlap). 300 seconds is the clock skew every check allows.
- `kem key id = SHA-256("kemlock/v1/fed/kem-key" ‖ kem key)`, 32 bytes. A hello names the KEM key
  it encapsulates to by this id, so a server holding the old and the new key during a rotation knows
  which to use.
- A different identity key from the pinned one is a key mismatch (below), never a rotation.

**Addresses.** An address is a plain base URL: `http` or `https`, a host, optionally a port and a path
prefix, and no user name, password, query or fragment (a request path is joined to the URL as a path,
so no address can reach a different URL than the one asked for). A descriptor's addresses are chosen
by the peer, and this server connects to them (a probe every minute, a visit, the peer's page in the
console, key records, the session), so they are checked before each connection:

- The addresses the admin chose, which are the one typed at pairing and any approved later
  (`peer_trusted_addresses`), may be `http` and may name a private network. The addresses a peer's
  descriptor lists are the peer's say, even at pairing and on the side that only showed the code. One
  of the admin's that this server dials stays first when a descriptor is read, whether the peer
  lists it or not; approving other addresses replaces the list.
- Any address of a peer that is refused by these rules puts the peer's addresses in the admin's list
  of address changes (the one a rotation's new addresses wait in), and approving it there trusts
  them. Peers paired before this rule start with none trusted, so a peer on a private network is
  listed the first time it is dialled.
- Any other address, one a later descriptor lists or a rotation brings, must be `https` and must resolve
  to public addresses only: loopback, private, link-local (the cloud metadata address included),
  carrier-grade NAT, documentation, multicast, reserved ranges and IPv6 addresses that carry one of
  them are refused, and one private answer refuses the whole name. The connection then goes to
  exactly the addresses that were checked, so a second lookup can't answer differently.
- Answers are read with a running cap (128 KiB for a descriptor or a pairing message), redirects are
  not followed, and the proxy variables of the environment are not used (a proxy resolves names
  itself, past the addresses checked).

## The handshake

Server A (the initiator) has fetched B's descriptor and checked it against B's pinned key.

### Hello (A to B)

An envelope signed by A's identity key with context `"federation-hello"`. The body:

| Key | Field | Value |
| --- | --- | --- |
| 0 | version | `1` |
| 1 | initiator id | 16 bytes |
| 2 | responder id | 16 bytes |
| 3 | responder KEM key id | 32 bytes |
| 4 | ephemeral key | `kx1` public key, 1600 bytes, fresh |
| 5 | encapsulation to B's KEM key | `kx1` ciphertext, 1600 bytes; its secret is `ss_B` |
| 6 | initiator suites | A's list, as in A's descriptor |
| 7 | responder suites | B's list, as in the descriptor A read |
| 8 | chosen suite | a name |
| 9 | nonce | 32 random bytes |
| 10 | timestamp | Unix seconds |
| 11 | initiator descriptor | A's signed descriptor, the envelope bytes |

B checks, in this order and before any KEM work: the message is at most 64 KiB and parses; it is
addressed to B; A's descriptor is A's (field 1) and verifies against the identity key B pinned for A
(a different key is a key mismatch, an unknown server is refused); the hello's signature verifies
under that key; the timestamp is within 300 seconds of B's clock; field 7 equals B's current list and
field 6 equals A's descriptor's list; and the chosen suite is what the rule above gives for those two
lists. Then it decapsulates field 5 with the KEM key field 3 names, and only then records the nonce:
a nonce seen in the last 5 minutes is a replay. One server is answered for 300 hellos a
minute, so it can't fill the cache of nonces, which every peer shares. Hellos that fail these checks
are counted by the address they came from (an IPv6 one by its `/64`): after 20 in a minute that
address's hellos are refused unread, and after 600 from all addresses together so are those of every
address no hello has held from since the server started.

### Reply (B to A)

An envelope whose body is below and whose signature is
`sig1("federation-reply", th)` by B's identity key, where `th` is the transcript hash.

| Key | Field | Value |
| --- | --- | --- |
| 0 | version | `1` |
| 1 | responder id | 16 bytes |
| 2 | initiator id | 16 bytes |
| 3 | session id | 16 random bytes |
| 4 | encapsulation to A's ephemeral key | 1600 bytes; its secret is `ss_E` |
| 5 | encapsulation to A's KEM key | to the KEM key in A's descriptor, 1600 bytes; `ss_A` |
| 6 | suite | the chosen suite |
| 7 | nonce | 32 random bytes |
| 8 | timestamp | Unix seconds |
| 9 | hello hash | `SHA-256(hello envelope bytes)` |

### Transcript and keys

```
th  = SHA-256("kemlock/v1/fed/transcript" ‖ lp(hello envelope bytes) ‖ lp(reply body))
prk = HKDF-Extract(salt = th, ikm = ss_B ‖ ss_E ‖ ss_A)                        (96 bytes in)
```

A checks the reply (names, suite, hello hash, timestamp within 300 seconds, signature under B's
pinned key), decapsulates fields 4 and 5 with its ephemeral and KEM private keys and derives the
same `prk`. Both signatures cover the transcript, so both suite lists, both descriptors, the
nonces and the KEM choices are authenticated, and a downgrade needs a signature to forge.

| Label | Derives |
| --- | --- |
| `"kemlock/v1/fed/chain" ‖ u8(dir)` | A direction's first chain key from `prk` (32 bytes). `dir` 1 is initiator to responder, 2 is responder to initiator |
| `"kemlock/v1/fed/frame-key"` | The AEAD key of the chain's epoch (32 bytes) |
| `"kemlock/v1/fed/frame-iv"` | The epoch's IV (the first 12 bytes of the block) |
| `"kemlock/v1/fed/ratchet"` | The next epoch's chain key (32 bytes) |

All four are `HKDF-Expand` from the chain key (the first from `prk`). Forward secrecy comes from
the ephemeral key, post-quantum secrecy from ML-KEM-1024 in all three secrets, and none of it
depends on TLS.

## Frames

After the handshake each direction is a stream of sealed frames:

```
frame  = header (29) ‖ AEAD(key, nonce, padded payload, aad)
header = session id (16) ‖ u32be(epoch) ‖ u64be(counter) ‖ u8(flags)
aad    = "kemlock/v1/fed/frame" ‖ header
nonce  = iv, with u64be(counter) XORed into its last 8 bytes
```

- The AEAD is the suite's: AES-256-GCM or ChaCha20-Poly1305, 12-byte nonce, 16-byte tag.
- **Counter.** Starts at 0 for each direction and counts every frame of that direction across
  rekeys. A reader accepts only the next one, so a repeated, dropped or reordered frame fails, and
  a failed frame doesn't move the reader.
- **Flags.** Bit 0 marks the last frame; other bits must be 0. A frame after the last is refused,
  and a stream that ends without it was cut short. The header is in the AAD, so the flag can't be
  set or cleared on the wire.
- **Padding.** The plaintext is `payload ‖ 0x80 ‖ zeros`, padded to a multiple of 4096 bytes (at
  least one byte of padding). A receiver strips trailing zeros and then the `0x80`; anything else is
  refused. A sender may turn padding off; the format stays the same.
- **Rekey.** A direction rekeys, before sealing, when 3600 seconds have passed since its epoch
  began or the epoch has sent 2^30 bytes: the epoch number goes up by one and the chain key
  ratchets one way (`ratchet` label), which the sender then discards. A reader accepts the current
  epoch or the next and never an earlier one.
- **Limits.** A payload is at most 4 MiB; a frame at most `29 + 4 MiB + 4096 + 16 + 1` bytes; a
  server also caps frames per peer per minute: a session that sends more than 1,000 in a minute is
  dropped, and a client waits so as to send at most 900 in any 61 seconds.
- **Open sessions.** A server ends a session that has sent no frame for five minutes, holds at most
  64 at once from one peer, and serves no further frame to a peer that is no longer paired. A
  client opens a new session when one ends.

## Messages

A frame carries one message: the requester (the server that opened the session) sends a request,
the responder answers in its next frame. Every message is a CBOR map whose key 0 is its type; key 1
is the vault (an owner, 17 bytes) where there is one. A vault is served only when it is federated,
both servers hold it and the peer is in its set (the home and the replicas); anything else is an
error response that does not say whether the vault exists.

| Type | Request | Fields |
| --- | --- | --- |
| 1 | Pull | 1 vault, 2 since (a version-vector cursor), 3 limit (1 to 500) |
| 2 | Nudge | 1 vault, 2 latest (a cursor): "I have more" |
| 3 | Summary | 1 vault |
| 4 | Leaves | 1 vault, 2 buckets (bytes, at most 256) |
| 5 | Fetch | 1 vault, 2 item ids (array of at most 4096 16-byte ids) |
| 6 | Home records | 1 vault, 2 after (index), 3 limit |
| 7 | Promote | 1 signed promotion record |
| 8 | Bye | sent with the last frame |
| 9 | Offer | 1 vault, 2 home (16 bytes), 3 epoch, 4 replicas (array of server ids, in the home's order) |
| 10 | Blobs | 1 vault, 2 after (an attachment id, all zeros for the first page), 3 limit (1 to 500) |
| 11 | Blob | 1 vault, 2 blob id (16 bytes), 3 offset, 4 length (1 to 2 MiB) |
| 12 | Events | 1 vault, 2 after (an event id, 16 bytes, all zeros for the first page), 3 limit (1 to 500) |
| 13 | Forget | 1 signed notice (see "Unpairing") |
| 14 | Origin keys | 1 vault |
| 15 | Tags | 1 vault, 2 item ids (array of at most 256 16-byte ids) |
| 16 | Erase | 1 vault: the home tells a replica its vault was erased, so the replica deletes its copy (answered with an Ack) |
| 17 | Sends | 1 vault (a personal vault), 2 after (a Send id, 16 bytes, all zeros for the first page), 3 limit (1 to 500; the responder serves at most 50) |
| 18 | Manifest | 1 vault, 2 the counter held here |
| 19 | Signed files | 1 vault, 2 after (an attachment id, all zeros for the first page), 3 limit (1 to 500) |

| Type | Response | Fields |
| --- | --- | --- |
| 101 | Changes | 1 vault, 2 records (at most 1024 signed change records), 3 next cursor, 4 more (0 or 1) |
| 102 | Ack | |
| 103 | Summary | 1 vault, 2 root, 3 buckets (256 × 32 bytes) |
| 104 | Leaves | 1 vault, 2 leaves (packed `item id (16) ‖ digest (32)`) |
| 105 | Home records | 1 vault, 2 records (signed), 3 more |
| 106 | Offer status | 1 vault, 2 state (0 pending, 1 accepted, 2 declined) |
| 107 | Blobs | 1 vault, 2 entries (packed `attachment id (16) ‖ item id (16) ‖ blob id (16) ‖ u64be(size)`, at most 500), 3 more |
| 108 | Blob chunk | 1 vault, 2 blob id, 3 size of the whole file, 4 offset, 5 data (at most 2 MiB) |
| 109 | Events | 1 vault, 2 events (array of maps `{0: id, 1: Unix milliseconds, 2: actor (absent when none), 3: device (absent when none), 4: action (at most 64 bytes), 5: target (absent when none, at most 256 bytes)}`, oldest first), 3 more |
| 110 | Forgotten | 1 vaults, 2 items, 3 accounts: what the responder says it deleted |
| 111 | Origin keys | 1 vault, 2 attestations (array of at most 32 signed envelopes) |
| 112 | Tags | 1 vault, 2 entries (array of at most 256 maps `{0: item id, 1: revision, 2: dedup key version, 3: the tags, 32 bytes each, packed, sorted, at most 64}`) |
| 113 | Sends | 1 vault, 2 entries (array of at most 50 maps, see "Sends" below), 3 more |
| 114 | Manifest | 1 vault, 2 the version vector the peer held, 3 signer, 4 manifest bytes, 5 signature |
| 115 | Signed files | 1 vault, 2 records (array of at most 500 signed envelopes), 3 more |
| 199 | Error | 1 code (1 refused, 2 bad request, 3 internal, 4 unknown vault), 2 detail (at most 256 bytes) |

A peer's cursor is the opaque version-vector form of `kemlock-domain`, one per vault (a device's
own cursor holds one per owner, "Sync cursor" in docs/crypto.md; a vault is one such owner):
`u8(1) ‖ u16be(n) ‖ n × (server id (16) ‖ u64be(seq))`, origins ascending. A pull page stops growing
past about 1.5 MB. A peer pulls with its own cursor per vault and moves it only after a whole page
verified and applied. A page of home records stops at about 1.5 MB too and says `more`. An answer that would not
fit a frame is replaced by an error, so it fails that request and not the session.

### Hash-tree summaries

Every hour, and when a peer comes back, servers compare a summary per vault and fetch what differs:

```
leaf(item)   = SHA-256("kemlock/v1/fed/leaf" ‖ item id ‖ n × (origin (16) ‖ u64be(seq) ‖ u64be(revision)))
bucket(b)    = SHA-256("kemlock/v1/fed/bucket" ‖ u8(b) ‖ for each leaf with item id[0] = b, by item id: item id ‖ leaf)
root         = SHA-256("kemlock/v1/fed/root" ‖ bucket(0) ‖ … ‖ bucket(255))
```

The versions of a leaf are the item's head and its siblings, sorted by change key, leaving out
those of a personal vault under a key version older than the account's ("Replacing the vault key");
an item with none left has no leaf. Equal roots mean
the vault is in step; otherwise the buckets that differ are asked for as Leaves, the items whose
digests differ or are missing are fetched, and the merge below decides what to keep. One Leaves answer
carries at most 16,384 leaves; the buckets are asked for in several requests when they hold more.

## Change records and origin signatures

Each change record is signed by the server that accepted the write: an envelope signed with
`sig1("federation-change", body)` by that server's identity key. A peer that relays a record can
pass it on but can't alter or invent one. A receiver holds no key for an origin it hasn't paired
with and refuses such a record, unless a peer vouched for the origin's key ("Relaying across a
chain" below): a vault's servers need only form a chain of pairings.

| Key | Field | Value |
| --- | --- | --- |
| 0 | version | `1` |
| 1 | origin | server id, 16 bytes |
| 2 | sequence | the origin's sequence number, from 1 |
| 3 | HLC time | `u64` |
| 4 | item id | 16 bytes |
| 5 | owner | 17 bytes |
| 6 | kind | text (`[a-z0-9_-]`, 1 to 64) |
| 7 | format | `"kem1"`, the only format |
| 8 | revision | from 1 |
| 9 | key version | |
| 10 | ciphertext | bytes; absent on a tombstone |
| 11 | item key | bytes; absent on a tombstone |
| 12 | deleted | 0 or 1 |
| 13 | written at | Unix milliseconds; a tombstone's deletion time too |
| 14 | lineage | up to 64 change keys, packed, nearest ancestor first |
| 15 | writer signature | 3393 bytes; absent on a record written unsigned |
| 16 | collection | 16 bytes, the collection of an item of a space, which the writer's signature covers; absent for an item of a vault, and on a record of a space written before collections were signed (a signed record of a space must have it) |
| 17 | replaced | packed 32-byte content hashes of the versions the writer signed as replaced, at most 64; absent when the writer signed the first statement |

A change key is `origin (16) ‖ u64be(seq)` (24 bytes). A record is refused when it has a zero
sequence or revision, a tombstone with ciphertext, a live item without it, or a lineage that names
the record itself. The ciphertext and item key are exactly as stored and servers can't read them.
When field 17 is present, the writer signature is the second statement and a sibling is dropped
only when its content hash is one of those named. A signed record without field 17 replaces the
head and leaves siblings.

**HLC times are bounded.** A receiver leaves out a record whose HLC time (the milliseconds in its
high 48 bits) is more than 300 seconds ahead of its own clock, the skew every check here allows;
the rest of the page is applied, the cursor moves on, and a later comparison fetches the record
again, when it is accepted if the clock has caught up. Old times are normal and never refused.
Without the bound one record could carry a server's clock to the top of its range, where every
later local write would fail. A server's own writes are held to a tighter bound: the time a device puts on an item pulls the
clock forward only as far as 60 seconds past the server's own, so a wrong or hostile device clock
can't pin it, and a record made on a clock that runs a little fast stays well inside what peers
accept. A server's own clock also stops at `2^63 - 1` instead of overflowing,
and at start-up it sets a stored clock more than a day ahead of the wall clock back to it (and logs
that it did), which repairs a server a record already damaged. The repair moves the clock, not the
changes already stamped with a far time: an HLC time is part of the record its origin signed and
that peers already hold, so a peer's change can't be re-stamped, and re-stamping a local one would
invalidate a signature peers may have taken. They stay as they are; such an item keeps winning the
head against older versions until a write that names it in its lineage replaces it.

**Records signed by a replaced key.** A record is checked with the key this server holds for its
origin. When that fails, it is checked with the keys the origin used before and this server replaced
(the history a rotation leaves, `past_keys`), and a past key counts only for a record dated up to the
moment it was replaced plus 300 seconds. The date is the signer's own word, so such a record is also
refused when its number is higher than the newest change held from that origin and it is dated more
than 300 seconds before that change: a key that leaks after its replacement can't add changes at the
end of its origin's log. A record that looks old is taken only when a server of the vault's set
sends it, under the checks that server's own writes meet. Revoke a key that was replaced because it
leaked: a revoked key verifies nothing. A record that no key of its origin verifies (a revoked or unpaired origin, a forgery, garbage)
is left out and counted as refused, and the rest of the batch goes on: the cursor moves, so one such
record can't hold every replica behind it. It is asked for again by a later comparison only when the
origin's key is simply not known yet.

### Writer signatures

A `kem1` record also carries the **writing account's** signature of the write
(`docs/crypto.md`, "Signed item writes"), in field 15: `writer (16) ‖ u32be(key version) ‖ sig1
signature (3373)`, 3393 bytes, absent on a record written without one,
and the collection of an item of a space in field 16.
The origin's signature covers the field, so a relay can't strip or swap it. A receiver of a `kem1`
record checks, before it applies it:

1. **With a signature.** The writer is allowed for the owner: the vault's own account for a
   `user:` owner, a member of the space or one who was taken out of it (from the receiver's
   replicated member list, which keeps the row of a revoked member) for a `space:` owner: a write
   is checked by who signed it, so one made before the account left is still good. The
   receiver holds the writer's bundle at the signature's key version (the replicated member
   account, or, where the space has a chain and the member has a bundle there, that chain's
   bundle and its past bundles, never the copy), and the signature verifies over the
   statement rebuilt from the
   record's owner, item id, kind, revision, deleted flag, key version, ciphertext and item key, and
   for a `space:` owner the collection (field 16), which the writer must be allowed to edit: a
   confirmed member with edit on it, or one taken out since who held edit on it through the grants that
   stay with their row and whose record is dated (by its origin's HLC) no later than when they were
   taken out plus 300 seconds, as the receiver's copy of the space says (that date is the origin's own
   word, so such a change is also refused when its number is higher than the newest change held from
   the origin and it is dated more than 300 seconds before that one). A change of a member who
   has left is taken at a replica only from the space's home, or when the home is its origin;
   the home refuses one whose number is not above both what it has already pulled from that
   origin and the newest number it holds from that origin in this vault.
   A collection it doesn't know yet is left out for now. A signed record that would become the newest version of an item and
   name another collection than the one the receiver has it in also needs its writer to be able to
   edit the one it leaves, unless the space's home accepted the change and so asked that itself. (So
   a move and a later edit made on one replica before it syncs, by two people of whom the second
   can't edit the first collection, are refused. Nothing a replica sends tells that from a write
   that takes an item out of reach, so the refusal stands: the two servers then keep different
   copies of the item until someone who may edit both collections changes it. The admin is told
   once for the space (`federation.servers_left_apart`).) Any record of a space that names a collection (signed or not)
   must name one of that space: another space's is refused, one not known yet waits.
   A record's revision is refused above 4,294,967,295 or more than 10,000 above the highest the
   receiver holds of the item, so no record can take the head of an item for good. A signed record of a space without
   a collection is refused, so a replica that moves a signed item to another collection, or strips
   it, breaks the origin's signature or the writer's.
   A record that fails is **refused**: counted, left out, the rest of the page applied. A writer who
   isn't in the member list yet, or a bundle the receiver doesn't hold yet, is left out **for now**
   (counted as refused, and as one to retry): the later comparison fetches the record again once
   the home's records have arrived, and a pull that left such a record compares at once instead of
   waiting for the next round. A record refused for good (the signature doesn't verify, an unsigned
   change for a signed-only owner) is not retried at once, or each visit would fetch it again.
2. **Without one.** If the receiver holds the owner as **signed-only** (it has been so from the
   start, or the owner asked for it) the record is refused. A signed record does not set the flag.
   A new account with a version 2 Secret Key and a new chained space are signed-only from the start,
   and the home publishes their flag like any other, so a replica can't change or delete their items
   with a write no account signed.

**The flag.** The owner's request for signed writes only (`docs/crypto.md`, "The signed-only flag")
reaches the replicas as a home record of kind `signed-writes`, deterministic CBOR `{0: 1, 1: owner (17
bytes), 2: 1 or 0}`, made once when the flag is set and again when it is cleared (an owner that never
asked has none). A replica applies it under the epoch fence like every home record, and only for the
vault whose home sent it. It stores the flag before it keeps the record, so a failed store has the
record fetched again, and at its start, and before it promotes itself, it turns on a flag that the
newest record of another server asks for and it does not hold. A server that doesn't know the kind keeps it for relaying and ignores it, so
it is safe to publish before every server is upgraded, and such a server just doesn't hold the flag.

**Mixed versions.** A server that doesn't know field 15 refuses the record and, with it, the batch it came
in, so it stops receiving the changes of a vault whose writes are signed. A vault's writes may be signed
only after **every server of its set is upgraded**. A server says in its descriptor that it reads
writer signatures and ranks heads by revision (`x-kemlock-signed-writes1`) and that it reads the past
bundles of a member account (`x-kemlock-past-bundles1`), and the admin console marks each paired
server that doesn't ("Upgrade needed"). A third name, `x-kemlock-device-proof2`, says that it reads
the hash of a device's second key ("A device's second key").
The home leaves the past bundles out of a member account record
while a server of the vault's set doesn't say so, and makes the record again, with them, when every
server does: an older server would refuse the whole record for the unknown key. Nothing else is held
back for an old server; it is the admin's part not to turn on signing (`PUT /kem/v1/owners/{owner}/signed-writes`,
or a client that signs) before the set is upgraded.

### Rollback

A version replaces the **head** only at a **higher revision**. A record whose lineage names the
receiver's head, and whose revision is not above the head's, is refused, not merged: a replica that
re-signs an old ciphertext as a new change naming the current head in its lineage can't roll the
item back, with or without a writer signature. A conflict between two servers' concurrent edits is
unaffected (neither lineage names the other).

The same holds for a **sibling**. A writer signs neither a change's id nor its lineage, so naming a
version is only the sending server's word, and the signed revision has to agree: a version replaces
one it names only at a higher revision, or, while the vault is still ranked by clock, at no lower a
one. Otherwise both are kept, so an old version signed again as a new change can't drop an edit
that is as far along as it. A device's merge is written at the head's revision plus one, above
every sibling it read where the vault ranks by revision. Across a replacement of the vault key the
keys decide instead: a version the current keys open replaces the ones they don't, whatever the
revisions. A record whose signed content is already known here under another change id replaces
nothing by its lineage, so sending a held version again with a made-up lineage drops no edit.
What a writer signs still does not cover the versions it replaces, so a later format in which
the writer signs that lineage would close what remains.

### Per-origin quotas

A receiver counts, per origin server and per rolling hour, the records and the bytes of records it
takes, and bounds the size of one. It also counts them per sending server over all origins, at four
times those figures, since a vault's home says which former servers exist. The defaults are 50,000
records and 1 GiB an hour per origin and 4 MiB for one record; they are settings of the engine (`Replica::with_quota`). A record past a
bound is refused like any other refusal, so it is fetched again, when the hour has passed or the
admin raised the bound, by the periodic comparison. Honest catch-up of a large vault is the case
the defaults leave room for; the bound is what keeps one malicious replica from writing without end.

### Lineage, versions and siblings

The **lineage** of a version is the versions it replaced. The origin works it out once, for a
change it accepted, as every earlier change of the item in its change log except the versions it
holds as siblings at that moment, and signs it with the record. A version that is in the lineage
of one far enough ahead of it ("Rollback") is **replaced**.

Servers can't merge items, so they keep every version that nothing replaced. A version of a personal
vault sealed under a key version older than the account's replaces none that isn't, and is not kept
beside one ("Replacing the vault key"). Of those kept, the **head** is the one with the highest
revision, then the latest HLC time, then the higher origin id, then the higher sequence number. (The revision comes first so that a replay of an old revision with a late
clock that leaves the head out of its lineage stays a sibling and never takes the head; two
concurrent edits of one revision are still ordered by clock. Every server ranks by revision, so a
replay of an old revision with a late clock stays a sibling. The ranking is part of what every
server of a set must be upgraded for.) It
is what devices sync. The others are **siblings**, kept until a write
supersedes them; the next Klavidor app to sync merges them with its field-level merge and writes a
version whose lineage names every one. A space's item is no different: its members are served the
siblings, and a client accepts a head beside them only as `docs/crypto.md` says ("A second copy in a
space"). The rule depends only on the set of versions, so servers
that hold the same set choose the same head whatever order the versions arrived in.

Nothing replaces a version a server signs again and again as new changes of its own, so what is
held beside a head is bounded: for each item 64 versions, 16 of them accepted by one server, and
8 MiB of ciphertext from one server (its first is held whatever its size). Past a bound the versions
that rank highest stay and the others are in the log as applied. A server that holds more already is
cut down when the item next changes. An answer to a sync reads at most 16 MiB and 4096 such
versions, and an item left out comes round once those before it are resolved.

Every change is applied once: a change already in the log, held or replaced, is a duplicate, so a
resolved sibling can't come back from a server that still sends it. The log, and with it what an
(origin, sequence number) names, is kept for each vault: a record of one vault that takes the number
an origin gives a change in another does not stop that change from being applied. A server keeps the last 128
entries of each item's log: a version older than that, sent again, is taken as a change of its own,
which can stay beside the head and never replaces it (its revision is lower). A lineage is cut at 64
ancestors, which can only keep a sibling that could have been dropped, never lose a version. A
write that merges siblings must name them in its lineage before it is first sent to a peer.

## Home epochs, promotion and the fence

Items are written at any server holding the vault. Members, roles, policies, space keys, key
rotation and deleting a space are **home-only**: the vault's home orders them. Each change of home raises the vault's
**epoch** by one (a vault starts at epoch 1).

**Home record** (a home-only write on its way to the replicas), an envelope signed with
`sig1("federation-home-record", body)` by the server that made it:

| Key | Field |
| --- | --- |
| 0 | version `1` |
| 1 | vault (owner) |
| 2 | index: `(epoch << 32) + n`, where `n` counts the records made under that epoch, from 1, so a home that was replaced and the one that replaced it never make two records with one index; a peer pulls after the highest index among the records it holds that the other signed, leaving out the quarantined ones of the current epoch |
| 3 | epoch the write was made under, from 1 |
| 4 | kind (text, 1 to 64 bytes) |
| 5 | payload (bytes, at most 256 KiB), for the code that wrote it |
| 6 | signer (server id) |

A receiver judges a record from a server in the vault's set against the epoch it knows: the same
epoch, from the home, is applied; an older epoch is **quarantined** for the vault's admins to redo or
drop and applies nothing; a newer epoch means a promotion was missed and stops the sync; a record
from outside the set, or of the current epoch from a server that isn't the home, is refused.

**A home record is applied only from a signer the receiver is paired with.** Across a chain of
pairings ("Relaying across a chain") a receiver may know the home's key only from a peer's
attestation. A current-epoch record signed with such a key is quarantined too, never applied or
passed on, because a peer that vouches for a key could otherwise write the members, roles and keys of
a vault whose home the receiver never met. Once the receiver pairs with the signer, it asks for the
record again (quarantined records of the current epoch don't move its cursor, "index" above), checks
it against the pinned key and, when the signer and content are those it held, applies it, in index
order. Peers are given applied records only.

A home record's index must belong to its epoch (`index >> 32 == epoch`): a record whose index lies in
another epoch's range is refused, so a server can't claim the indexes a later home will use. A
stale-epoch record is kept for the admins only when its signer was the home of that epoch, as far as
the receiver knows (each promotion adds the home it replaced to the vault's history, and an epoch the
receiver never saw is not checked), and a vault keeps at most 256 quarantined records; a later one is
dropped and logged. For an epoch whose home the receiver never saw, and for a signer whose key is
only learned, one signer may hold at most 32 of them, so one member of the set can't fill the
quarantine and push out the others'. Neither bound stops a record from applying once its signer is
paired: it is asked for again then. Two records by different servers at one index are not both kept: the first
stays and the second is refused and logged.

**A payload over 256 KiB** (a chain record that replaced many keys, say) travels as several home
records of kind `part`, each a deterministic CBOR map: `{0: 1, 1: the first 16 bytes of
SHA-256(lp(kind) ‖ entity) then the part's number (u32, big endian), 2: the whole record's kind,
3: the part's number from 0, 4: how many parts, 5: SHA-256 of the whole payload, 6: at most 200 KiB
of it}`. A receiver that applies the last part joins the parts it holds, checks the digest and
applies the whole as a record of that kind. An older server keeps the parts and ignores them. A
payload is cut only when it doesn't fit one record, so there are always at least two parts, and a
lone one is read as none. The receiver looks for the parts among the records just before the last,
not in everything it holds, and stops joining for a signer whose records ask it to read too much in
an hour.

**After a change of home** the new home makes a record of everything again under its own epoch,
"gone" records included: a replica only quarantines what an earlier home signed, so one added after
the promotion would otherwise get no members, keys or policies. A record the receiver can't verify or
place (its signer has left the vault's set, say) is left out and counted, and the records behind it
still apply. So that the changes a former server made can still be checked, the vault's home also
answers `OriginKeys` with the keys of its former homes and of the origins of the items it holds, the
receiver takes those only from the home, and a server that unpairs a peer it still trusts keeps that
peer's key for the vaults it served. A change from an origin that is neither paired, nor in the set,
nor known to have left it is left out and counted. A vault remembers at most 256 former homes and
servers, a former one's key is kept only with such a place, and a vault has at most 288 learned keys
(its set and those).

**Promotion record**, an envelope signed with `sig1("federation-promotion", body)` by the *new*
home:

| Key | Field |
| --- | --- |
| 0 | version `1` |
| 1 | vault (owner) |
| 2 | the new epoch |
| 3 | new home |
| 4 | previous home |
| 5 | issued at (Unix seconds) |
| 6 | replicas after the promotion: the others in their order, the old home last |

A peer applies it only if it is for a federated vault it holds, its epoch is the next one, its
previous home is the home the peer knows, its signer is a replica the peer already knows, and it
keeps exactly the servers the peer knows. Two replicas that promote themselves at once both make a
record for the next epoch; the first one a peer takes wins and the other fails the previous-home
check, which is why an admin does it, with a step-up token.

**A space's chain follows with a `fence`.** The new home takes no record of a space's signed chain
until an Owner's client confirms the move with a `fence` naming this record (docs/crypto.md,
"`fence`"), one for each epoch the chain is behind, when the Owner asks it to. `/config` gives a
device the current record as `promotion`, the key that verifies it as `promotionKey` and, for a
person's vault as for a space, the records before it as `earlierPromotions`, oldest first, each with the server
it made the home and that server's key. A key a rotation replaced after the record was signed is
still given, and a revoked one never (docs/crypto.md, "`fence`", "Which key is given").

**Promoting because the old home was broken into.** A promotion moves the vault, not the accounts:
the old home stays paired, stays a replica, and stays the server that speaks for the accounts that
began there, their keys and devices among them. A server that was broken into must also be
unpaired at each server.

**Two homes.** When two admins promote before their servers hear of each other, both are home at
the same epoch, and each refuses the other's home records. A server told of a second home for the
epoch it has answers as it does for any passed epoch, keeps the record with the held promotions,
and the console says the vault has two homes. The same goes when one side was promoted again
meanwhile: a promotion that starts the next epoch from a home the server never had, or names another
home for an epoch it has passed, is kept and marked `split`. Nothing joins them:
decide which server people use and unpair the other, which drops the record. Only a server that has
this says so; an older one refuses the record and keeps quiet.

**A server that missed one.** Each server keeps the last 8 promotions before the current one. The
home announces its own at each visit until the peer says it applied it, or that it is at that epoch
or past it (`the promotion is for an epoch we already passed`). A peer that answers
`the promotion skips an epoch` is given the earlier ones in order, each of which it applies or holds
as any other, and then the latest again. A promotion a peer holds or refuses is announced again at
the next visit.

A server added to a space, or added to it again, is told of no promotion made before. Its own later
promotion can offer the Owners a `fence` only when every earlier move was already confirmed: confirm
a move before the set of servers changes. Where one wasn't, move the home back to a server that was
there for it and confirm it there.

**A promotion nobody asked for is held, at every server.** What a server does with a promotion
another server announces is the admin setting `federation_promotion` (environment
`KEMLOCK_FEDERATION_PROMOTION`): `hold`, the default, or `auto`.

- With `hold`, a replica checks the record as above, keeps it beside the vault's settings
  (`held_demotion`, one for each server that announced one: a later announcement replaces its
  server's own, never another's, so repeating one can't push the legitimate one out) and answers the announcement with a refusal that says so. Until its admin
  accepts it, the vault stays at this server's epoch, the other side's newer home records stop the
  sync as a missed promotion does, and nothing the other server sends as the home is taken.
  Without this, any replica, or anyone holding a replica's identity key, could make itself the home
  of every vault it holds, at every server at once, and then, as the home, `Erase` the old home's
  copy.
- With `auto`, a replica applies it at once, as before ("the first to arrive wins").
- A peer that is the vault's home by what it knows holds it whatever the setting says: it is the
  server a promotion takes the vault from.
- A peer that isn't paired with the new home, and knows its key only from another peer's
  attestation, holds it whatever the setting says too.

The admin sees the held promotions at `GET /admin/v1/federation/promotions` (and as `heldPromotions`
beside each vault), accepts one with `POST /admin/v1/federation/vaults/{owner}/demotion` (with a
step-up token) and refuses it with `DELETE` on the same path (with a step-up token); the console
shows both beside the vault. Accepting names what was read, as `?newHome=<server id>&epoch=<n>&issuedAt=<seconds>`,
and is refused (409) if what waits is another record: a promotion can be replaced between the
read and the accept. Refusing names the server with `?newHome=<server id>` when more than one
waits. Accepting checks the record again and applies it
as above; refusing drops it, and the other server announces it again at its next visit. A changed
set of servers drops a held promotion, which no longer fits it.

## Pairing

Two admins pair their servers once. One console shows a one-time code; the other admin types it.

**The code** is 12 characters of Crockford's base32 (`0-9 A-Z` without `I L O U`; 60 bits),
shown as `XXXX-XXXX-XXXX`. When typed, dashes and spaces are ignored, case doesn't matter and
`O`, `I`, `L` read as `0`, `1`, `1`. It does one pairing and is good for 10 minutes; each run gives
its sender one guess at it ("Pairing over HTTP").

**CPace** (draft-irtf-cfrg-cpace) with the ristretto255 + SHA-512 suite (domain separator
`CPaceRistretto255`), initiator-responder mode, through the `pakery-cpace` 0.6 crate, which is
validated against the draft's ristretto255 vectors. `pakery-cpace` is MIT or Apache-2.0. It is
young; the file `test-vectors/federation-pairing.json` pins this use of it (password, channel
identifier, session id, both shares, the session key) so a second implementation can check itself.

| Input | Value |
| --- | --- |
| password (PRS) | the 12 code characters, upper case, no dashes |
| channel identifier (CI) | `"kemlock/v1/fed/pair"` |
| session id | 16 random bytes chosen by the initiator, sent in message 1 |
| ADa, ADb | the initiator's and the responder's server ids |

A wrong code gives the other side a different session key, and a man in the middle gets one guess
per run.

**Messages** (the initiator is the admin who typed the code):

| Message | Body |
| --- | --- |
| 1, initiator to responder | `{0: 1, 1: session id, 2: Ya, 3: initiator id}` |
| 2, responder to initiator | `{0: Yb, 1: sealed responder descriptor, 2: responder id}` |
| 3, initiator to responder | `{0: sealed initiator descriptor}` |

```
prk             = HKDF-Extract(salt = session id, ikm = ISK)                   (ISK is 64 bytes)
responder key   = HKDF-Expand(prk, "kemlock/v1/fed/pair/responder", 32)
initiator key   = HKDF-Expand(prk, "kemlock/v1/fed/pair/initiator", 32)
binding         = "kemlock/v1/fed/pair" ‖ lp(session id) ‖ lp(Ya) ‖ lp(Yb) ‖ lp(initiator id) ‖ lp(responder id)
sealed          = nonce (12, random) ‖ AES-256-GCM(key, nonce, descriptor envelope bytes, aad = binding)
```

The initiator opens message 2 with the responder key; with the wrong code that fails and nothing
more is sent, so the other server learns nothing about the guess. The responder opens message 3
with the initiator key. Each side then checks that the descriptor is the peer's (its server id),
verifies it (there is no pinned key yet: the PAKE is what authenticated it) and pins its identity
key.

**The fingerprint.** Both admins also compare six words. Instead of a word list (which would need
a licence and a table) the words are proquints, Daniel Wilkerson's pronounceable encoding of 16 bits:
`consonant vowel consonant vowel consonant` from `bdfghjklmnprstvz` and `aiou`, 4, 2, 4, 2 and 4
bits from the high end (`0x7f00` is `lusab`, `0x0001` is `babad`, `0x3f54` is `gutih`).

```
fingerprint = SHA-512("kemlock/v1/fed/fingerprint" ‖ lp(id₁) ‖ lp(key₁) ‖ lp(id₂) ‖ lp(key₂))
words       = the first 12 bytes as six big-endian u16, each as a proquint, joined by "-"
```

`id₁` and its identity key are those of the server with the lower id, so both sides get the same
words. That is 96 bits.

**What a server id says.** Nothing binds an id to a key: a descriptor is signed by the key it
carries, and anyone can put another server's id in one. So the confirmation names the identity key
whose words the admin compared, and a waiting pairing that came in over the network never takes the
place of one under the same id with another key. A key whose revocation is held is not pinned. When
the id is known here under another key (a peer's, paired or not, or a learned one), or vaults here
name it (as home, as replica or in their home history) and hold no copy of the offered key for it,
the console says how many vaults do and the confirmation needs `sameServer: true`: the admin's word
that it is the same server with a new key.

**Pairing again.** Confirming a pairing with a server this one already holds writes over it in one
step: the key, the descriptor and the state are the new ones, and the earlier pairing's key history,
waiting rotations and address changes, key mismatch, cursors, log switches and acknowledgement go.
The addresses the admin chose stay. A peer that is still `paired` is written over only with the same
identity key (the case where the other server revoked or removed this one). Under another key the
confirmation is refused until the admin revokes the peer, so that pairing with one server can never
give it what another holds here.

## Replay, time and what stops each attack

- **Handshake.** Fresh ephemeral keys, nonces and timestamps: a hello or reply more than 300
  seconds from the receiver's clock is refused, and the responder keeps the nonces of the last
  5 minutes (only authenticated peers add to the cache, and it is capped).
- **Frames.** Per-direction counters and the header in the AAD, as above.
- **Changes.** Each change id is applied once; origin signatures cover the record and its lineage; a `kem1` record carries its writing account's signature too, a version never replaces one of a higher revision, and an origin is held to a rate and a size ("Writer signatures", "Rollback", "Per-origin quotas").
- **Unknown servers.** Only a peer paired for the vault gets past the first message; everything
  before it is cheap (length checks, a signature) and the KEM work comes after.
- **A key that doesn't match.** Nothing is accepted silently, and there is no trust on first use
  after pairing. A known server that offers another identity key is refused with the key it offered
  (`KeyMismatch`), both consoles show "Possible man in the middle", and the event is logged. A new
  identity key is accepted only through a rotation signed by the old key or by pairing again.
- **Malformed input.** One strict parser per format, fuzzed with `cargo fuzz`
  (`crates/kemlock-federation/fuzz`): CBOR, descriptors, hello and reply bodies, frames, messages,
  change records, promotions and home records, the first pairing message, and the first message of a
  session.

## Test vectors

`test-vectors/federation-*.json` are generated by `cargo run -p kemlock-federation --features
vectors --bin kemlock-fed-vectors -- --out test-vectors` from fixed keys and a seeded random source
(the RustCrypto backend, whose ML-DSA signatures and ML-KEM encapsulations are reproducible), and
checked by CI to regenerate byte for byte. Each file is `{"format", "version", "description",
"cases", …}` with bytes as lower-case hex, like the vectors of `docs/crypto.md`;
`federation-SHA256SUMS` lists them.

| File | Pins |
| --- | --- |
| `federation-descriptor.json` | Descriptor bodies and envelopes, the KEM key id, and descriptors that must be refused |
| `federation-handshake.json` | Hello, reply, transcript hash, the three shared secrets, the master secret, per-direction keys and the first frames, for both implemented suites; hellos that must be refused |
| `federation-frames.json` | Frames of both suites with and without padding, the rekey, the key schedule, and streams that must fail (replayed, dropped, reordered, flipped last flag, truncated, after the last) |
| `federation-pairing.json` | CPace with its two random draws, the ISK, the derived keys, the binding and sealed descriptors; the fingerprint; proquints; code normalisation |
| `federation-change.json` | Signed change records (live, tombstone, with and without lineage, with a writer signature), a promotion and a home record, the epoch verdicts |
| `federation-hashtree.json` | Leaf digests, bucket digests and the root |

A verifier rebuilds every value from the inputs a file lists: derives public keys from seeds,
decapsulates with the listed private keys, recomputes the keys and frames, and opens what was
sealed. ML-DSA signatures here are deterministic; hedged ones verify the same.

## Offers, files and member accounts

These are additions to version 1: no byte of an earlier type or field changes.

**Offers.** A vault is `Local` until its home's admin federates it with an ordered list of
replicas, and a replica holds it only after its own admin accepts. The home sends each replica an
`Offer` at every session until the answer is `accepted` (a replica's admin may also decline). Only
the vault's home may offer it, the offer must name the receiver as a replica, and a server that
already holds the vault under another home or epoch, or whose account or space it is, answers
`pending` like any other offer and keeps nothing, so an offer can't tell a peer which ids exist
here. An accepted vault takes a new replica
order the home sends under the same epoch; nothing is copied to a replica that hasn't accepted.
An offer of a personal vault whose account this server holds as a copy that came from another server
is kept, but its admin can accept it only as a re-homing (`POST .../offers/{owner}/accept?rehome=true`):
the account then follows the offering server, so one acceptance of what looks like a new vault can't
hand a peer an account another peer owns. While an offer waits for the admin, another server's
offer of the same vault is not kept in its place (declining the first makes way). Accepting names
what the admin read, `{home, epoch, replicas}` as `GET .../offers` gave them: the answer is 409 when
the stored offer says something else by then. A promotion settles the vault's offer, and an offer from an
earlier epoch, or from another home of the same one, is never accepted over the vault as it is now.
A space's id is not free for a new space while another server's offer of it waits or while that
server is its home, and an offer is not accepted when a space with that id was made here after it
arrived.

**Files.** `Blobs` pages through the ready attachments of a vault in attachment id order; a replica
adds a row for each it lacks and, for a file of at most 50 MiB, fetches it with `Blob` requests of
at most 2 MiB each and stores it (the blob store checks it is a `KMA1` file as it does for an
upload). A larger file gets its row only, and its bytes are fetched from a peer the first time it
is downloaded. A peer serves a blob only of a vault it may read, and the file's owner must be that
vault. A fetch at first use runs to its end even when the download that asked for it is dropped,
is held to this server's limit on a file and to its free-space floor, takes at most 4 GiB an hour
from one peer and 1 GiB of that for one vault owner (counted apart from what copying takes), and
stops when a deadline that grows with the file has passed, so the next peer can be tried. One
transfer runs for each file; every download of it waits for that transfer. A file is not asked
for again for five minutes only when a peer answered that it does not have it or sent a bad one.
Bytes that did not come are given back to the hour's share. A replica leaves out an entry whose item it doesn't hold in that vault, or whose file
another row (an attachment, or a Send's file) already holds, unless the home lists that file
under its true id and the row that holds it came from another replica. It never deletes a file another row
holds when an erasure or an unpairing removes the rows of a vault.

What a peer lists is held to the limits an upload is held to, whichever server is the home. No row is
added for a file larger than this server takes, for one that would pass the owner's attachment
limit or storage limit (`KEMLOCK_USER_STORAGE_LIMIT_MIB`) here, or past 1,000 files on an item or
100,000 in a vault (a replica's listing takes at most 100 files on an item); and at most 2 GiB of files an hour are taken from one peer (the rest is fetched
at a later visit, or when it is first opened). While this server's disk is under
`KEMLOCK_STORAGE_FREE_FLOOR_MIB`, no items or files are copied from its peers; copying goes on from
where it stopped once there is room. Give the servers of a vault the same file, attachment and
storage limits: a replica with a smaller one lacks the files above it.

Home records are bounded too. One signer's records of a vault add up to at most what the space
limits allow: the member, collection and group records a space may hold. Chain records, and the
parts that carry them, are counted apart, up to what a chain of 64 MiB of signed records can
carry with its signatures, boxes and sealed names, so a later key change is still taken. Only a
space payload the chain keeps or is waiting to keep counts there; any other `space-chain`
payload, and a personal vault's, counts with the other records. Chain records and their
parts do not count toward the number of home records a signer or a vault may hold. A record
that replaces an older one of the same subject is counted net of what it replaces. A removal is
taken even at the bound when it replaces a record already held; a gone payload for a new entity
counts like any other record. When a new record does not fit, later ones wait, the admin is told,
and the vault's items and files still sync. Records of
kinds a server doesn't know to 16 MiB per vault (a later one of those is dropped and counted), and
at most 512 MiB of records an hour are taken from one peer; the rest waits for the next visit. Under
the free-space floor only records of at most 64 KiB are taken, 4 MiB of them an hour from a peer, so
removals and sign-outs still arrive: a larger record waits, and what stands behind it with it.

A server whose descriptor lists `x-kemlock-signed-files1` signs each file it accepted: the
attachment id, the item, the file id, the size and the SHA-256 of the stored bytes, under the
context `federation-signed-file`. It signs a deletion the same way. A peer that lists that name
asks for those records (`Signed files`, request 19, answer 115) with each file list, stores a
listing only when the signature checks and the fields match, and keeps a fetched file only when
its digest matches. A signed deletion from the vault's home, or from the server that signed the
upload, removes the row and the bytes and keeps the id as deleted. An older server that does not
list the name still lists files unsigned. An entry of size 0 is no file and is left out; where
this server fetches the file at once, the row is added only when the file has arrived, and one
file that doesn't arrive (the peer doesn't hold it, or what it sends can't be stored) is left for
the next listing without holding back the ones after it; a row made from a replica's listing is
replaced by the home's when the two differ, and only after the home's file is here; a file a
replica hung on another id gives way to the home's true id the same way, including a row copied
before origins were kept; when the home's listing differs on the same id and the source is
unknown, the row stays if the file here matches the home's bytes, and gives way only when it does
not and the row was not a local upload; on a server that is not the home, rows a replica listed
give way when the home's entry needs the room; and a file deleted here is not taken up again when
a peer still lists it. An upload here is recorded as local. Before a server is asked to delete
its copy ("Unpairing"), a file that came from a peer, or whose source is unknown, is compared
with that server's byte for byte, and a difference keeps both.

**Sends.** A Send of a personal vault (a space has none) travels with the vault, as ciphertext,
so a Send link keeps working when the vault fails over to a replica. `Sends` pages through the
Sends of the vault's owner in Send id order, 50 a page and about 1.5 MB at most; only a note, or a
file Send whose bytes have arrived, is listed. An entry is a deterministic CBOR map: 0 Send id (16
bytes, the access id of the link), 1 kind (0 note, 1 file), 2 meta, 3 sealed key, 4 payload (the
sealed parts of `docs/crypto.md`, opaque here, at most 1 MiB each and 2 KiB for the key), 5 file
(absent for a note: `{0: blob id, 1: size in bytes, 2: "kma1" or "opaque"}`), 6 password (absent
when none: `{0: salt, 1: hash}`, 32 bytes each), 7 view limit (absent for none), 8 view count,
9 hide email, 10 disabled, 11 expires at (absent for none), 12 deletion at, 13 created at, 14
revised at, 15 format (2, written only for a Send whose password is part of its content's key);
times are Unix milliseconds. A receiver checks every length, that a file Send has a
file and a note has none, and refuses unknown fields. A format 2 Send is listed only to a peer
whose descriptor lists `x-kemlock-send-format1`: an older one would refuse the page it came in.

**Sends are made at the home.** A new Send is taken only from the vault's current home: one that
another server in the set introduces is left out, so that a replica can't make Sends in the account's
name. A replica answers `POST /kem/v1/sends` with 503 (`send-home-unavailable`, naming the home by
its address, or by its server id when no address is known) before it stores anything. It answers the
same to an edit, a deletion or a file upload of a Send it holds as a copy, which would never reach
the home. A promotion moves all this to the new home. A Send made on a server while it was the home
can still be changed or deleted there. Of a change whose time is not after the promotion, the new
home takes the full revision; after that time it takes only what closes the Send further
(switched off, an earlier expiry or deletion date), and it takes the deletion. An edit made at
the new home is later than the promotion, so a former home cannot undo it.

A replica adds a row for each Send it lacks that the home lists, with the same id and so the same
link, and copies a file as it copies an attachment: `Blob` requests of at most 2 MiB (the responder
serves the blob of a Send of the vault's owner whose bytes have arrived), only up to 50 MiB, and a
larger file gets its row only and is fetched from a peer the first time someone opens the Send. A file of more than 512
MiB is not taken, and no new Send is taken whose file is larger than this server takes. A `kma1` file is stored through the blob store's `KMA1` check, as an upload is; an
`opaque` file (one whose format the server can't read) is held to the announced
size alone. A file that can't be fetched or fails its check leaves its Send out until the next
visit, and the other Sends go on. A Send a peer lists is held to what a Send made
here is held to: at most 16 KiB of meta, 256 KiB of payload and a deletion date 30 days away (a
later one is brought back to that); no row is added while the server's disk is under its free
floor, for a file larger than this server takes, or when it would pass the owner's limit on the number of Sends, on files in Sends or on
storage; and a Send that got longer without room for it keeps the content held here, while the
rest of its revision is taken. Files copied
with their Sends count to the 2 GiB an hour taken from one peer: what a peer really sent stays
counted, what didn't arrive is given back, and a file half copied is kept for the next visit. A
file is left for later, without reserving, once the visit has no time left. A row already held takes the larger of the two view counts, so
a view limit used up at one server stays used up at the others: from any server in the vault's set for
a Send with no view limit, and for a limited one only from the vault's home, from the server the copy
came from, and for 7 days after a promotion from a server that was the home, since no other server
opens it. It takes a newer revision (the
options and the password, never the owner or file) only from the vault's current home, which a
promotion moves. When the home's revision is not newer but differs, a copy takes it and a Send
made here keeps its row; in both the Send is never reopened: it stays off if it is off, and the
earlier expiry and deletion dates stay. A revision time later than now is stored as now. From the
server a copy came from, once that is no longer the home, it takes a newer revision in full when
its time is not after the promotion, and after that only a newer revision's switch-off and
earlier expiry and deletion dates. For 7 days after a promotion, a server that was the home may
also close a Send further. A view is not a revision: counting one
leaves the revision time alone. Any other server's revision, or any
revision of a Send made here by a server that isn't its home and is not such a former home,
changes nothing: a server in the vault's set can't clear a password or end a Send it didn't make.
At a visit to the Send's home, a replica
deletes the copies it made that the home no longer holds (the owner deleted the Send there) and
their files (table `federation_replicated_sends` records which rows are copies). A Send made at the
replica itself is deleted only when the home, or a former home that still counts, says so by
name, in a removal entry.
A server lists the Sends made on it, plus the copies it holds of other servers' Sends: never a
copy to the server it came from, so a Send deleted at its origin can't come back. The exception is
the vault's home, or a former home that still counts, asked by a peer that lists
`x-kemlock-send-removals1`: it lists every Send, copies to their origin too (after a promotion,
that is how the former home learns what the owner changed), and for 31 days a removal entry for
each Send it no longer holds, whether it was made there or copied, by the owner's word, by its
date, or because the server it came from no longer lists it. A
removal entry is a note that is disabled, with empty meta, sealed key and payload, which no real
Send is; it is believed from the home, and for 7 days after a promotion from a server that was
the home. A copy dropped because its source no longer lists it may still come back if the home
lists it again; one the owner or the home deleted does not. Every server keeps the id of a Send its owner deleted
(table `used_send_ids`), so that none is handed back to it. A peer without that name in its
descriptor is sent neither, and after a promotion it keeps serving the Sends made on it. A copy is deleted
when the server it came from no longer lists it, whether or not another Send's file could be copied.
A copy never takes a file another Send or an attachment already holds, and deleting one never
deletes a file another row holds. Notes copy where file storage isn't configured; a file Send is
left out there. `Sends` is asked only of a peer whose descriptor lists `x-kemlock-sends1` among its
suites (an unknown suite name is skipped by negotiation, so older servers ignore it and are never
sent a request type they would drop the session on).

A Send with a view limit (`maxAccess`) is opened at its vault's home only. Each server counts views
on its own, and the copies take the larger count, but two servers counting apart would each allow
the whole limit, so a replica answers 503 (`send-home-unavailable`, with the home's address and
"try again when the home server is back") for it, for the note and for the file's download. A Send
with no limit is opened at any server that holds it. Its deletion and expiry dates apply everywhere.

**What still does not take effect with a released server in the set.** A released server is one
that does not list `x-kemlock-send-removals1`. Until every server of the vault is upgraded:

- Former home released, new home upgraded: an edit, switch-off or deletion at the new home never
  reaches the former home; its link stays open until the owner also closes it there, the Send's
  date comes, or it is upgraded. A released third server takes the switch-off, but keeps a deleted
  Send while the former home lists it.
- New home released: nothing reaches the former home, upgraded or not. A deletion is told to
  nobody, so upgraded third servers keep the copy while the former home lists it. The former home
  can still replace the new home's revision there.
- Released replica: a view there still makes the home's later switch-off, password or date look
  older, so it is dropped until the home's edit is later than the last view. Deleting at the home
  works.
- Released replica: one Send with a sealed key over 256 bytes makes it refuse the whole page, so
  no change on or after that page arrives.
- Released replica: an extreme view count from a hostile peer still stops its purge.
- Any version: a former home holds the promotion until its admin accepts it. Until then it
  believes it is the home and ignores the new one's changes.
- A Send deleted at the new home before the upgrade left no record; the former home keeps it open.

A released home with an upgraded replica, and no promotion, still carries switch-off, edits and
deletion.

**Signed manifests.** The latest signed manifest of a vault's items (`docs/crypto.md`, "Signed
manifest") travels between the servers that hold it, so a device that fails over still finds the one
it has seen. After a server has pulled a vault's items from a peer it sends `Manifest` (request type
18: `{0: 18, 1: vault, 2: the counter held here}`), and the peer answers with type 114: `{0: 114,
1: vault, 2: the version vector the peer held when it answered, 3: signer user id, 4: manifest bytes,
5: signature}`, the last three empty when its counter is not higher. The receiver keeps it only when
it has pulled everything in that vector, every item the manifest lists is held at that revision or
later (a pull passes what it refuses; an item the receiver can't take at all, because the store
holds the id for something else, is not waited for, and clients there see that it is not served), the signer may
write it as the write route asks (for a space,
a confirmed member with edit on a collection while no key replacement waits), the signature verifies
under that account's published bundle, the manifest is this vault's, and the counter is above the
held one by at most 2^32. The highest counter wins, so one stored at a replica
reaches the home the same way. `Manifest` is asked only of a peer whose descriptor lists
`x-kemlock-manifests1`; an older server gets none and gives none.

**Member accounts.** The home publishes one home record of kind `member-account` per member of the
vault (for a personal vault, its account; for a space, its confirmed members) whenever the account
changes. The payload is deterministic CBOR (`kemlock-federation`, `members.rs`): the user id, email,
name, mode, KDF settings, the root key wrapped by the password, the public-key bundle and its
signature, the private keys sealed under the user key, the key version, the creation and update
times, the device registrations (id, name, kind, the thumbprint of the DPoP key, creation time)
and the bundles the account had before its current key version, each with the time it replaced
it, so a write it signed under one is checked against it, and refused when it was made after that
time (`docs/crypto.md`, "Signed item writes", "Key versions"); each is held to what
the current bundle is held to. When every server of the vault lists `x-kemlock-member-home1`,
the record also names the server the account is on. That server may make or change the copy, and
so may the vault's home, which carries a member whose account lives elsewhere. A record from any
other server does not.
There is no OPAQUE record, security stamp, role, two-step method or token in it, so no password
secret is shared, and a copy signs in only with a registered device key
(`POST /kem/v1/auth/device-key/challenge` and `/verify`). A replica applies a record only when it is
of the vault's current epoch and signed by its home; a copy never replaces an account that lives on
the replica (same id or email: refused and logged). A copy that came only through a space (the
replica does not federate its personal vault) holds no email address there: it is stored with
`<id>@shared-space-copy.invalid`, whatever address its record names. No answer carries that address,
the field that would hold it is empty, and no mail is sent to it or names it; clients show the
person's name. No server takes an address in that domain from a person or from another server. A copy an
older version stored with the claimed address is given its set-aside one when the server starts,
before it answers any request. An account an unpaired server's copy became keeps the address it had.
Where that is a set-aside one, no mail reaches it and no form takes it: once an admin has allowed
the account, the person signs in by a registered device and sets an address of their own.
Where an admin looks up or invites an account that is another server's copy, the answer names that
server (`server` in the lookup, `accountServer` in the invitation). A record is applied only for an account that
belongs to its vault: the owner of a personal vault, or a confirmed member of a space as the
replica already knows it (so the home publishes a space's own records before its members'
accounts), and a copy follows the one server it came from: another home's record for it is
refused (a space that changed homes has its own records, below). A member whose account record came before the member's own record is not lost: when the
replica applies the member record it applies that account record again, and a space's home makes
an account record once more for a member whose latest one is older than the member's first record
(homes made them in that order before). The home of an account's personal vault speaks for the
account: it replaces a copy that came in through a space, and a space's home may not publish an
account whose personal vault the replica federates. Where the copy came from a server that was
never the home of that vault, the home's record replaces all of it, keys of a higher version
included, with the bundle history and everything sealed to the other keys. The copy's public-key
bundle must name the account and the record's key version and verify under its own `sig1` key (an
account with no keys yet has an empty one), as it must where the account lives: a record whose
bundle doesn't is refused. A stale-epoch record is quarantined like any home-only write.

A copy carries at most 64 device registrations: where a server allows an account more, those used
last go.

**A device's second key.** A device may keep an ML-DSA-87 key beside its DPoP key, and the server
stores its hash (docs/crypto.md, "Device proofs: DPoP and the second device key", whose words are
used here). The hash is part of the registration that a home copies to its replicas, in field 5 of
each device of a `member-account` or `member-heir` payload, a byte string:

| Field 5 | Means |
| --- | --- |
| absent | nothing is said, and the replica keeps what it holds |
| 32 bytes | the hash |

Any other length is malformed, an empty one too. A home that has no hash for a device leaves the
field out, so that a record can never say that a device has no second key (Decided here, 16).

- **Mixed versions.** A server that doesn't know field 5 refuses the whole account record. So the
  home writes the field only while every server of the vault's set lists `x-kemlock-device-proof2`
  in its descriptor (`vault_advertises`), and leaves it out of every device otherwise, as it does
  the past bundles. The record is made again, with it or without it, when that changes, also when a
  server is put back to an older version. A replica that is given a record without the field keeps
  the hashes it holds.

What a replica does with a device of a record that it applies:

| Held here for this device | The record says | Held afterwards |
| --- | --- | --- |
| nothing, or another thumbprint | a hash | that hash, for the record's thumbprint |
| nothing, or another thumbprint | absent | none |
| the same thumbprint and a hash | another hash | the record's hash: the home speaks for the account. Not at the server the account began on (below) |
| the same thumbprint and a hash | absent | the hash it holds |
| the same thumbprint and no hash | a hash | that hash |
| the same thumbprint and no hash | absent | none |

- **For one registration (device id and thumbprint) a hash never goes back to none by a record.** A
  new thumbprint starts afresh. An app put back to an older version therefore signs in at its home
  as usual, but not with its device key at a replica that holds its hash, until it is updated.
- The hash and `pq_key_jkt` are written together with the thumbprint, in one write.
- **An account that began at this server and has another home now is different (Decided here, 17).**
  A record may fill in a hash where none counts, for a device held here under the thumbprint the
  record names, or for one the record adds. It **never replaces a hash held here**; only a full
  sign-in here does. So a hash from a home can only add a check.

What a sign-in with the device key takes (`POST /kem/v1/auth/device-key/verify`, purpose 3):

| What this server holds | Sign-in with | A second key that is sent |
| --- | --- | --- |
| a hash | both keys | must be the one with that hash |
| none, and another server speaks for the account | the DPoP key | is checked for its signature, then ignored: the sign-in succeeds and nothing is stored |
| none, and this server speaks for the account (it was promoted) | the DPoP key | the first valid one is enrolled |

A device no record ever gave a hash for is in one of the last two rows. A refresh at a replica, for
a session that began there, follows the same table with purpose 2. A replica never enrols: it has no
way to tell the home, and two servers could end up with two keys for one device. Whether this server
speaks for the account is decided in the transaction that stores the hash, under the lock a
promotion takes, so a hash is never stored on the word of a home that has just changed. From the
promotion on, the new home publishes what it enrols, and a former home that comes back as a replica
takes it as above.

A replica that finds another key than its hash refuses the sign-in with `401 device-proof-mismatch`
and changes nothing. A client takes that as "not at this server now": its session at the home goes
on (Decided here, 18). This happens only with a client that broke the rule that both keys are made
new together (docs/crypto.md, "What a client does"), or after a thief enrolled first.

**What is left open.** Until the copy arrives, that replica relies on the DPoP key alone. A device
enrolled just before its home died has no hash at the server that takes over: it signs in with its
DPoP key there and is enrolled again. After such a promotion, a thief who had already broken a
device's DPoP key could enrol a key of their own first. The real device is then refused with
`device-proof-mismatch`, and a copied account has no password at the new home to sign in with.
Another signed-in device of the account can approve it, which is a full sign-in and replaces the
thief's key; a person with one device has no way in at that server. The alternative, to refuse every
device whose hash is not known, would lock out all the devices that weren't copied before the home
died.

**A copy's address is its server's word.** The address in a member account record is proved to
nobody here: the server that speaks for the account may give it any address no other account here
holds. A server therefore takes no address alone as a claim: another server's account, and one
this server kept after that server was unpaired until an admin allows it, neither sees nor
accepts an emergency access invitation sent to its address.

**A copy made on one server's word.** Any server whose space a server accepted can be first to make
the copy of an account there, with keys and devices of its choosing. The member row and the copy
are always stored. The copy acts in a space only if it follows that space's home, or the home of
the person's own vault federated here, or its current bundle is the one the space has on record:
with a chain, the member's bundle in the chain; without one, the row's confirmation. No
confirmation means no. The copy's origin does not count. The admin is told by an event
(`federation.member_keys_differ`) when a place is withheld. A copy that later holds the keys the
space has on record gets its place without a new member record. While the place is withheld, the
copy neither reads the space nor writes in it: every route that asks for the signed-in person's
place asks this too. A server that makes the copy with the member's real, public bundle and
devices of its own still passes this where the keys match:
ruling that out needs the account's own server to vouch for what a space's home says, which the
records do not carry. When two servers both publish a `member-account` of the same person, a
device-key sign-in and a token refresh ask that each of those servers lists the device with the
same thumbprint. A server counts as publishing the account only while its latest member record
for that person is confirmed. The admin is told once (`federation.account_homes_differ`).

**A named id is not free.** A replica can hold a member's place in a space before, or without, the
account it names. Registration lets the client choose the id, so no account made on a server takes
one that the server already names: in a space's member, group, grant or key rows, as a federated
personal vault, or as an erased account.

**Members of a space that changed homes.** A space's new home holds the members of a former home as
copies that it does not speak for. It publishes such a copy as a `member-heir` record, `{0: 1, 1:
user id, 2: the server the copy follows, 3: the account as a member-account payload}`, only when it
has that server's own word for it: the space's records hold a `member-account` record of this user,
signed by the server the copy follows, with the same sealed private keys. What a former home alone
says of a member, in a `member-heir` record of its own, is never published again, so it can't have
the next home publish an account it was never told. A replica applies a `member-heir` record as it
applies a member's account, except that it only makes a copy where there is none or updates one that
follows the signing home: never an account that began there, a copy that follows another server, or
one whose personal vault it federates. A copy made this way remembers the server it came from, takes
that server's own record when one arrives, and follows it from then on. That record replaces all
the copy held, its keys and the history of its bundles too, whatever key version the other server
gave them. This carries a member on to a
replica added after a promotion. A home that only has the member from such a record itself, after a
second promotion, serves them but does not publish them to further replicas.

**Signing a member's device out after a promotion.** The new home also publishes
`member-signed-out`, `{0: 1, 1: user id, 2: up to 1024 of {0: device id, 1: when it was registered
(Unix seconds), 2: DPoP thumbprint, absent when none}}`: registrations of the member's devices that
were really removed at it, by a sign-out or by an earlier home's record of one, of devices not
registered again. A device that is only missing from an account's list is never named, so one added
at another server is not taken for a signed-out one. A replica removes a registration it holds, with
its sessions, only when the registration time and the key are the ones named: a device that signed
in again since is another registration and stays. An entry with no key, from a server that had
cleared it before the sign-out (its admin ended the account's sessions, or a refresh token was used
twice), matches the registration of that time under any key. It does so for a copy only, and only if the copy
follows the signing home, or a server whose `member-account` or `member-heir` record of this user
the space holds. It never touches an account that began there, a copy it speaks for, or one whose
personal vault it federates, and a space that was never the member's home can touch nothing. It is a
removal only. A list signed by a former home of the space is passed over when a later account record
of that user is held. A replica added after a promotion may hold no word of the server its copy
follows: a sign-out does not reach that copy.

A server keeps a sign-out to pass on only for an account that could be published to another: a copy,
or one whose own vault or a space it is in is federated. A server that federates nothing of an
account records none.

A device signed out at a new home is **not** signed out at the account's own server, if that still
runs or comes back: its next record lists the device again, and the replicas that follow it take it
back. Sign a lost or stolen device out there too. A server that never held the device can't name it.
A device whose key was cleared before its sign-out, and that had signed in again at the account's own
server without being removed there, is the same registration, so a replica removes it until that
server's next change of the account brings it back.

A replica that was updated after it stored these two records applies them once, when it first starts
on the new version. An account record stored earlier is applied again only where no account is held
yet, or when the space's home signed it and the copy held is not newer. So a replica updated after
several changes of home can keep out a device that an up-to-date one would have taken back: the
member approves it there again.

**An account erased here stays erased.** A server remembers the accounts that a person, an admin or
their home erased on it, and no `member-account` or `member-heir` record makes one again. One case
can be undone: an admin who erased a **copy** of another server's account gets it back by accepting
that person's own vault from their server again. The erasure removes the offer already accepted, so
the next one is put to the admin. An account erased by its owner, or at its own server, stays
erased. The first record dropped for an erased account is logged once, without saying whose it was.
The copies that went because their server was unpaired are not remembered: they come back with a new
pairing. Accounts erased before this version are not known.

**Which server speaks for an account.** A copy follows the home of its personal vault, or else the
server it came from. A promotion that makes this server that home makes the account this server's
own: it takes no more records for it. No password record, security stamp, second step, passkey or
session ever moved, so a signed-in device goes on with its device key. To get a password there, the
person sends `POST /kem/v1/account/password/first/start` and
`POST /kem/v1/account/password/first`, the second with a fresh answer of a passkey or security key
(`proof`). An account with no passkey, security key or second step there sends `keyProof` instead,
from a device that may sign in by its key, signed with the account's signing key (docs/crypto.md,
"Proof for a first password"). One with a second step and no passkey adds a passkey with that step
first. Both routes refuse any account this server did not take over, and any account that has a
password here. If the former home replaced the account's keys before this server took it back, no
device can make the proof: such an account is left with the devices that are signed in. The server that was the home
follows the new one for an account that began on it: the name, the wrapped root key and the keys (it
drops its own password record when those changed, since that password no longer opens them) and the
devices. It never takes an address, a role or a security stamp from the new home and never adds a
device to an admin's account. A device the new home does not list is removed there, also one that
signed in there again after the home moved and that the new home has not heard of. A device the new home adds cannot sign in there by its key, not even
once that server is the home again: only a device that registered at that server itself, with the
key it had there, can, and none while the account has a single sign-on link. A sign-in counts as
such a registration only while the server speaks for the account (it is no copy, and the home of the
account's federated vault is this server), decided in the transaction that writes the device. At
another time the device keeps a mark it has for the same key and gets none, and a key another server
lists for a device takes the device's mark with it.

**When an account that began here comes back.** A promotion, a take-back or an accepted demotion that
makes its first server the home again does this in the transaction that changes the home:

- every device that did not register here with the key it has now loses that key and its refresh
  tokens, so its access tokens and open sockets end at once (both are checked against the device's
  key). That takes in the devices the other home listed, one approved from such a device, and one of
  the person's own that signed in here only while the account was away: it signs in again;
- device approvals, waiting or answered, are deleted;
- a waiting change of address is deleted.

The rest needs nothing, for these reasons. A **password**: a home sends no OPAQUE record, so it can
make this server drop the account's (by changing the KDF settings, the wrap or the key version) and
can never set one. **Passkeys, security keys, second steps, recovery kits, passkey wraps and single
sign-on links** are no part of what a home sends, and adding one takes a session here, which a home
cannot open: it has no password, passkey or provider link of this server, and a device it listed
cannot sign in by its key while the account is homed elsewhere. What is here is the account's own
and stays. A **half-finished sign-in** began with one of those credentials, or with an approval,
which is deleted. The **wrapped root key, KDF settings and keys** are the last ones the home sent
while it spoke for the account; none of them signs anyone in. A device of an account that had moved
before this server began to record registrations, whether or not it was back by then, has no record:
like a device the other home listed, it cannot sign in by its key.

**When nobody can sign in.** An account that comes back needs a password record kept here, a device
that registered here, a passkey or a single sign-on link to the provider that is set up, switched on
and offered for its address. A device of an account with a link never signs in by its key. It can
have none: the person changed the
password at the other home, so this server dropped its record, and signed in only there since, on a
new phone for example, with nothing else set up here. This server then holds the whole vault and the
person cannot sign in to it. That is what keeps a former home from planting a way in, and there is no
other way in: a Recovery Kit opens the vault but signs nobody in. The console says so before the
server is made the vault's home (`noWayIn`, below). The same holds for a copy promoted with no
device, passkey or such a link.

**An account that began on another server** keeps everything when it is promoted here: its home was
its authority until then, so the devices its home had listed by the promotion sign in by their keys,
whether or not they ever did so here, sessions go on, what a signed-in device added here (a passkey,
a second step) stays, and nothing that home sends afterwards is applied.

**Space roles, policies and keys.** The home of a space also publishes the rest of what only it may
change, one home record per entity whenever the entity changes, and a record saying it is gone when
it was removed (`kemlock-federation`, `spaces.rs`, has the payloads): kind `space` (the space row
with its key version), `space-member` (the confirmed member's role, custom permissions, state, sealed
space key and confirmation), `space-group`, `space-collection` (with its grants and key version),
`space-keys` (the collection keys sealed to one member), `space-policies` and `space-held` (the ids of
the live items a key replacement left held, the whole set each time: a replica replaces its own set
with it, so it keeps the same held state and never serves a held item as live; made only for a
space that has held items or had them). From the release that signs key boxes (docs/crypto.md,
"Signed key boxes"), a `space-member` record may carry field 12 (who sealed the space key, and their
signature) and each key copy of a `space-keys` record a fourth part (the same for that copy); both
are left out when nobody signed the copy. A peer that predates it refuses a record with either as
malformed, so **upgrade every replica before its home**: a home that signs boxes sends the new fields
to every peer, and an older replica then refuses those records and stops applying that space. A
revoked or removed
member is a "gone" record, which takes their grants, group seats and key copies out of the replica
too. A replica applies them only when they are of the vault's current epoch and signed by its home;
a stale-epoch one is quarantined like the rest and shows in the vault's quarantine list for its
admins to redo or drop. **A space homed at another server binds nobody here.** A replica applies the member, group, grant and
key records of a space as its home made them, for any account id, an account that lives on the
replica included: that is how a person whose account is on server B (and whose vault federates to
A) is a confirmed member of a space at A, how a copy from a third server joins one, and how the users
of an old home keep their membership after a promotion. So what a space's policies do is decided
by who is its home, not by who its members are: a space whose home is not this server is left out of
every policy check here (Require SSO, single space, two-step to join, no Sends, show the email,
master password rules and the rest), and does not count toward what the spaces of this server say.
Require SSO means this server's identity provider only. The residual: a foreign home can list a
local account as a member of its own space. It has no effect on the account's sign-in or on its
policies here, and a key copy sealed to the account's real public bundle opens only for the account.
A `space-policies` record carries `noPasskeyUse` ("Members can use shared passkeys" turned off) as field 17, written only while it is on; a record without it has it off. A peer that predates the field refuses a record that holds it as malformed, so a space whose Owners close its passkeys needs every replica upgraded first, as for the signed key boxes. A space's home may only change that space's own entities: a record that names a collection or group (as its own id, a parent, the group of a grant, the collection of a key copy, or one that is gone) that already exists in another space at the replica is refused and logged, and the records after it still apply. Ids are one namespace on a server for items too, and whichever vault or space used one first keeps it: a change naming an item id another vault holds is left out. The admin is told of either once, by an event naming the vault whose record was left out (`federation.item_id_taken`, `federation.collection_id_taken`), and of the server that homes the space holding a taken collection or group id (`federation.collection_id_held_by`). The refused space records stay stored and are applied again when a space or vault is deleted here, and at start. Writes to the home-only parts of a federated space
(`/kem/v1/spaces/{id}/` `members`, `collections`, `groups`, `grants`, `key-replacement`, `reseal` and
`policies`) are refused at a server that is not the home with `409`, a
`urn:kemlock:problem:home-only` problem that names the home (`home.server`, `home.address`) and the
`X-Kemlock-Home` header; at the home, a write that succeeded makes the home records at once and
nudges the replicas. Deleting the whole space (`DELETE /kem/v1/spaces/{id}` and
`DELETE /admin/v1/spaces/{id}`) is refused the same way; at the home it makes no record, only queues
the erasure ("Erasure reaches replicas") and nudges the replicas.

**Event logs.** Each server has two switches per peer, both off by default: Send ("send our logs")
and Pull ("pull their logs"). Logs flow from one server to another only when the sender's Send and
the receiver's Pull are both on. What flows is the event log of the federated vaults the two share:
the events whose actor is a member of the vault. A server with Pull on for a peer asks
`Events` for each shared vault after the id of the newest event it holds from that peer (event ids
are UUID v7, so they sort by time); a server answers only while its Send for that peer is on, and
refuses otherwise. A server with Pull off never asks. The receiver keeps what it got beside the vault,
apart from its own log, for its admins (`GET /admin/v1/federation/vaults/{owner}/events`); an event
not in id order after the cursor fails the pull. Nothing else of the log (addresses, sign-in log)
travels.

**Unpairing.** An admin unpairs a peer (`POST /admin/v1/federation/peers/{id}/unpair`): copying
stops at once, and the server asks the peer to delete what it holds. The ask is a notice, an
envelope signed with `sig1("federation-forget", body)` by the unpairing server, sent over a session
as `Forget`:

| Key | Field |
| --- | --- |
| 0 | version `1` |
| 1 | from: the server that unpairs |
| 2 | to: the server asked to delete |
| 3 | issued at (Unix seconds) |

The receiver checks the signature against the key it pinned, that the notice is from the peer that
sent it and to itself, and that it is at most 5 minutes old. It then deletes what it holds because of
that peer, and forgets the peer: the vaults the peer is the home of (a space with everything in it;
for a personal vault the account copy, its items, devices and sessions), the account copies that
came from the peer, the attachment files of those vaults, the offers the peer made and the event log
entries it sent. A vault or an account that lives on the receiver is never touched, and neither is a
copied account that holds anything in a personal vault no server copies here: the peer never had
it, so that account stays and becomes the receiver's own, as does one that a space of another
server still has (see "An account that is kept"). It answers
`Forgotten` with the counts. The unpairing server removes the peer from the replica order of its
vaults (a vault left with no replica is Local again), forgets it, and the answer of the route says
whether the peer was asked and what it said it deleted. **The peer can't be forced to:** a peer that
is down, that refuses or that is run by someone else keeps what it has, and the answer's `notice`,
which the console shows before and after, says so. Removing a peer without asking
it (`DELETE /admin/v1/federation/peers/{id}`) forgets it the same way, in one transaction.

**Taking back first.** The peer may hold the only copy of something, when people went on saving
there while the two could not reach each other. So before it sends `Forget`, the unpairing server
takes back every vault homed here that the peer holds, shared or being removed, as it does when it
stops copying one, and lists the peer's Sends of each personal vault: the peer leaves out what it
copied from the asker, so a Send listed that is not held here was made there and can't be taken.
When anything is left, a file does not come in time, or the peer can't be reached, the route answers
409 `unpair-would-lose-changes` with `vaults` and `unreachable`, and nothing is unpaired. With
`?anyway=true` nothing is taken back: the admin has accepted the loss, and the peer is given 10
seconds to answer the notice, so one that is slow or hostile can't block the unpairing. When the
notice was sent and no answer came, because the time ran out or the connection dropped, the response
says `noAnswer`: the peer may still be deleting. Only the peer's own refusal counts as an answer,
and none takes back a notice an unpairing stopped by `anyway` had already sent: the answer then says
`noAnswer` whatever the second notice gets. In a normal unpairing whose files were all taken back,
the same is answered in place of 409, since nothing here is at risk. A change saved on the peer
between the take-back and the notice is not seen, and neither is one its admin has cancelled from
"Waiting to be sent".

The route has 5 minutes, not the 30 seconds of other requests, and the work goes on when the request
is cut off. Only one unpairing of a peer runs at a time, but `anyway` stops one that is not and
takes its place. The audit log records that it was asked for before anything is sent, then whether
it was done or refused, each time saying whether `anyway` was asked for.

A revoked or contested peer is not asked, since its key can't be trusted. A paired one is, from the
peers list as from its security page.

**What each console shows afterwards.** The server that was asked says who ended the pairing, and
both can still name the other until they restart (a note in memory, `ended` in the overview).
Vaults the ended peer is the home of, or a replica of, show it as not paired, and nothing counts as
waiting for it. A server that was not told (it was down, or the peer was revoked) finds its sessions
closed without a reply to its hello. It shows that peer as refusing it (`status.refused`), not as
offline. A server whose clock is far off or that has too many sessions open closes the same way, so
the console says "may have".

**Identity key rotation and revocation.** A new identity key is accepted only through a rotation
signed by the old key (or by pairing again), and a stolen key is revoked with a record that goes to
every peer. Both are envelopes whose body is deterministic CBOR:

| Key | Field |
| --- | --- |
| 0 | version `1` |
| 1 | kind: `1` rotation, `2` revocation |
| 2 | server id |
| 3 | the key being replaced (rotation) or revoked (revocation), 1984 bytes |
| 4 | issued at (Unix seconds) |
| 5 | rotation only: the new descriptor, its envelope bytes, self-signed by the new key |

A receiver first checks a record under the key it names (field 3), before it answers anything from
the keys it holds: a record nobody signed gets the same answer whether or not the server is known
here. A **rotation** is signed with `sig1("federation-key-rotation", body)` by the *old* key. The receiver
accepts it only when the old key is the one it holds for that server, `issued at` is not more than
300 seconds ahead of its clock (nor older than a descriptor lives, 37 days), and the new descriptor
is for the same server, verifies under its own key and carries another key. The old key may be a
stolen one, and a thief can make a new key and sign both, so a rotation **pins nothing until this
server's admin confirms it**, as a promotion does (unless `federation_promotion` is `auto`, which
applies it at once): it is kept, with the SHA-256 fingerprint of the new key, once for each pair of
old and new key (at most eight for one server signed by the same key, so what one key signed
neither takes another's room nor stands in for it), and the console lists it
(`GET /admin/v1/federation/rotations`), once for each new key. The admin compares the
fingerprint with the peer's admin and confirms (`POST /admin/v1/federation/peers/{id}/rotation`,
`?fingerprint=` when several new keys wait; every rotation to that key is then applied) or refuses
(`DELETE` on the same path), both with a step-up
token. Until then the old key stays pinned and the new key's sessions are refused; a revocation of
the old key counts as before. On confirmation the receiver pins the new key and remembers the old
one, with when it replaced it. A rotation that keeps the server's
addresses takes the descriptor's operator and suites at once. One that **brings other addresses**
does not: this server keeps dialling the addresses it knew, and the new addresses, operator and
suites wait for its admin (`GET /admin/v1/federation/address-changes`; `POST` on
`/admin/v1/federation/peers/{id}/address-change` with `{addresses}`, the ones the admin read,
follows the server and answers 409 when others wait by then; `DELETE` keeps the old addresses; both
take a step-up token). The key that signed a rotation may be a stolen one, and the
addresses decide where this server connects.

A **revocation** is signed with `sig1("federation-key-revocation", body)` by the key it revokes. A
receiver that holds that key stops trusting the server (`revoked`) until it is paired again with a
new code. A revocation also counts when it is signed by a key the receiver **replaced** in the last
30 days: that is how the owner of a stolen key answers a thief who rotated it away. A rotation
signed by a key that turns out to be stolen can't be told from the thief's, and a copy of an old
key that leaks within 30 days of an honest rotation can sign the same revocation, so the server is
not revoked but **contested** (peer state `contested`): no session is accepted from it or opened to
it, so nothing syncs either way, nothing it sent or holds is deleted, and the console shows it in a
card of its own. Its admin settles it: unpair it and pair again with a new code, or, knowing the
rotation was honest, trust it again (`DELETE /admin/v1/federation/peers/{id}/contest`, with a
step-up token). A revocation signed by the key the receiver holds still revokes outright, a
contested peer too, and a contested peer whose pinned key is revoked can't be trusted again. So does
a revocation of the key a waiting rotation would pin: the rotations that would pin it are dropped
(with a learned key's copies, the key they replace), and a rotation from or to a revoked key is
refused. A revocation of a key replaced longer ago does nothing, and so does the same record twice:
a replaced key contests a peer once, whatever it signs afterwards, and what was settled for one key
says nothing of another's. One of a key the receiver doesn't know is refused, not
taken as known, so the sender offers it again once the rotation that brings the key has arrived;
a server delivers its rotations before its revocations. The history of a peer's keys goes when the
peer is unpaired.

Records are posted to `POST /fed/v1/keys` (204, or a bare 400), not sent over a session, because
after a rotation the new key's sessions are refused until the record is applied: a server delivers
its pending records to a peer before it opens a session to it. The route is open, because a record is
its own authentication, so it is rate-limited: 20 posts a minute from one source address (an IPv6
one counted by its `/64`) and 300 from all addresses together, then `429` with `Retry-After`. A
record that wasn't delivered is sent again at the next visit. Each server keeps the newest record of
each kind for each server, with the others beside it: rotations for 37 days, so a peer that missed
one gets it before the next, and revocations at any age (at most 32 of a kind). A record dated
before the newest is kept too when it names another key. It passes them on to its other peers, so a revocation reaches peers the
revoked server isn't paired with. The admin console rotates with
`POST /admin/v1/federation/identity/rotate` and revokes with `.../identity/revoke`, both with a
step-up token; a revoking server takes a new key and every peer must pair with it again.

**Relaying across a chain.** A vault's home and replicas need only form a connected chain of
pairings. A server that is paired with the next one in the chain still checks the origin signature
of a change made by a server it never paired with, so it needs that server's identity key, which it
learns from a peer that holds the vault. `Origin keys` (type 14) asks a peer for the keys of the
other servers in a vault's set, and the peer answers with one **attestation** for each key it holds
(pinned at pairing, or learned itself), an envelope signed with `sig1("federation-key-attestation",
body)` by its identity key:

| Key | Field |
| --- | --- |
| 0 | version `1` |
| 1 | vault (an owner, 17 bytes) |
| 2 | server id: the server whose key it is |
| 3 | its identity key, 1984 bytes |
| 4 | attester: the server that signs, the peer that answers |
| 5 | issued at (Unix seconds) |

The receiver trusts the attester as it trusts the pairings of the chain: it checks the signature
under the key it pinned for the attester, that the attester is the peer that answered, that the
record is for this vault and names a server in the vault's set (or, from the vault's home, one that
has left it), and that it isn't about itself. A key
learned this way is kept and used only for servers the receiver isn't paired with, and it is not
enough to act as a home: a home record signed with it is quarantined and a promotion to it is held
("Home epochs, promotion and the fence"). A key from
pairing always wins, a different key from another attester than the first is refused, and a
rotation or revocation of the server's key (above) updates or drops it. When a peer vouches for a
key other than the one pinned at pairing, the pinned key stays and the admin is told
(`federation.pinned_key_differs`); an unconfirmed rotation looks the same, so the pairing is not
refused. A change from an origin
that is neither paired, nor in the vault's set, nor known to have left it is refused whatever key
signed it. The replication
job asks at each visit, before it pulls.

**Duplicate tags.** Where server matching is on for an owner, the device uploads the duplicate tags of
each item revision it writes (`docs/crypto.md`, "Duplicate tags"), and a tag is valid only for the
revision it was made for. The tags travel with their revision: after a replica pulls a vault it asks
the peer for the tags of the items it holds without any at their current revision (`Tags`), and keeps
those made for the revision it holds. A replica where matching is off for the owner asks for
nothing, a server where it is off answers with nothing, and a tag for another revision does nothing,
so a vault that never turned matching on sends no tag anywhere. Tags are not in the origin-signed
change record, which is signed once and before the device uploads the tags of its revision: they are
hints (a tag says two items might be equal, and the device compares the values before it shows a
group) that arrive over an authenticated session from a peer that holds the vault.

## Erasure reaches replicas

When a home erases a vault (a person deleted their account, a space went with its last owner, or
an Owner or a server admin deleted a space), each replica holds a copy that has to go too. The home queues the erasure for each replica of the
vault in the same transaction that deletes the vault, because the vault's federation settings are
deleted with it. What the home kept about the vault goes in that transaction too (the events its
peers sent, how far its files were copied, versions kept from a peer, its ranking, and a space's
offer); the queued erasures are what stays. The replication job sends a queued erasure as an `Erase` request (type 16) in the
peer's next session, soon after it is queued, and completes it when the peer answers `Ack`; a peer
that is down keeps it queued, and one that refuses (the sender is not the vault's home) leaves it
queued too, to be tried at the regular visits.

A space is not deleted on purpose while a promotion another server signed is held at its home
(`held_demotion`, "Home epochs, promotion and the fence"): that server is already the home by its own
settings, would refuse the erasure for good and would keep the space. The deletion is refused with `409`
`urn:kemlock:problem:home-change-waiting` until a server admin settles it (below). The home is also read
again in the deleting transaction, so a space whose home moved after the request arrived is refused with
`home-only`, as the fence refuses it.

Deleting an account is refused in the same way, with the same `409`, while such a promotion is held at
the home for the account's own vault or for a space only that account is in. It is asked before the
proof is spent and before a deletion is scheduled, and again in the erasing transaction; a scheduled
deletion that is due meanwhile stays on the schedule and is tried again at the next daily run. The
erasure of an account copy its own home asked for, or that goes with an unpaired peer, isn't held up.

What settles it is accepting the promotion (a space is then deleted at its new home), refusing it and
then taking the other server out of the vault's servers, or unpairing that server. Refusing alone doesn't
last: the server announces the promotion again at its next visit, within minutes, and it is held again.
Taking the server out alone is refused while its promotion could still be accepted: it is answered first.
None of these makes the other server delete a vault it is the home of by its own settings: its own admin
or the vault's owner does that there.

A replica accepts `Erase` only from a paired peer that is the vault's home by the settings it holds,
that is, for a vault its admin accepted; an offer, accepted or not, is no ground for it (a vault with
no settings is acknowledged, and a pending offer of that home is closed). A peer that neither holds
the vault nor was ever its home is acknowledged too, with nothing deleted, and every other request
it makes about the vault is answered `unknown vault`: it can't ask which vaults are held here. It then deletes, in one
transaction that reads the home again under the lock (a promotion in between refuses the erasure,
and nothing goes), the
vault's items and every version of them, the change log, attachment rows, home records, cursors,
the offer and the federation settings, and, for a personal vault, the copied account with its
devices; for a space, the space itself (members, collections, groups, grants, keys and chain) with
the account copies of that home that were here only as its members, as when a home stops copying;
then it deletes the attachment files. It wakes the devices connected to it that follow the vault,
and a space's members on their own channels. A personal vault whose account lives on the
replica (is not a copy) is never erased by a peer: the replica refuses, with the detail "this server
holds that vault's account itself", and deletes nothing, however the sender came to be taken for
its home. The home takes that answer as final: it drops the queued erasure and logs it, instead of
asking at every visit. A replica that holds nothing of the vault answers `Ack` too, so a repeated erasure (a lost
acknowledgement) is harmless. Both servers log it, and each writes an event
(`federation.erasure_forwarded` at the home, `federation.vault_erased` at the replica) that names
the vault and the peer and holds no name or email.

### A home that stops copying

A home that takes a server off a vault's list, or makes the vault Local, queues an entry for that
server in the same write, in the same queue as erasures; naming the server again drops the entry.
What tells the two apart is that the home still holds the vault's settings. The job then sends an
`Offer` (type 9) with the home's epoch and an empty list of replicas, over the same authenticated
session: not being named is what says it, and a server that is left out has no business knowing which
servers stay. No message or signed format is new, and the trust is that
of `Erase`: the vault's home deletes the copy it asked the server to hold.

The copy may be the only place a change is, when people went on saving there while the two could not
reach each other. So the home first takes what the server holds: it pulls, compares the hash trees
and fetches what differs, and fetches the attachments. It takes no file over its own file size limit
(and none over 512 MiB), and at most 2 GiB of files an hour from one server, so a server that was
taken off can't fill its disk. A file the server lists and doesn't hold (one uploaded at a third
server and never opened there) is nothing to take. It sends the offer only when all of it arrived, and only if the server has not been named again meanwhile. This work comes after
the shared vaults' items in a visit, and every copy being removed shares one time limit. A file
that does not fit goes on where it stopped at the next visit (what arrived is held in memory, so a
restart starts that file over). A visit starts after the vault it tried last, so one large vault
doesn't keep the others waiting. The console says why a copy still waits. The server checks too, and keeps the whole copy while it holds a version the home
has not taken (by the home's own pulls, which is why the home pulls again before it asks, also after
a restart), or a Send that was made there. A Send made on a replica is never taken: it goes when its
owner deletes it there. Both consoles say which of the two holds the copy up. A version whose queue
was cancelled ("Waiting to be sent") is never sent, so the server keeps the copy while it has one
the home lacks, until the queue is resumed. Taking one vault off one server has no `anyway`
override: if something only that server holds cannot be brought, the copy stays and the console
says it is unsynced. Unpairing a whole server can still go ahead with `anyway`.

The server acts only for the vault's home as it holds it, and only for its current epoch or a later
one. It drops the offer of that peer, so an offer not yet accepted can't be accepted any more, and
deletes an accepted copy as an unpairing does: a space whole, a personal vault with the copied
account, and the copied accounts of that home that were only there for this vault. An account that
holds anything in a personal vault of its own that no server copies here (an item, a file or a Send)
is never one of those: the space goes and the account stays. Sends copied with the vault go too,
also when the account stays for a space. The vault's home and epoch are read
again under the lock that deletes, so a promotion that got in between stops it. Nothing is
remembered as erased, so the vault can be offered again. It answers `OfferStatus` with `declined`,
which completes the entry. Anything else keeps the entry, to be sent again at each visit; a server
of an older version refuses the offer, and is asked again after it is updated.

A server that calls itself the vault's home (its admin promoted it, perhaps while the two could not
reach each other) deletes nothing and answers "this server is the vault's home now". Both consoles
then say that two servers call themselves its home, until the pairing ends or one of them gives the
vault up. A personal vault whose account lives on that server is never deleted either: that answer
is final, and the entry is dropped. What the consoles say of kept copies is in memory: after a
restart it is back after the next visit, within 5 minutes, and goes when the home copies the vault
to the server again.

**An account that is kept.** A copied account that stays when the server it came from stops sharing
(a withdrawal or an unpairing, on either side) goes on following that server while that server still
shares its personal vault or a space it is a member of. Else it follows the home of its own
federated personal vault, which this server's admin accepted or made. Where there is none this
server keeps it. A shared space never makes its home speak for an account: anyone who homes a space
can list a person in it, with keys and devices of its own choosing. A server that unpairs applies
the same rule to the accounts still marked as that server's, and a server that takes over a space
applies it to members marked as copies of a server it is no longer paired with.

A kept account belongs to this server: nobody else speaks for it, and its devices go on signing in
by their keys. The admin agreed to a copy, not to an account, so it gets no password, passkey or
single sign-on until an admin of this server allows it (Users, "Allow an account here", which asks
for a fresh sign-in and is audited). Until then its profile says `awaitsAdmin` and those calls
answer 403 `account-not-allowed`. Allowing removes the account's passkeys, single sign-on links,
Recovery Kit, emergency contacts and sign-in requests (waiting or approved): whoever held it as a
copy could have left them, and the person adds their own again. The devices already listed keep
working, and the dialog says how many there are. An account with no password here and no device that
can still sign in is not allowed (409 `account-no-way-in`): allowing it would take away the only
ways in there were, and a first password needs a signed-in session. Give it back or delete it.

While it still waits, the server it was kept from may go on signing its devices out, so a device
lost there stops signing in here too: by the signed-out lists of its spaces, and, where it homes a
shared space that has the person as a member, by the account record it sends. That record is refused
as a whole, but a device it no longer lists (the same id and registration time, and the same key
where the device here has one) is signed out, unless the device registered at this server itself.
Records of two spaces have no order between them, so a device that the newest record of any of those
spaces still lists stays. Nothing else the server says is taken: no new device, key, password or
role. Where that server is paired again and the account has no password here, an admin may instead
let it look after the account again (Users, "Let <host> look after it again", step-up and audit,
`POST /admin/v1/users/{id}/give-back`): the account is a copy of that server once more. What that
server said in the meantime applies from the next visit, without a change there: this server drops
the records it holds of the vaults that server homes, and reads and applies them again.

It stays kept. If the server it came from shares a space with that person again, the space treats
them as any account that lives here and was not in it: they are left out (the log says so). An offer
of the personal vault of an account this server speaks for, kept or allowed, can't be accepted
(`account-kept-here`), whoever makes it, and one already waiting is dropped when the account is
kept. To take another server's copy of it, delete the account here (after saving what it holds) and
accept that person's own vault from their server.

**A home that no longer shares without saying so.** A pairing that was ended and made again leaves
the other server with copies the home does not share with it any more, and was never asked to
delete. When a vault's home answers in a session that it does not share the vault with the server
holding it (`unknown vault`, or that the server is not in the vault's set), that server says
so on that vault (`homeStoppedSharing`), counts no lag or waiting changes for it, and deletes and
changes nothing: that answer is not a withdrawal. It goes when the home shares the vault again. It
is kept in memory, so after a restart it is back after the next visit.

An entry waits for a vault that still exists. When the vault leaves this server without having been
deleted here (its home took the copy back, or the pairing with its home ended), the entries go with
it: without the vault's settings they would be read as erasures. A restore from a backup drops them
too, and logs how many.

## Pairing over HTTP

The three pairing messages travel between the two servers as plain HTTP bodies, authenticated by
the code alone: `POST /fed/v1/pair/start` (message 1 in, message 2 out) and
`POST /fed/v1/pair/finish?initiator=<server id>` (message 3 in). The code is kept in memory for 10
minutes. A message 1 that is malformed (not the CBOR map of the table above, a missing field, a
version other than 1, the receiver's own id as the initiator), and one whose key share the receiver
can't read, is refused. One that is answered does not use the code up, since nothing shows yet that
its sender knows it and anyone can send one: the code is used up when a message 3 opens, which only
the holder of the code can make. Each answered message 1 starts a run that lasts 10 minutes (at most
512 are kept, the oldest making room) and gives its sender one guess at the 60 bits. A message 3 is
tried against every run under its initiator id, and one that opens none leaves them as they were, so
neither junk nor another run in that name (a server id is no secret) cancels the pairing its admin
is in the middle of. The two routes answer 429 past 20 requests a minute
from one source address (the address the server's request layer settled, which honours a trusted
proxy; an IPv6 address counts by its /64) and past 300 a minute from all of them together, so one
host can't use up the limit of the admin who is pairing. After a successful exchange each side holds the other's verified
descriptor and the fingerprint but pins nothing: its admin compares the six words and confirms
(`POST /admin/v1/federation/pairings/{peer}/confirm` with `fingerprintMatches`, the `identityKey`
compared, and `sameServer` where it is needed), and the admin acknowledges the three points of "Peers
run by other organisations", which the server keeps as the record of the data sharing. An operator
name is the peer's own claim, so the three are asked of every peer, unless the admin says the server
is their own (`ownServer: true`), which counts only when both carry the same operator name.

## The replication job

One run per paired peer, under the lease `fed-peer-<peer id>` in `job_leases`: open a session (read
the descriptor from each address of the peer, check it against the pinned key, connect
`/fed/v1/session` as a WebSocket, handshake); send the erasures owed and any promotion this server
made; then vault by vault, for each federated vault both servers hold, offer it (home to replica),
publish member records (home), pull home records, nudge the peer with this server's latest vector
when it changed, and pull items since the peer cursor; then compare hash trees (hourly, and the
first time after the peer was away) and copy files; end the session. A visit stops at its deadline
between vaults and the next one starts with a vault it didn't reach. A peer is visited when it has never been, when it nudged us, when this
server has a change it hasn't told it of, every 5 minutes, and after a failed run with a delay of
15 seconds doubling to 5 minutes. A change of a vault whose last work stopped short waits for the 5
minutes; while an offer waits for the peer's admin, the visits come every minute. They end sooner when the
peer accepts: its first request about the vault makes it due.

**Changes that move no vector.** A device, a member, a right, a key or a sign-out is a home record,
not an item. After a request that may have changed one (any successful write to the APIs but those
of items), the home makes the records of its federated vaults at the next tick, at most one pass
every 5 seconds, and a record is made only where its content changed. A record a peer has not been
nudged about makes the peer due, and the `Nudge` is the same one as for items. A replica pulls after
any `Nudge` from a vault's home, whatever the vector says. So a device that signed in at the home can
sign in at a replica within seconds. A change made without a request (a command-line tool, a
scheduled job) waits for the 5-minute visit.

The descriptor is signed afresh a week after it was issued (so peers always read a window with at
least 30 days left) and the KEM key is replaced at 30 days, both while the server runs; the old KEM
key stays until the last descriptor that names it has expired.

## Failover on the Klavidor API

`GET /kem/v1/config?vault=user:<uuid>` (repeatable, `space:<uuid>` too) answers, for each federated
vault this server holds, the epoch, the servers in failover order (the home first; each with its
base URL, its identity key and its role) and the signed promotion record of the current epoch.
`GET /kem/v1/sync` lists, beside the items, the versions held beside an item's head (`siblings`), for
the account's own vault and each space it is confirmed in, on its last page; a space's versions carry
the item's `collectionId`, as its items do. The list has a limit, as an app reads no answer over
8 MiB: the account's own vault's sets come first, then each space's, by item, up to 2 MiB of
ciphertext, and never past what keeps the answer under 8 MiB beside the page's items. A set larger
than 2 MiB goes alone, once no other is listed. A set is listed whole or not at all, since a resolve
that names no version drops those below the head, and one of more than 64 versions is never listed,
as no app reads it. A set left out only leaves its head held by a client that needs it: it comes with
a later answer, once those before it are resolved. The merge is itself a change, so the next sync from the
cursor read before it lists them. A device merges them with the head, writes the result as
the next revision and calls `POST /kem/v1/items/{id}/siblings/resolve`, naming the versions it merged
(`{"merged": [{"revision", "hash"}]}`, as docs/crypto.md says). The server drops those, names them in
the new head's lineage and leaves any other beside it; with no body it drops those of a revision
below the head's. It refuses once the head has been sent to a peer. For a space's item the caller
needs edit on its collection, checked again as they are dropped.

`/config` needs no sign-in, so whoever knows the id of an account or a space learns the current
servers of its vault and, from `earlierPromotions`, its former homes too: their ids, their identity
keys and when each took over (the time in the signed record). It lists at most 8 earlier records for
a vault, and one call asks about at most 32 vaults. Each address may read `/config` 120 times a
minute.

### What a device does with a changed server list

The app and the extension keep the list of the servers of the vault, and ask the person before they
take a new address from it. A changed list is taken from the home the device already knows. A list
read from a replica never adds a server.

The question names the address the vault syncs with now, the address the vault is said to live at
when the home moves, and every address the device didn't know. Nothing is sent to a new address
until the person agrees, and a no leaves the old list as it was. In the app, closing the question or
locking the vault is a no, and a change said no to is asked about again only after the next unlock.
The extension keeps the question until it is answered and remembers a no.

The home moves only with a promotion record that is signed by the new home under the identity key
the device already had for it, names the device's home as the previous one and starts the next
epoch, or follows from that home through the earlier records. The person is then asked. Where the
device missed a move in between, so the new home can't be traced back to the one it knows, the
question says so and tells the person to go on only if they know their server moved. A server that
comes with another identity key than the one the device has for its address is refused without a
question, as is a record that names another previous home.

The web vault keeps no such list: it talks only to the server at the address it was opened at.

## What the console reads beyond the rows

The federation screens of the web vault read more than the peer and vault rows. All of it is under
`/admin/v1/federation`, behind the admin gate; every write (`POST`, `PUT`, `DELETE`) also needs a step-up
token (`Step-Up-Token`, the one `/admin/v1/step-up` issues). That includes promotion, accepting or
refusing a demotion, and rotating or revoking the identity key: a sign-in in the last five minutes no
longer stands in for the token. Each write that gets past that check is recorded in the audit log (the
events list) as `federation.admin.<what>`, by the admin, naming the peer when the request is about
one and never whose vault. The routes added for the screens are in the OpenAPI
document at `/admin/v1/federation/openapi.json`.

- **Identity keys.** Each peer and each waiting pairing carries `identityKey` (hex): the key pinned
  for the peer, or the one its descriptor offers.
- **Vaults.** Each vault carries `ownerEmail` (an account's vault), `members`, `sizeBytes`,
  `waitingChanges` and `noWayIn`: an account's vault that this server holds and may become the home
  of, where nobody could then sign in to the account (no password record, no device that may sign in
  by its key, no passkey, no single sign-on link the provider set up and switched on here still
  serves). The console warns before promoting it. A vault's name is ciphertext under a key only its members hold, so the server
  has none to give: a space has no email either, and the console shows its short id. `GET .../shareable` lists the
  vaults homed here that no peer holds yet (a vault whose policy went back to Local counts).
- **Peers.** Each peer carries `lagChanges` (versions this server holds that its last pull from the
  peer did not cover, counted to 100 per vault), `lagSeconds` (the age of the oldest of those),
  `lastChangeAt` and `lastChangeVault` (the newest item the peer wrote to a shared vault) and
  `theySendLogs` (this server holds event-log entries the peer sent; the peer's own Send switch is
  its own). A server's `name` is the host of its first address. `database` and `country` are
  this server's own, from its configuration; a descriptor carries neither, so a peer has none.
- **Now.** `POST .../check` visits every paired peer as the job would and says how each went;
  `POST .../consistency` compares the hash trees of every shared vault now, whatever the hourly
  schedule says, and visits an out-of-step peer soon after. The comparison runs to its end even if
  the request is cut off, and takes at most four minutes for each peer.
- **A peer's keys.** `GET .../peers/{id}/security` reads the peer's descriptor afresh and shows its
  suites against ours, the suite a session would use, its KEM key fingerprint and when this server
  first saw that key (a KEM key's creation time is not in the descriptor, so that is the nearest it
  can say of its age), its validity window and the last session. A descriptor that verifies under
  the pinned key is kept (in the `peer_security` table); when the peer can't be reached the kept one is shown.
  `GET .../peers/{id}/descriptor` serves it as a file.
- **This server.** `GET .../self` shows the descriptor, the identity fingerprint, the KEM key's age
  and the suites in order; `POST .../self/kem-rotation` replaces the KEM key now (the old one stays
  for the overlap), `POST .../self/identity-rotation` rotates the identity key through a signed
  record, and `PUT .../self/suites` signs the descriptor afresh with the suites turned on, in
  order, at least one of them one this build runs. The choice is written to
  `federation-suites.txt` beside the identity file, so a restart or a refresh keeps it. Changes
  of the keys take turns, and the identity file is replaced whole (written beside it, synced,
  renamed). A new identity key waits in `federation-identity.next` until the record that announces
  it is stored; if the server stops between the two steps, the old key is still in use and the
  `.next` file holds the announced one.
- **A key that is not the pinned one.** `GET .../mismatches/{peer}` shows the key offered, the
  pinned one, when it was first and last offered, how many attempts met it and the address this
  server dialled (the key is only ever met by this server dialling the peer; a session a peer
  opens to this server is refused before it says which peer it is), and the vaults that can't sync
  meanwhile. `POST .../mismatches/{peer}/keep-blocking` puts the admin's decision on record; the
  pin stays and the refusal with it (table `peer_mismatches`).

## Peer health

A server keeps a short, in-memory record of whether each paired peer answers. It is not part of
the wire format: nothing is sent to the peer for it beyond an ordinary request.

- **Probe.** Every `KEMLOCK_FEDERATION_PROBE_SECONDS` (default 60; 0 turns the probes off), per
  peer, the server fetches the peer's signed descriptor (`GET /fed/v1/descriptor`, the public route)
  from the peer's addresses in order and checks it against the key pinned at pairing. An answer
  from another server, an expired descriptor or no answer is a failed probe. A probe has a timeout of
  10 seconds. The delay stays the same until the peer is `offline`, about three minutes after it
  went, then doubles for each further failure, to a ceiling of ten minutes. Every delay is spread by
  up to 20 percent either way, so servers that started together don't probe in step. A session that opens during a visit counts as an answer, and one that
  can't open as a failed probe, so the status stays right where the probes are off.
- **Status.** `unknown` until the first probe or visit; then `online` (the last probe answered in
  under 3 seconds), `degraded` (it answered slower, or fewer than three probes in a row failed) or
  `offline` (three or more in a row failed). A status nobody has refreshed for twice the backoff
  ceiling is `unknown` again. The record also holds when the peer last answered, how long that took,
  why the last probe failed and since when the probes have been failing. Nothing is kept across a
  restart: every peer is `unknown` until its first probe.
- **Placement.** `GET /kem/v1/placement` gives each server of a vault `status` (this server is
  always `online`), `lastSeen`, `latencyMs` and, while it is offline, `offlineSince`. The web
  vault's failover banner appears on its own when a vault's home is `offline`, and the storage page
  shows each status. Each server also carries `waiting`: its admin has not accepted the vault, or
  declined it, so it holds no copy (the home knows this from the offers it made; the storage page and
  the admin's Federation page say so rather than "online"). A `degraded` home is not an outage: no banner. A peer that answers with an identity key other than the pinned one is `key-mismatch`: not an outage, no banner, and the changes waiting for it cannot be dropped.
- **Admin API.** Each peer of `/admin/v1/federation/peers` carries `health` (the status),
  `latencyMs`, `probeError`, `failingSince` and a `lastSeen` that is the later of its last session
  and its last answered probe. The admin federation screen shows it beside each peer.

## Waiting changes

Replication is pull: a peer asks for the versions its cursor doesn't cover, and this server only
nudges it when it has more. The **changes waiting** for a peer in a vault are therefore the versions
this server holds that the peer hasn't been given, counted from what the peer has echoed back (the
cursor of this server's last pull from it), to 100 per vault and over at most 20 pages. It is an
estimate that falls to nothing once the peer has caught up.

- **Reading.** `GET /kem/v1/placement` gives each vault `pending`: the changes waiting for one of its
  other servers, the one that is offline first, as `{id, summary, askedAt}`. `id` is the id of the
  server they wait for, `summary` says how many ("3 changes waiting for vps.example.net", with a plus
  when the count stopped at its limit) and `askedAt` is when the oldest was written. It is `null` when
  nothing waits. Every other waiting server is shown after the first is cancelled. The admin API's
  `waitingChanges` on a vault is the most that waits for any one server.
- **Cancelling.** `DELETE /kem/v1/placement/{vault}/pending/{change}` drops the queue to the server
  `change` names (the `id` above). `vault` is `me` (the caller's own vault), or a space id where the
  caller is a confirmed owner or admin (another member gets 403, a non-member 404). It answers 200
  `{dropped}`; 404 when nothing waits for that server or the vault isn't federated with it; 409
  while that server answers its probes, since changes queued for a server that is up are on their
  way, and only a server whose status is `offline` can have its queue dropped.
- **What it does.** The server keeps, for that peer and vault, a marker covering every version it
  holds at that moment (table `federation_withheld`: the peer, the vault and a version cursor). From
  then on its `Pull` and `Fetch` answers to that peer leave those versions out (the peer's cursor
  still moves past them, so it doesn't ask again), and they no longer count as waiting. A second
  cancel adds to the first. Changes written after the cancel are not covered and flow as usual.
- **What it never does.** It never deletes anything held here: the versions stay in this server's
  copy, in what the account's devices sync and in backups, and every other server of the vault is
  still given them. It does not ask the peer to forget anything it already has, and it does not touch
  the peer's own changes, which this server keeps pulling. It records an event, `federation.waiting_cancelled`
  (who, the vault, the server and how many), in the event log.
- **Taking it back.** `POST /kem/v1/placement/{vault}/pending/{change}/resume` (the same vault and
  server as the cancel, the same rights; 200 `{resumed: true}`, 404 when nothing was withheld) lifts
  the marker, at any time and whether or not the server is back, and records
  `federation.waiting_resumed`. The peer's cursor moved past the withheld versions while they were
  held back, so a pull alone doesn't bring them. The comparison of the two copies does: this server
  asks for one and a visit at the next opportunity, and the peer, at its next comparison (hourly, and
  at its first visit after it was away), sees the items it lacks and fetches them by id, which a
  resume no longer holds back. Until then the vault is reported out of step with that peer.
- **After a cancel.** The two copies of the vault differ by those versions, and the hourly hash-tree
  comparison reports the vault as out of step with that peer until a resume. Unpairing the peer
  forgets the markers kept for it.



## Replacing the vault key

A rotation of an account's root key (`docs/crypto.md`, "Rotating the root key") is made at the home
of its personal vault, and only there. It is refused (`409 rotation-federated`) on a copy, on a
server that stopped being the home, and for an account in a space whose home is another server,
where the space's keys would have to move too.

It reaches the other servers as ordinary records. The member account record carries the new wraps,
bundle, sealed private keys and key version and overwrites the copy. The re-encrypted items are
changes like any other, the manifest follows, and each Send's record brings the new wrap of its link
key. A server that applies a higher key version also deletes what it kept that opens the old root
key: passkey wraps, Recovery Kit, device copies, emergency and recovery boxes, a pending change of
address, an answered device approval, and the staged rows and previous keys of a rotation. It also
ends every session of the account there, in the same transaction: a device signs in again by its
key. To keep a device from signing in by its key at the other servers, remove it at the home.

What the other servers do meanwhile:

| A server that | |
| --- | --- |
| is offline or slow | keeps the old copies until its next pull. The rotation's answer names it (`pendingReplicas`) |
| accepted a write under the old keys before it got the new ones | sends it on. Nobody can open it, so it is not kept beside a version the current keys open, and the person is told (below) |
| is promoted to home before it got the new keys | serves the older ones. Nothing it says makes a server that has the new keys take the older ones back: a key version only goes up. It can't be told what it never heard of, so a client keeps the highest key version it has seen and stops when served a lower one |
| runs an older version (no `x-kemlock-rotation1` in its descriptor) | takes the new account record and items, keeps its own old wraps and the old wraps of Sends, and ranks by revision alone. The plan and the answer say so (`keepsOldCopies`) until it is updated |
| is hostile | keeps the copies it was given. New keys for the account count only from its home, and a version under the old ones never takes a head here. Unpair it, and change the stored passwords if it was broken into |

**What can't be kept.** A version of the person's vault sealed under an older key version than
the account's opens for nobody. Where a version the current keys open is held, it never takes the
head, however it is ranked and whatever it names in its lineage. The vault's home deletes it. A
server that holds a copy keeps it aside, served to no device, so that the home still gets it, whoever
visits whom first; a server that had taken both before it got the new keys does this when it gets
them. What is left is deleted by the daily purge 30 days after it was noted, and not before 30 days
after the keys were replaced. Its line stays in the change log, so it is not taken again. The purge
judges by the key version of the account's own row, and deletes nothing of a vault in which nothing
opens with those keys, or whose account row another server than its home last wrote.

Each is noted once in the event log of the server that holds or gets it (`vault.change_not_kept`,
with the item, the server that accepted the change and the key version), and for 90 days a sync and
the rotation plan name them per server (`notKept`). A sync answers with that list even where no item
changed since the cursor: the cursor of an answer that lists them says up to when. The hash trees
leave such versions out, so two servers that have the same keys agree whether or not each has
deleted them yet. A server that runs an older version keeps them, and reports the vault out of step
until it is updated.

**The same version, other keys.** A server promoted before it got the new keys can have the key
replaced again, and then two servers hold different keys under one version. A server that is sent
the other ones keeps what it has, deletes nothing, and writes `federation.account_keys_differ` to
its event log, once for each version it holds. Before anything else, hand the vault back to the
server whose keys the person uses (`docs/federation.md`, "Home epochs, promotion and the fence") and
replace the vault key there once more: the next version is above both, and every server takes it. To
avoid this, when a home is lost just after a replacement, promote a server that already has the new
keys.

A server that was taken out of a vault's set is told nothing more, and keeps what it had. An
administrator's account that began on a server which later handed its vault away is never changed
by the new home, so its old keys stay there. When such a server may have been broken into, change
the stored passwords as well as the vault key.

## Not built yet

Nothing is open.

## Amplification limits

A paired peer can ask for things that cost this server much more than they cost it. Each is bounded:

- **Blob reads.** A chunk is read as a range of the stored file. What a peer's `Blob` requests ask
  for is counted over an hour (32 GiB by default; a request for a file this server doesn't hold
  costs nothing), an offset of 512 MiB or more is refused, and an
  offset past the end of the file is answered empty without reading it. The receiver writes the
  chunks to storage as they arrive, and requests for one file that isn't there yet share one
  transfer.
- **Scans.** `Summary` and `Leaves` read every item of a vault: one peer may ask for 30 of either, for
  one vault, in an hour (the hourly comparison needs two).
- **Polls.** `Nudge`, `Manifest` and `OriginKeys` add up a vault's items too, and are asked at every
  visit: 7,200 of them, for one vault, in an hour.
- **Fetches.** An answer to `Fetch` stops at about 1.5 MB, like a pull page, and says `more`; the
  requester then compares again soon.
- **Item reads.** `Pull` and `Fetch` read from a snapshot, without the write lock (it is taken only
  to fix the lineage of a change at its first export), stop reading once a page is full, and count
  what they read: 16 GiB of ciphertext an hour for one peer. `HomeRecords` counts what it reads of
  records against the same figure, and reads few rows at a time while they are large.
- **Send lists.** `Sends` reads a few rows at a time, stops once its page is full, and counts what
  it read to the same 16 GiB an hour.
- **Hash-tree diff.** The two lists of leaves are compared by item id, in time linear in their size.
- **CBOR.** A message decodes to at most 131,072 values (the existing limits on depth and on a count
  being no larger than the bytes left stay), so a few MiB of one-byte integers can't take hundreds of
  MiB to decode.
- **Pages.** A pull, a file list and an event pull stop after 100 pages for a vault in one visit, and
  one run for one peer after four minutes (the lease lasts five); the rest comes at the next visit.
