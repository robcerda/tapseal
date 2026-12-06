# tapseal formats, v1

Normative. The reference implementations are `site/core.js` (page) and
`tapseal/core.py` (VM). A conforming implementation interoperates with both.

## Conventions

| Term | Meaning |
|---|---|
| `b64(x)` | base64url without padding (RFC 4648 §5). Decoders ignore whitespace, since chat apps wrap long strings |
| `json(o)` | UTF-8 JSON. Always authenticate the exact base64url text received, never a re-serialization |
| `HKDF(ikm, info, salt)` | HKDF-SHA-256, 32 byte output, empty salt unless given |
| `GCM(k, iv, pt, aad)` | AES-256-GCM, 12 byte random IV, 16 byte tag appended to the ciphertext |
| `SIG(key, msg)` | ECDSA P-256 with SHA-256, IEEE P1363 encoding (r ‖ s, exactly 64 bytes) |
| Public keys | P-256 uncompressed SEC1 points (65 bytes, leading `0x04`) |
| `KEM` | ML-KEM-768 (FIPS 203). Encapsulation key 1184 bytes, ciphertext 1088 bytes, shared secret 32 bytes |
| Names | `^[a-z0-9_-]{1,64}$`, matched against the whole string |
| Request ids | `^[A-Za-z0-9_-]{22}$` (16 random bytes) |
| Times | integer Unix seconds |
| `SKEW` | 120 seconds of tolerated clock difference |

## Keys

| Key | Lives | Purpose |
|---|---|---|
| Vault key `K`, 32 random bytes | Nowhere at rest. Wrapped per slot in `config.json` | Seals vault blobs, the page key, and the keyring metadata |
| Slot secret | PRF output of an enrolled credential, or the paper key | Unwraps `K` |
| Page key, ECDSA P-256 | Private half sealed under `K` in `config.json`. Public half in `config.json` and pinned on the VM | Signs VM certificates and every delivery |
| VM identity, ECDSA P-256 | VM RAM only, regenerated after every reboot | Signs unlock requests |
| Request key, ECDH P-256 | VM RAM, one per request | Receives one delivery, then deleted |
| Request KEM key, ML-KEM-768 | VM RAM, one per request, stored as its 64 byte seed | Post-quantum half of a hybrid delivery, deleted with the request key |

The VM's disk holds sealed blobs and the pinned page public key. Neither can
sign or decrypt anything.

## Keyring (config.json, v2)

Served as plain JSON from the unlock page's origin and fetched with
`cache: 'no-store'`, so a new keyring takes effect on the next load.

```
{
  "v": 2, "rpId": ...,
  "salt": b64(32 random bytes),
  "pageKey": b64(page public point),
  "pageSeal": { "iv", "sealed" },
  "wraps": [{ "iv", "wrapped" }, ...],   // at least 8, a multiple of 8, shuffled
  "meta": { "iv", "sealed" },            // sealed under K
  "minCertIat": time,                    // optional: certificates issued before this are refused
  "minCertIatBySub": { label: time }     // optional: the same, per agent label
}
```

**`wraps`** holds, in random order:
- one wrap of `K` per slot;
- one wrap for the paper key;
- random dummies of identical size (12 byte IV, 48 byte ciphertext), padding
  the list to a multiple of 8.

Nothing public says which entry is which, how many keys exist, or whether a
paper key exists.

**`meta`**:
```
GCM(HKDF(K, "tapseal-v2 meta"), iv, json({ slots: [{ label, credId, synced, wrap }], paper }),
    aad = "tapseal-v2 meta")
```
`wrap` and `paper` are indexes into `wraps`. Labels, credential IDs, and slot
kinds are visible only after unlocking. The JSON is padded with trailing spaces
to a multiple of 2048 bytes before sealing, so its length does not reveal how
many keys there are.

**Edits keep the layout.** Adding a key keeps every existing entry at its index,
byte for byte, and writes the new wrap where a random dummy was (appending 8
fresh dummies only when none are left). A new keyring, a rotation, or an
upgrade shuffles from scratch. Comparing two published versions therefore
shows that something was added, not which entries are real.

**Credentials are discoverable** (resident). Unlocking calls
`navigator.credentials.get` with an empty `allowCredentials`, so `config.json`
never lists credential IDs. The page then tries the PRF output against each
wrap until one opens. On a hardware key, each enrolled credential uses one
resident slot.

**What `config.json` reveals:** that a keyring exists, the rpId, the page
public key, a random salt, the padded wrap count, `minCertIat` if set, and
the agent labels you have revoked by label, if any.

**Config v1** (before 0.3) listed slots with labels and credential IDs, and a
separate paper wrap. The page still opens it, and `#enroll` upgrades it to v2:
the user registers each key again as discoverable, keeping `K`, the page key,
and the salt. The upgrade issues a new paper key, because the old paper wrap is
public in the v1 config's history and would mark which entry is the paper key.
The old paper key still opens copies of the old config.

**Slot secret:** the WebAuthn PRF extension output `results.first`, requested
with `prf.eval = { first: salt }`. User verification is required.
- One salt serves every slot, because PRF output already differs per
  credential. `eval` is used rather than `evalByCredential` because some
  passkey providers implement only `eval`.
- A new salt is drawn at enrollment and at every rotation.

**Slot kinds:**
- By default, a slot must be a hardware security key. At registration, the
  credential counts as synced, and is refused, if any of these hold:
  - the authenticator data flags have BE (backup eligible, bit 3) set;
  - `getTransports()` includes `hybrid` or `internal`;
  - `authenticatorAttachment` is not `cross-platform`;
  - any of this cannot be read.

  A phone passkey used over QR or Bluetooth reports `cross-platform`, which is
  why the attachment alone is not enough.
- A **synced passkey** (iCloud Keychain, 1Password, ...) is accepted only
  when the user explicitly chooses it, and is recorded with `synced: true` in
  the sealed metadata.
- Any one slot unwraps `K`, so a synced slot puts the whole vault behind that
  passkey account.

**Paper key:** 32 random bytes, shown as RFC 4648 base32 (52 characters) in
groups of 4.

**Wrapping:**
```
kek     = HKDF(secret, "tapseal-v1 keyring")
wrapped = GCM(kek, iv, K, aad = "tapseal-v1 keyring")
```

**Page key:**
```
sealed = GCM(HKDF(K, "tapseal-v1 page key"), iv, PKCS8(page private key), aad = "tapseal-v1 page key")
```

The page must refuse to run when `location.hostname != rpId`, and refuse to
enroll on a `*.github.io` host.

## Vault blob: `tsv1`

```
tsv1.<h>.<b64 iv>.<b64 ct>
h  = b64(json({ v: 1, name, kind: "file"|"google", created, ttl?, fmt? }))
ct = GCM(HKDF(K, "tapseal-v1 vault"), iv, secret, aad = "tsv1." + h)
```

**`file`:** `ttl` is the longest delivery lifetime allowed, 60 to 604800 seconds.

**`google`:**
- The secret is JSON `{client_id, client_secret?, refresh_token, scopes?, token_uri?}`.
- `fmt` is `google-auth` or `oauth2-go`.
- Deliveries are capped at 3600 seconds.

## VM certificate: `tsc1`

The page vouches for a VM identity key after the VM (re)starts.

```
tsc1.<h>.<b64 sig>
h   = b64(json({ v: 1, vmKey, pageKey, sub?, iat, exp }))
sig = SIG(page key, "tsc1." + h)
```

**`sub`** (optional) is an agent label the user chooses when certifying, in the
name pattern. It is the user's own name for the agent and proves nothing about
the machine; it exists so revocation can target one agent. The page requires a
label for new certificates. Certificates without one remain valid.

**Lifetime:** `exp - iat` at most 30 days (the page offers 1, 7 or 30, default 7).

**On first acceptance:** the VM pins `pageKey`.

**The VM refuses a certificate unless all of these hold:**
1. `pageKey` equals the pinned key, if one is pinned;
2. the signature verifies;
3. `vmKey` is its current identity;
4. it has not expired, and its lifetime is within 30 days;
5. `sub`, if present, matches the name pattern.

VMs that predate labels ignore `sub`.

**The page refuses a certificate** that:
- is expired or over 30 days;
- has a `sub` outside the name pattern;
- was issued before `config.minCertIat`;
- carries a `sub` that is an own key of `config.minCertIatBySub` and was issued
  before that entry's time. Inherited properties never match.

Committing a new `minCertIat` revokes every older certificate without a
rotation. Committing a `minCertIatBySub` entry revokes the older certificates
for that label only; unlabeled certificates are covered by `minCertIat` alone.
Both carry over when keys are added, and are dropped by a rotation, which
retires every certificate anyway.

**The page cannot verify who sent a certify link,** or a certify and unlock
link. The fingerprint it shows is computed from the link. The page keeps a per device log of certificates it
issued, and on unlock says whether the presented certificate came from this
device.

## Unlock request: `tsr1`

```
tsr1.<h>.<b64 sig>
h   = b64(json({ v: 1, rid, name, epk: b64(request public point), kpk?: b64(KEM encapsulation key), exp }))
sig = SIG(VM identity, "tsr1." + h)
```

**`kpk`** is present when the VM's crypto library has ML-KEM-768. It is
covered by the signature like every other field. A page that cannot use it
(an older page, or a browser without ML-KEM) ignores it and delivers `tsd1`. A
page must refuse a request whose `kpk` is present but not 1184 bytes.

**On the VM:**
- The request's private keys, `name` and `exp` are stored in RAM.
- That key is deleted once a delivery for `rid` decrypts, or at `exp`.
- `exp` is at most 900 seconds out.

## Unlock link

```
<page URL>#u=<tsv1 blob>&c=<tsc1 certificate>&r=<tsr1 request>
```

Everything rides in the fragment, which browsers do not send to the server.

**The page must refuse to proceed unless:**
1. `c` verifies under the configured `pageKey`, matches it, and has not expired;
2. `r` verifies under `c.vmKey`;
3. `now < r.exp <= now + 900 + SKEW`;
4. `r.name` equals the blob's claimed name before unlock, and its
   authenticated name after unseal.

## Certify and unlock link

```
<page URL>#u=<tsv1 blob>&k=<b64 VM identity public point>&r=<tsr1 request>
```

Issued by the VM in place of an unlock link when it has no valid certificate:
after a reboot, or once the certificate expired. One tap certifies the
identity and unlocks.

**The page:**
- applies rules 2 to 4 above with `k` in place of `c.vmKey`;
- shows everything the certify view shows: the warnings, the fingerprint of
  `k`, and the lifetime choice;
- makes the certificate for `k` only when the user delivers, and logs it like
  any other.

**The reply** is the certificate and the delivery, joined by `~`:
```
<tsc1 certificate>~<tsd1 delivery>
```

**The VM** (`tapseal receive`) accepts the certificate under the certificate
rules, then the delivery under the delivery rules. The certificate is checked
first because, on a VM with nothing pinned yet, it is what pins the page key.

## Delivery: `tsd2` (hybrid) and `tsd1` (classical)

The page delivers `tsd2` when the request carries `kpk` and the browser's
WebCrypto implements ML-KEM-768 natively; otherwise `tsd1`. No third party
code supplies ML-KEM. The page tells the user which one it is about to send.

```
tsd2.<h>.<b64 epk>.<b64 kct>.<b64 iv>.<b64 ct>.<b64 sig>
h          = b64(json({ v: 2, rid, name, kind, exp }))
ss_ec      = ECDH(page ephemeral private, request public point)
ss_pq, kct = KEM.Encaps(kpk)
k          = HKDF(ss_pq ‖ ss_ec, "tapseal-v2 delivery", salt = epk ‖ request public point ‖ kct ‖ kpk)
ct         = GCM(k, iv, payload, aad = "tsd2." + h)
sig        = SIG(page key, "tsd2.<h>.<epk>.<kct>.<iv>.<ct>")
```

Opening `tsd2` needs both shared secrets, so it stays sealed unless P-256 and
ML-KEM-768 are both broken. The salt binds both transcripts.

```
tsd1.<h>.<b64 epk>.<b64 iv>.<b64 ct>.<b64 sig>
h      = b64(json({ v: 1, rid, name, kind, exp }))
shared = ECDH(page ephemeral private, request public point)
k      = HKDF(shared, "tapseal-v1 delivery", salt = epk ‖ request public point)
ct     = GCM(k, iv, payload, aad = "tsd1." + h)
sig    = SIG(page key, "tsd1.<h>.<epk>.<iv>.<ct>")
```

**For `google`:** the payload is a freshly minted access token in the `fmt`
shape. The refresh token never leaves the page.

**The VM must:**
1. Verify `sig` under the pinned page key **before anything else**. An
   unsigned or forged delivery must not consume the request.
2. If `TAPSEAL_REQUIRE_PQ=1`, refuse a `tsd1` without consuming the request.
3. Find the request key for `rid`. Refuse if there is none, or it has expired.
   Refuse a `tsd2` whose request offered no `kpk`.
4. Decrypt `ct`, then delete the request keys regardless of what follows.
5. Refuse unless all of these hold:
   - `v == 2` for `tsd2`, `v == 1` for `tsd1`;
   - `name` equals the request's name;
   - `kind` equals the stored blob's kind;
   - `now < exp <= now + cap + SKEW`, where `cap` is the blob's `ttl` for
     `file` and 3600 for `google`, never more than 7 days.
6. Write the payload to RAM at `<shm>/<name>` with mode 0600 and mtime = `exp`.

**Downgrade.** Only the page chooses `tsd1`, and it signs that choice, so
someone on the chat cannot strip the post-quantum half from a delivery.
`TAPSEAL_REQUIRE_PQ=1` on the VM refuses classical deliveries outright.
When it is set, `tapseal link` also refuses to issue a request that has no
`kpk`.

## Bundle: `tsb1`

```
tsb1.<b64 json([tsv1, ...])>
```

Printed by `tapseal export` for the user to paste into a rotation.
Unauthenticated; each blob authenticates itself. Blobs that do not open under
the old `K` are skipped and listed by their claimed name.

## Rotation handoff: `tsk1`

```
tsk1.<h>.<b64 sig>
h   = b64(json({ v: 1, oldPageKey, newPageKey, iat, blobs: [tsv1, ...] }))
sig = SIG(old page key, "tsk1." + h)
```

`blobs` are the bundle's blobs re-sealed under the new `K`.

**The VM (`tapseal rotate`) refuses the handoff unless:**
1. a page key is pinned;
2. `oldPageKey` equals it;
3. the signature verifies under it.

**Then it:**
1. stores the blobs;
2. pins `newPageKey`;
3. drops the certificate;
4. creates a new identity.

There is no unauthenticated way to change the pin. Recovering a VM whose user
lost every factor means deleting its `TAPSEAL_HOME` by hand and starting over.

## Rotation

A new `K`, a new page key and a new salt.
- Every slot is re-registered, and the paper key is new.
- Old slots, the old paper key, and every old `config.json` open only the old
  `K`, which no current blob or page key uses.

The page emits a new `config.json` and a `tsk1` handoff. The VM runs
`tapseal rotate`, and the user certifies the new identity.

Old blobs in VM backups still open with the old `K`. If an old factor may be
compromised, re-issue the underlying secrets.

## VM housekeeping

`sweep` deletes only names tapseal creates:
- live secrets matching the name pattern;
- request files matching `<rid>.json`;
- its own temp files, `<name>.<8 hex>.tmp`, after 60 seconds;
- an expired certificate.

So a shared tmpfs directory is safe. `receive` checks that `TAPSEAL_SHM` is
tmpfs before it consumes anything.

## Security properties

- **Disk, backups, chat history and agent logs are not enough:**
  - they never open a blob or a past delivery;
  - they never yield a key that can sign requests or certificates;
  - they never yield a key that can forge deliveries;
  - this holds as long as they contain no image of the VM's memory.
- **A memory snapshot, hibernation image, or swapped page** taken while a
  request is open or a secret is live contains the request key, identity,
  certificate and live secrets. Treat those as live.
- **Seeing a link is not enough to forge a delivery.** Deliveries carry the
  page key's signature.
- **Quantum computers.** At rest, everything is symmetric: AES-256-GCM,
  HKDF-SHA-256, and the WebAuthn PRF (an HMAC inside the authenticator).
  Blobs, keyrings and the paper key are not exposed to a quantum computer,
  now or later. The exposure is the key exchange of past deliveries in chat
  logs, because "store now, decrypt later" applies to them:
  - `tsd2` needs ML-KEM-768 broken as well as P-256.
  - `tsd1` falls to a future quantum computer that can break P-256.

  The signatures (ECDSA P-256) are not post-quantum. Forging one takes a
  quantum computer at the time of the attack, not a recording made today.
- **Root on the live VM** can read live secrets, and use the identity while its
  certificate is valid. That is the accepted ceiling.
- **Whoever controls the chat** between the user and the agent can act as the
  user toward the agent, and as the agent toward the user.
  - It cannot forge deliveries, handoffs or certificates.
  - It can ask the user to certify an identity it controls. Only the user's
    judgment stands in the way of that.
