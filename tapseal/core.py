"""tapseal VM side. Never holds a vault key, and keeps nothing on disk that can sign or decrypt.

On disk (TAPSEAL_HOME): sealed vault blobs, and the pinned public page key.
In RAM (TAPSEAL_SHM, must be tmpfs):
  identity.pem   VM identity signing key, regenerated after every reboot
  identity.cert  the user's certificate for it, made with one tap on the unlock page
  .requests/     one time ECDH and ML-KEM-768 keys, deleted on receipt or after 15 minutes
  <name>         live secrets, deleted at expiry

Formats are specified in docs/SPEC.md.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # ML-KEM needs cryptography built against a library that has it (the PyPI wheels do from 51).
    from cryptography.hazmat.primitives.asymmetric import mlkem
    mlkem.MLKEM768PrivateKey.generate()
except Exception:  # ImportError, UnsupportedAlgorithm, or an older API
    mlkem = None

NAME_RE = re.compile(r"[a-z0-9_-]{1,64}")
RID_RE = re.compile(r"[A-Za-z0-9_-]{22}")
TMP_RE = re.compile(r"[A-Za-z0-9_.-]+\.[0-9a-f]{8}\.tmp")
CERT_MAX = 30 * 86400
MAX_LIFETIME = 7 * 86400
GOOGLE_MAX = 3600
REQUEST_TTL = 900
SKEW = 120
TMP_GRACE = 60
RAM_FS = {"tmpfs", "ramfs"}
KPK_LEN = 1184  # ML-KEM-768 encapsulation key
KCT_LEN = 1088  # ML-KEM-768 ciphertext


def pq_available() -> bool:
    """Whether this host can offer the post-quantum half of a hybrid delivery."""
    return mlkem is not None


def pq_required() -> bool:
    """TAPSEAL_REQUIRE_PQ=1 refuses classical (tsd1) deliveries."""
    return os.environ.get("TAPSEAL_REQUIRE_PQ") == "1"


class TapsealError(Exception):
    pass


@dataclass(frozen=True)
class Paths:
    home: Path
    shm: Path

    @property
    def vault(self) -> Path:
        return self.home / "vault"

    @property
    def page_pub(self) -> Path:
        return self.home / "page.pub"

    @property
    def identity(self) -> Path:
        return self.shm / "identity.pem"

    @property
    def cert(self) -> Path:
        return self.shm / "identity.cert"

    @property
    def requests(self) -> Path:
        return self.shm / ".requests"


def paths() -> Paths:
    return Paths(
        home=Path(os.environ.get("TAPSEAL_HOME", "~/.config/tapseal")).expanduser(),
        shm=Path(os.environ.get("TAPSEAL_SHM", "/dev/shm/tapseal")),
    )


def valid_name(name: object) -> bool:
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


# ---------- encoding helpers ----------

def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise TapsealError("malformed base64") from None


def json_part(s: str) -> dict:
    try:
        v = json.loads(b64d(s))
    except (ValueError, TapsealError):
        raise TapsealError("unreadable header") from None
    if not isinstance(v, dict):
        raise TapsealError("unreadable header")
    return v


def clean(text: str) -> str:
    """Chat apps wrap long strings; whitespace is never meaningful."""
    return re.sub(r"\s+", "", text)


def split(text: str, prefix: str, n: int) -> list[str]:
    p = clean(text).split(".")
    if len(p) != n or p[0] != prefix:
        raise TapsealError(f"not a {prefix} string")
    return p


def private_dir(p: Path) -> None:
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise TapsealError(f"{p} is not a real directory; refusing")
    if st.st_uid != os.getuid():
        raise TapsealError(f"{p} is owned by another user; refusing")
    os.chmod(p, 0o700)


def write_private(path: Path, data: bytes, mtime: int | None = None) -> None:
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    if mtime is not None:
        os.utime(tmp, (time.time(), mtime))
    os.replace(tmp, path)


def fs_type(p: Path) -> str | None:
    """Filesystem type of p from /proc/mounts (Linux), or None if unknown."""
    try:
        mounts = Path("/proc/mounts").read_text().splitlines()
    except OSError:
        return None
    target = str(p.resolve())
    best, kind = "", None
    for line in mounts:
        f = line.split()
        if len(f) < 3:
            continue
        mnt = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[1])
        # >= : when mounts stack on one path, the kernel uses the last one listed.
        if (target == mnt or target.startswith(mnt.rstrip("/") + "/")) and len(mnt) >= len(best):
            best, kind = mnt, f[2]
    return kind


def ram_dir() -> Path:
    """The RAM directory, created and checked. Keys must never land on disk."""
    P = paths()
    private_dir(P.shm)
    if os.environ.get("TAPSEAL_ALLOW_DISK") != "1":
        kind = fs_type(P.shm)
        if kind not in RAM_FS:
            raise TapsealError(f"{P.shm} is on {kind or 'an unknown filesystem'}, not tmpfs. Keys would reach disk. "
                               "Point TAPSEAL_SHM at tmpfs (TAPSEAL_ALLOW_DISK=1 overrides, for tests only).")
    return P.shm


def raw_point(pub: ec.EllipticCurvePublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def load_point(b64: str) -> ec.EllipticCurvePublicKey:
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64d(b64))
    except (ValueError, TapsealError):
        raise TapsealError("bad P-256 public key") from None


def fingerprint(raw: bytes) -> str:
    return b64e(hashlib.sha256(raw).digest()[:9])


def sign(priv: ec.EllipticCurvePrivateKey, msg: bytes) -> bytes:
    """ECDSA P-256 / SHA-256 in IEEE P1363 form (r || s), which WebCrypto verifies."""
    r, s = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(pub: ec.EllipticCurvePublicKey, sig_b64: str, msg: bytes) -> bool:
    sig = b64d(sig_b64)
    if len(sig) != 64:
        return False
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------- identity (in RAM) and its certificate ----------

def init(force: bool = False) -> str:
    """Create the VM identity in RAM. After a reboot it is gone and init runs again."""
    P = paths()
    ram_dir()
    if P.identity.exists() and not force:
        raise TapsealError("identity already exists in RAM; pass --force to replace it (needs a new certificate)")
    priv = ec.generate_private_key(ec.SECP256R1())
    write_private(P.identity, priv.private_bytes(serialization.Encoding.PEM,
                                                 serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))
    P.cert.unlink(missing_ok=True)
    return identity_pub()


def load_identity() -> ec.EllipticCurvePrivateKey:
    P = paths()
    if not P.identity.exists():
        raise TapsealError("no identity in RAM (first run, or the host rebooted). Run: tapseal init, "
                           "then send the user the certify link")
    return serialization.load_pem_private_key(P.identity.read_bytes(), password=None)


def identity_pub() -> str:
    return b64e(raw_point(load_identity().public_key()))


def certify_link(url: str | None = None) -> str:
    return f"{page_url(url)}#certify={identity_pub()}"


def page_url(url: str | None = None) -> str:
    url = url or os.environ.get("TAPSEAL_URL")
    if not url:
        raise TapsealError("set TAPSEAL_URL to the unlock page, e.g. https://unlock.example.com/")
    return url.rstrip("/") + "/"


def pinned_page_key() -> str | None:
    P = paths()
    return P.page_pub.read_text().strip() if P.page_pub.exists() else None


def accept_cert(text: str) -> tuple[str, int, bool]:
    """Store the user's certificate for the current identity. Pins the page key on first use."""
    p = split(text, "tsc1", 3)
    h = json_part(p[1])
    vm_key, page_key, exp, iat = h.get("vmKey"), h.get("pageKey"), h.get("exp"), h.get("iat")
    if (h.get("v") != 1 or not isinstance(vm_key, str) or not isinstance(page_key, str)
            or not isinstance(exp, int) or not isinstance(iat, int)):
        raise TapsealError("malformed certificate")
    if "sub" in h and not valid_name(h["sub"]):
        raise TapsealError("malformed certificate (bad agent label)")
    if exp - iat > CERT_MAX or exp > int(time.time()) + CERT_MAX + SKEW:
        raise TapsealError("certificate lifetime exceeds 30 days")
    if vm_key != identity_pub():
        raise TapsealError("certificate is for a different identity (was init run again?). Send a new certify link.")
    pinned = pinned_page_key()
    if pinned and page_key != pinned:
        raise TapsealError("certificate was signed by a page key that is not the pinned one. "
                           "After a vault rotation the user sends a tsk1 handoff: run tapseal rotate with it first")
    if not verify(load_point(page_key), p[2], f"tsc1.{p[1]}".encode()):
        raise TapsealError("certificate signature is invalid")
    if exp <= int(time.time()):
        raise TapsealError("certificate already expired")
    P = paths()
    newly_pinned = False
    if not pinned:
        private_dir(P.home)
        write_private(P.page_pub, page_key.encode())
        newly_pinned = True
    write_private(P.cert, clean(text).encode())
    return page_key, exp, newly_pinned


def current_cert() -> str:
    P = paths()
    if not P.cert.exists():
        raise TapsealError("identity is not certified. Send the user the link from: tapseal certify-link")
    cert = P.cert.read_text().strip()
    if json_part(cert.split(".")[1]).get("exp", 0) <= time.time():
        raise TapsealError("certificate expired. Send the user the link from: tapseal certify-link")
    return cert


def rotate(text: str) -> tuple[list[str], str]:
    """Apply a tsk1 rotation handoff signed by the currently pinned (old) page key:
    store the re-sealed blobs, pin the new page key, and start a fresh identity."""
    p = split(text, "tsk1", 3)
    h = json_part(p[1])
    old, new, blobs = h.get("oldPageKey"), h.get("newPageKey"), h.get("blobs")
    if h.get("v") != 1 or not isinstance(old, str) or not isinstance(new, str) or not isinstance(blobs, list):
        raise TapsealError("malformed handoff")
    pinned = pinned_page_key()
    if pinned is None:
        raise TapsealError("no page key pinned yet; nothing to rotate. Certify this VM first")
    if old != pinned:
        raise TapsealError("handoff is not from the pinned page key. Refusing it, and treat whoever sent it as hostile")
    if not verify(load_point(pinned), p[2], f"tsk1.{p[1]}".encode()):
        raise TapsealError("handoff signature is invalid. Refusing it, and treat whoever sent it as hostile")
    load_point(new)
    if not all(isinstance(b, str) for b in blobs):
        raise TapsealError("malformed handoff")
    names = [store(b) for b in blobs]
    P = paths()
    write_private(P.page_pub, new.encode())
    P.cert.unlink(missing_ok=True)
    init(force=True)
    return names, certify_link()


# ---------- vault blobs (stored, never opened here) ----------

def store(text: str) -> str:
    blob = clean(text)
    p = split(blob, "tsv1", 4)
    name = json_part(p[1]).get("name", "")
    if not valid_name(name):
        raise TapsealError("bad name in blob")
    P = paths()
    private_dir(P.vault)
    write_private(P.vault / f"{name}.tsv", blob.encode())
    return name


def stored() -> list[str]:
    P = paths()
    if not P.vault.exists():
        return []
    return sorted(p.stem for p in P.vault.glob("*.tsv"))


def stored_header(name: str) -> dict:
    P = paths()
    path = P.vault / f"{name}.tsv"
    if not path.exists():
        raise TapsealError(f"no vault blob for {name}; ask the user to seal it and send the tsv1 string")
    parts_ = path.read_text().split(".")
    if len(parts_) != 4:
        raise TapsealError(f"stored blob for {name} is corrupt; ask the user to seal it again")
    return json_part(parts_[1])


def export_bundle() -> str:
    P = paths()
    blobs = [(P.vault / f"{n}.tsv").read_text().strip() for n in stored()]
    return "tsb1." + b64e(json.dumps(blobs).encode())


# ---------- unlock requests ----------

def make_request(name: str, ttl: int = REQUEST_TTL) -> str:
    """Mint a one time ECDH key in RAM and return the signed tsr1 request for it."""
    if not valid_name(name):
        raise TapsealError("bad name")
    if not 60 <= ttl <= REQUEST_TTL:
        raise TapsealError(f"request ttl must be 60..{REQUEST_TTL} seconds")
    identity = load_identity()
    P = paths()
    ram_dir()
    private_dir(P.requests)
    if pq_required() and not pq_available():
        raise TapsealError("TAPSEAL_REQUIRE_PQ=1 but this cryptography build has no ML-KEM. "
                           "Upgrade it: pip install -U 'cryptography>=51'")
    eph = ec.generate_private_key(ec.SECP256R1())
    rid = b64e(secrets.token_bytes(16))
    exp = int(time.time()) + ttl
    record = {
        "name": name,
        "exp": exp,
        "key": eph.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode(),
    }
    header = {"v": 1, "rid": rid, "name": name, "epk": b64e(raw_point(eph.public_key())), "exp": exp}
    if pq_available():
        # Post-quantum half of a hybrid delivery. A page that cannot use it ignores it and
        # delivers tsd1 (P-256 only); a page that can delivers tsd2. See docs/SPEC.md.
        kem = mlkem.MLKEM768PrivateKey.generate()
        record["kem"] = b64e(kem.private_bytes_raw())
        header["kpk"] = b64e(kem.public_key().public_bytes_raw())
    write_private(P.requests / f"{rid}.json", json.dumps(record).encode(), mtime=exp)
    h = b64e(json.dumps(header, separators=(",", ":")).encode())
    return f"tsr1.{h}.{b64e(sign(identity, f'tsr1.{h}'.encode()))}"


def link(name: str, url: str | None = None, ttl: int = REQUEST_TTL) -> str:
    """The unlock link. Without a valid certificate (the host rebooted, or it expired) it carries the
    identity key instead, and the page certifies it with the same tap: see receive_reply."""
    P = paths()
    if not valid_name(name):
        raise TapsealError("bad name")
    stored_header(name)
    try:
        trust = f"c={current_cert()}"
    except TapsealError:
        trust = f"k={identity_pub()}"
    base = page_url(url)
    req = make_request(name, ttl)
    return f"{base}#u={(P.vault / f'{name}.tsv').read_text().strip()}&{trust}&r={req}"


# ---------- deliveries ----------

def receive(text: str) -> tuple[str, int]:
    """Open a delivery: tsd2 (hybrid P-256 + ML-KEM-768) or tsd1 (P-256 only)."""
    ram_dir()  # before anything is consumed: a misconfigured host must not eat the delivery
    prefix = clean(text)[:5]
    pq = prefix == "tsd2."
    p = split(text, "tsd2", 7) if pq else split(text, "tsd1", 6)
    h = p[1]
    page_key = pinned_page_key()
    if not page_key:
        raise TapsealError("no page key pinned yet; the user must certify this VM first")
    if not verify(load_point(page_key), p[-1], ".".join(p[:-1]).encode()):
        raise TapsealError("delivery is not signed by the user's page key. Refusing it, "
                           "and treat whoever supplied it as hostile.")
    if not pq and pq_required():
        # Signed by the page, so this is the user's browser lacking ML-KEM, not an attacker.
        raise TapsealError("delivery is classical (tsd1) and TAPSEAL_REQUIRE_PQ=1. The request is still open: "
                           "ask the user to unlock from a browser with ML-KEM support, or unset TAPSEAL_REQUIRE_PQ.")

    rid = json_part(h).get("rid", "")
    if not isinstance(rid, str) or not RID_RE.fullmatch(rid):
        raise TapsealError("bad request id in delivery")
    P = paths()
    req_path = P.requests / f"{rid}.json"
    try:
        req = json.loads(req_path.read_text())
    except FileNotFoundError:
        raise TapsealError("no open request for this delivery: already received, expired, "
                           "or made for another VM. Send a new link.") from None
    now = int(time.time())
    if req["exp"] <= now:
        req_path.unlink(missing_ok=True)
        raise TapsealError("the unlock request expired before delivery. Send a new link.")

    if pq and "kem" not in req:
        raise TapsealError("hybrid delivery for a request that offered no ML-KEM key. Send a new link.")

    priv = serialization.load_pem_private_key(req["key"].encode(), password=None)
    mine = raw_point(priv.public_key())
    try:
        if pq:
            epk_raw, kct, iv, ct = b64d(p[2]), b64d(p[3]), b64d(p[4]), b64d(p[5])
            if len(kct) != KCT_LEN:
                raise ValueError
            kem = mlkem.MLKEM768PrivateKey.from_seed_bytes(b64d(req["kem"]))
            ss_pq = kem.decapsulate(kct)
            kpk = kem.public_key().public_bytes_raw()
        else:
            epk_raw, iv, ct = b64d(p[2]), b64d(p[3]), b64d(p[4])
        epk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), epk_raw)
        shared = priv.exchange(ec.ECDH(), epk)
        if pq:
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=epk_raw + mine + kct + kpk,
                       info=b"tapseal-v2 delivery").derive(ss_pq + shared)
        else:
            key = HKDF(algorithm=hashes.SHA256(), length=32, salt=epk_raw + mine,
                       info=b"tapseal-v1 delivery").derive(shared)
        payload = AESGCM(key).decrypt(iv, ct, f"{p[0]}.{h}".encode())
    except Exception:
        raise TapsealError("delivery did not open: corrupted or altered") from None
    req_path.unlink(missing_ok=True)  # one time, whatever happens next: forward secrecy and no replay

    header = json_part(h)  # authenticated via AAD and the page signature from here on
    name, kind, exp = header.get("name"), header.get("kind"), header.get("exp")
    if header.get("v") != (2 if pq else 1) or name != req["name"] or not isinstance(exp, int):
        raise TapsealError("delivery header does not match its request")
    blob = stored_header(name)
    if kind != blob.get("kind"):
        raise TapsealError(f"{name}: delivery kind does not match the stored secret")
    ttl = blob.get("ttl", MAX_LIFETIME)
    if kind != "google" and not isinstance(ttl, int):
        raise TapsealError(f"{name}: stored blob has a malformed ttl")
    cap = GOOGLE_MAX if kind == "google" else min(ttl, MAX_LIFETIME)
    if exp <= now:
        raise TapsealError(f"{name}: delivery already expired")
    if exp > now + cap + SKEW:
        raise TapsealError(f"{name}: expiry exceeds the secret's allowed lifetime")

    write_private(P.shm / name, payload, mtime=exp)  # mtime = expiry; sweep relies on it
    return name, exp


def receive_reply(text: str) -> tuple[tuple[str, int, bool] | None, str, int]:
    """A reply to an unlock link: a tsd1 delivery, or, from a link that also certified this identity,
    a tsc1 certificate and a tsd1 delivery joined by '~'. Returns (accept_cert result or None, name, exp)."""
    cert, sep, tsd = clean(text).rpartition("~")
    accepted = accept_cert(cert) if sep else None
    return (accepted, *receive(tsd))


# ---------- live secrets ----------

def live() -> list[tuple[str, float]]:
    P = paths()
    if not P.shm.exists():
        return []
    return sorted((p.name, p.stat().st_mtime) for p in P.shm.iterdir()
                  if p.is_file() and valid_name(p.name))


def lock(name: str | None = None) -> list[str]:
    P = paths()
    if name is not None and not valid_name(name):
        raise TapsealError("bad name")
    targets = [name] if name else [n for n, _ in live()]
    gone = []
    for n in targets:
        try:
            (P.shm / n).unlink()
            gone.append(n)
        except FileNotFoundError:
            pass
    return gone


def sweep() -> list[str]:
    """Delete expired secrets, expired request keys, an expired certificate, and stale temp files.
    Touches only names tapseal itself creates, so a shared tmpfs directory is safe."""
    P = paths()
    now = time.time()
    gone = []

    def expired(path: Path) -> bool:
        m = path.stat().st_mtime
        return m <= now - TMP_GRACE if TMP_RE.fullmatch(path.name) else m <= now

    for d, ours in ((P.shm, lambda n: valid_name(n) or TMP_RE.fullmatch(n)),
                    (P.requests, lambda n: re.fullmatch(r"[A-Za-z0-9_-]{22}\.json", n) or TMP_RE.fullmatch(n))):
        if not d.exists():
            continue
        for p in d.iterdir():
            try:
                if p.is_file() and ours(p.name) and expired(p):
                    p.unlink()
                    gone.append(p.name if d == P.shm else f"request {p.stem}")
            except FileNotFoundError:
                pass
    try:
        if P.cert.exists() and json_part(P.cert.read_text().split(".")[1]).get("exp", 0) <= now:
            P.cert.unlink()
            gone.append("certificate")
    except (TapsealError, IndexError, FileNotFoundError):
        pass
    return gone


def status() -> dict:
    P = paths()
    info = {"identity": P.identity.exists(), "cert_exp": None, "cert_sub": None, "page_key": pinned_page_key(),
            "pq": pq_available(), "pq_required": pq_required()}
    if P.cert.exists():
        try:
            h = json_part(P.cert.read_text().split(".")[1])
            info["cert_exp"], info["cert_sub"] = h.get("exp"), h.get("sub")
        except (TapsealError, IndexError):
            pass
    return info

