"""Encrypt a file into a PNG of ciphertext and sign it with SLH-DSA (FIPS 205).

  python inu_crypt.py encrypt inu.png     -> inu.encrypted.png, .sig, inu.keys.json, inu.manifest.json
  python inu_crypt.py encrypt inu.png --outline   (same, but a fuzzy silhouette of the subject stays visible)
  python inu_crypt.py decrypt inu.encrypted.png inu.keys.json out.png

Confidentiality: AES-256-GCM (SLH-DSA is a signature scheme and cannot encrypt).
Authenticity:    SLH-DSA-SHAKE-256f, implemented below from the FIPS 205 text.
"""
import hashlib, json, math, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import numpy as np
from PIL import Image, ImageFilter

# ---------------------------------------------------------------- SLH-DSA
# SLH-DSA-SHAKE-256f parameters (FIPS 205, table 2)
N, H, D, HP, A, K, LGW, M = 32, 68, 17, 4, 9, 35, 4, 49
W = 1 << LGW
LEN1 = 2 * N
LEN2 = 3
LEN = LEN1 + LEN2
SIG_BYTES = N * (1 + K * (A + 1) + D * (LEN + HP))
PARAM_NAME = "SLH-DSA-SHAKE-256f"

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


def adrs(layer, tree, typ, w1=0, w2=0, w3=0):
    return (layer.to_bytes(4, "big") + tree.to_bytes(12, "big") + typ.to_bytes(4, "big")
            + w1.to_bytes(4, "big") + w2.to_bytes(4, "big") + w3.to_bytes(4, "big"))


def shake(data, outlen):
    return hashlib.shake_256(data).digest(outlen)


def F(pk_seed, a, m):          # also H and T_l: same construction for SHAKE sets
    return shake(pk_seed + a + m, N)


def PRF(pk_seed, sk_seed, a):
    return shake(pk_seed + a + sk_seed, N)


def base_2b(x, b, out_len):
    total = int.from_bytes(x, "big")
    bits = len(x) * 8
    return [(total >> (bits - b * (i + 1))) & ((1 << b) - 1) for i in range(out_len)]


def chain(x, i, s, pk_seed, layer, tree, kp, ci):
    for j in range(i, i + s):
        x = F(pk_seed, adrs(layer, tree, WOTS_HASH, kp, ci, j), x)
    return x


def wots_digits(msg):
    d = base_2b(msg, LGW, LEN1)
    csum = sum(W - 1 - v for v in d)
    csum <<= (8 - ((LEN2 * LGW) % 8)) % 8
    return d + base_2b(csum.to_bytes(math.ceil(LEN2 * LGW / 8), "big"), LGW, LEN2)


def wots_pkgen(sk_seed, pk_seed, layer, tree, kp):
    tmp = b"".join(
        chain(PRF(pk_seed, sk_seed, adrs(layer, tree, WOTS_PRF, kp, i, 0)),
              0, W - 1, pk_seed, layer, tree, kp, i)
        for i in range(LEN))
    return F(pk_seed, adrs(layer, tree, WOTS_PK, kp), tmp)


def wots_sign(msg, sk_seed, pk_seed, layer, tree, kp):
    return b"".join(
        chain(PRF(pk_seed, sk_seed, adrs(layer, tree, WOTS_PRF, kp, i, 0)),
              0, v, pk_seed, layer, tree, kp, i)
        for i, v in enumerate(wots_digits(msg)))


def wots_pk_from_sig(sig, msg, pk_seed, layer, tree, kp):
    tmp = b"".join(
        chain(sig[i * N:(i + 1) * N], v, W - 1 - v, pk_seed, layer, tree, kp, i)
        for i, v in enumerate(wots_digits(msg)))
    return F(pk_seed, adrs(layer, tree, WOTS_PK, kp), tmp)


def xmss_tree(sk_seed, pk_seed, layer, tree):
    """All levels of one XMSS tree: levels[z][i] is the node at height z, index i."""
    levels = [[wots_pkgen(sk_seed, pk_seed, layer, tree, i) for i in range(1 << HP)]]
    for z in range(1, HP + 1):
        prev = levels[-1]
        levels.append([F(pk_seed, adrs(layer, tree, TREE, 0, z, i), prev[2 * i] + prev[2 * i + 1])
                       for i in range(len(prev) // 2)])
    return levels


def xmss_sign(msg, sk_seed, idx, pk_seed, layer, tree):
    levels = xmss_tree(sk_seed, pk_seed, layer, tree)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(HP))
    return wots_sign(msg, sk_seed, pk_seed, layer, tree, idx) + auth, levels[HP][0]


def xmss_pk_from_sig(idx, sig, msg, pk_seed, layer, tree):
    node = wots_pk_from_sig(sig[:LEN * N], msg, pk_seed, layer, tree, idx)
    auth = sig[LEN * N:]
    ti = idx
    for k in range(HP):
        a = auth[k * N:(k + 1) * N]
        bit = (idx >> k) & 1
        ti >>= 1
        node = F(pk_seed, adrs(layer, tree, TREE, 0, k + 1, ti), (a + node) if bit else (node + a))
    return node


def ht_sign(msg, sk_seed, pk_seed, idx_tree, idx_leaf):
    out = b""
    root = msg
    for j in range(D):
        if j:
            idx_leaf = idx_tree & ((1 << HP) - 1)
            idx_tree >>= HP
        s, root = xmss_sign(root, sk_seed, idx_leaf, pk_seed, j, idx_tree)
        out += s
    return out


def ht_verify(msg, sig, pk_seed, idx_tree, idx_leaf, pk_root):
    xl = (LEN + HP) * N
    node = msg
    for j in range(D):
        if j:
            idx_leaf = idx_tree & ((1 << HP) - 1)
            idx_tree >>= HP
        node = xmss_pk_from_sig(idx_leaf, sig[j * xl:(j + 1) * xl], node, pk_seed, j, idx_tree)
    return node == pk_root


def fors_sign(md, sk_seed, pk_seed, tree, kp):
    out = b""
    for i, v in enumerate(base_2b(md, A, K)):
        base = i << A
        sks = [PRF(pk_seed, sk_seed, adrs(0, tree, FORS_PRF, kp, 0, base + t)) for t in range(1 << A)]
        level = [F(pk_seed, adrs(0, tree, FORS_TREE, kp, 0, base + t), sks[t]) for t in range(1 << A)]
        out += sks[v]
        for j in range(A):
            out += level[(v >> j) ^ 1]
            off = i << (A - j - 1)
            level = [F(pk_seed, adrs(0, tree, FORS_TREE, kp, j + 1, off + t), level[2 * t] + level[2 * t + 1])
                     for t in range(len(level) // 2)]
    return out


def fors_pk_from_sig(sig, md, pk_seed, tree, kp):
    roots = b""
    step = (A + 1) * N
    for i, v in enumerate(base_2b(md, A, K)):
        part = sig[i * step:(i + 1) * step]
        ti = (i << A) + v
        node = F(pk_seed, adrs(0, tree, FORS_TREE, kp, 0, ti), part[:N])
        for j in range(A):
            a = part[(j + 1) * N:(j + 2) * N]
            bit = (v >> j) & 1
            ti >>= 1
            node = F(pk_seed, adrs(0, tree, FORS_TREE, kp, j + 1, ti), (a + node) if bit else (node + a))
        roots += node
    return F(pk_seed, adrs(0, tree, FORS_ROOTS, kp), roots)


def split_digest(digest):
    k1 = math.ceil(K * A / 8)
    k2 = math.ceil((H - HP) / 8)
    k3 = math.ceil(HP / 8)
    md = digest[:k1]
    idx_tree = int.from_bytes(digest[k1:k1 + k2], "big") % (1 << (H - HP))
    idx_leaf = int.from_bytes(digest[k1 + k2:k1 + k2 + k3], "big") % (1 << HP)
    return md, idx_tree, idx_leaf


def slh_keygen():
    sk_seed, sk_prf, pk_seed = os.urandom(N), os.urandom(N), os.urandom(N)
    pk_root = xmss_tree(sk_seed, pk_seed, D - 1, 0)[HP][0]
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def slh_sign(msg, sk, ctx=b""):
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * N:(i + 1) * N] for i in range(4))
    m = b"\x00" + bytes([len(ctx)]) + ctx + msg
    r = shake(sk_prf + os.urandom(N) + m, N)                    # hedged variant
    md, idx_tree, idx_leaf = split_digest(shake(r + pk_seed + pk_root + m, M))
    sig_fors = fors_sign(md, sk_seed, pk_seed, idx_tree, idx_leaf)
    pk_fors = fors_pk_from_sig(sig_fors, md, pk_seed, idx_tree, idx_leaf)
    return r + sig_fors + ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)


def slh_verify(msg, sig, pk, ctx=b""):
    if len(sig) != SIG_BYTES or len(pk) != 2 * N:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    m = b"\x00" + bytes([len(ctx)]) + ctx + msg
    r = sig[:N]
    fl = K * (A + 1) * N
    md, idx_tree, idx_leaf = split_digest(shake(r + pk_seed + pk_root + m, M))
    pk_fors = fors_pk_from_sig(sig[N:N + fl], md, pk_seed, idx_tree, idx_leaf)
    return ht_verify(pk_fors, sig[N + fl:], pk_seed, idx_tree, idx_leaf, pk_root)


# ---------------------------------------------------------------- container
MAGIC = b"INUENC01"


DATA_BITS = 6            # low bits of each channel that carry ciphertext in outline mode


def outline_levels(path, min_bytes):
    """Soft, grainy silhouette of the picture as a 0..3 level per pixel (this part is NOT secret)."""
    im = Image.open(path).convert("L")
    while im.width * im.height * 3 * DATA_BITS // 8 < min_bytes:  # low bits must hold the blob
        im = im.resize((im.width * 2, im.height * 2), Image.LANCZOS)
    r = max(im.width, im.height) / 1254                         # scale filter sizes with the image
    g = np.asarray(im.filter(ImageFilter.GaussianBlur(14 * r)), dtype=float)
    hist = np.bincount(g.astype(np.uint8).ravel(), minlength=256).astype(float)
    w0 = np.cumsum(hist); w1 = w0[-1] - w0                      # Otsu threshold: subject vs background
    m0 = np.cumsum(hist * np.arange(256)) / np.maximum(w0, 1)
    m1 = (np.sum(hist * np.arange(256)) - np.cumsum(hist * np.arange(256))) / np.maximum(w1, 1)
    t = np.argmax(w0 * w1 * (m0 - m1) ** 2)
    mask = Image.fromarray(((g > t) * 255).astype(np.uint8))
    k = int(4 * r) * 2 + 1
    line = np.asarray(mask.filter(ImageFilter.MaxFilter(k)), dtype=int) - np.asarray(mask.filter(ImageFilter.MinFilter(k)), dtype=int)
    glow = np.asarray(Image.fromarray(((line > 0) * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(9 * r)), dtype=float)
    glow = np.clip(glow / max(glow.max(), 1) * 1.25, 0, 1)
    top = (1 << (8 - DATA_BITS)) - 1                            # random dither makes the line fuzzy
    return np.minimum(np.floor(glow * top + np.random.default_rng().random(glow.shape)), top).astype(np.uint8)


def encrypt(path, outline=False):
    stem = os.path.splitext(path)[0]
    plain = open(path, "rb").read()
    key, nonce = AESGCM.generate_key(256), os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plain, MAGIC)
    blob = MAGIC + nonce + len(ct).to_bytes(8, "big") + ct
    enc_path = stem + ".encrypted.png"
    if outline:
        # high bits of every channel = outline level, low DATA_BITS bits = ciphertext
        hi = outline_levels(path, len(blob))
        h, w = hi.shape
        blob += os.urandom((w * h * 3 * DATA_BITS + 7) // 8 - len(blob))
        bits = np.unpackbits(np.frombuffer(blob, dtype=np.uint8))[:w * h * 3 * DATA_BITS].reshape(-1, DATA_BITS)
        vals = np.packbits(np.pad(bits, ((0, 0), (8 - DATA_BITS, 0))), axis=1).reshape(h, w, 3)
        Image.fromarray((hi[:, :, None] << DATA_BITS) | vals).save(enc_path)
        size = [w, h]
    else:
        side = math.isqrt((len(blob) + 2) // 3) + 1
        blob += os.urandom(side * side * 3 - len(blob))         # random fill to a square
        Image.frombytes("RGB", (side, side), blob).save(enc_path)
        size = [side, side]

    enc = open(enc_path, "rb").read()
    sk, pk = slh_keygen()
    sig = slh_sign(enc, sk)
    assert slh_verify(enc, sig, pk)
    open(enc_path + ".sig", "wb").write(sig)
    json.dump({"WARNING": "SECRET - anyone with aes256_key can decrypt the image",
               "aes256_key": key.hex(), "slhdsa_secret_key": sk.hex(), "slhdsa_public_key": pk.hex()},
              open(stem + ".keys.json", "w"), indent=2)
    json.dump({"aes256_key": key.hex(), "slhdsa_public_key": pk.hex()},
              open(stem + ".share-keys.json", "w"), indent=2)
    manifest = {
        "cipher": "AES-256-GCM", "signature_scheme": PARAM_NAME,
        "original_file": os.path.basename(path), "original_sha3_256": hashlib.sha3_256(plain).hexdigest(),
        "encrypted_file": os.path.basename(enc_path), "encrypted_sha3_256": hashlib.sha3_256(enc).hexdigest(),
        "encrypted_sha256": hashlib.sha256(enc).hexdigest(),
        "encrypted_image_size": size, "outline_visible": outline,
        "signature_file": os.path.basename(enc_path) + ".sig", "signature_bytes": len(sig),
        "signature_sha3_256": hashlib.sha3_256(sig).hexdigest(),
        "slhdsa_public_key": pk.hex(),
    }
    json.dump(manifest, open(stem + ".manifest.json", "w"), indent=2)
    print(json.dumps(manifest, indent=2))


def decrypt(enc_path, keys_path, out_path):
    keys = json.load(open(keys_path))
    enc = open(enc_path, "rb").read()
    sig = open(enc_path + ".sig", "rb").read()
    if not slh_verify(enc, sig, bytes.fromhex(keys["slhdsa_public_key"])):
        sys.exit("SLH-DSA signature INVALID - refusing to decrypt")
    print("SLH-DSA signature valid")
    blob = Image.open(enc_path).convert("RGB").tobytes()
    raw = np.frombuffer(blob, dtype=np.uint8)
    for k in (4, 6):                                            # outline mode: data is in the low k bits
        if blob[:8] == MAGIC:
            break
        bits = np.unpackbits(raw[:, None], axis=1)[:, 8 - k:].ravel()
        blob = np.packbits(bits[:len(bits) // 8 * 8]).tobytes()
    if blob[:8] != MAGIC:
        sys.exit("not an encrypted container")
    n = int.from_bytes(blob[20:28], "big")
    plain = AESGCM(bytes.fromhex(keys["aes256_key"])).decrypt(blob[8:20], blob[28:28 + n], MAGIC)
    open(out_path, "wb").write(plain)
    print("decrypted ->", out_path, "sha3-256", hashlib.sha3_256(plain).hexdigest())


if __name__ == "__main__":
    if len(sys.argv) in (3, 4) and sys.argv[1] == "encrypt" and sys.argv[3:] in ([], ["--outline"]):
        encrypt(sys.argv[2], outline=len(sys.argv) == 4)
    elif len(sys.argv) == 5 and sys.argv[1] == "decrypt":
        decrypt(*sys.argv[2:])
    else:
        sys.exit(__doc__)
