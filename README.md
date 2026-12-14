# inu — an encrypted, post-quantum-signed image

![encrypted inu](inu.encrypted.png)

The picture above is not just a noisy sketch. Hidden in its pixels is a
complete, encrypted copy of another image. The fuzzy sketch is a deliberate hint;
everything else only comes back with the key — which is included here, so you can
try it yourself.

## Decrypt it

You need Python 3.9 or newer.

1. Download this repository (green **Code** button → **Download ZIP**, then unzip),
   or clone it with git.
2. Open a terminal in that folder and install the three libraries the script uses:

   ```
   pip install cryptography pillow numpy
   ```

3. Run:

   ```
   python inu_crypt.py decrypt inu.encrypted.png inu.share-keys.json out.png
   ```

You should see `SLH-DSA signature valid`, and the hidden image appears as `out.png`.
Checking the signature takes a few seconds.

## Files

| File | What it is |
| --- | --- |
| `inu.encrypted.png` | The encrypted image. Must stay a lossless PNG — see below. |
| `inu.encrypted.png.sig` | SLH-DSA signature over `inu.encrypted.png`. |
| `inu.share-keys.json` | The AES-256 key and the SLH-DSA public key. |
| `inu.manifest.json` | Hashes of the files, for checking your download. |
| `inu_crypt.py` | The script that encrypts, signs, verifies and decrypts. |

**Do not re-save, resize, screenshot or convert `inu.encrypted.png`.** The data lives
in the exact pixel values. Any change breaks the signature and the decryption — which
is also a quick way to see the signature doing its job.

## How it works

- **Encryption: AES-256-GCM.** The whole original file is encrypted. The ciphertext is
  stored in the low 7 bits of every colour value, which is what makes the static.
- **Outline:** the top bit of every colour value is random static that is only
  slightly denser along the edges of the hidden picture, so a faint ghost of it shows. This part is not encrypted and is visible to everyone on purpose.
- **Signature: SLH-DSA-SHAKE-256f (FIPS 205).** A post-quantum signature over the
  encrypted PNG proves it has not been altered since it was signed. SLH-DSA is a
  signature scheme; it does not encrypt anything, which is why AES does that part.

## Encrypt your own image

```
python inu_crypt.py encrypt yourimage.png --outline
```

Leave off `--outline` for pure noise with no hint. This writes
`yourimage.encrypted.png`, its `.sig`, `yourimage.share-keys.json`,
`yourimage.manifest.json` and `yourimage.keys.json`.

Keep `yourimage.keys.json` private: it contains the secret signing key.

## Caveats

- This is a demonstration. The key is published right next to the ciphertext, so
  nothing here is actually secret.
- The SLH-DSA code was written from the FIPS 205 specification and has not been
  checked against NIST's official test vectors. Do not rely on it for real security,
  and do not expect other SLH-DSA software to accept its signatures.
