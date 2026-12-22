"""AES-256, AES-GCM and AES-GCM-SIV in plain Python, for this classroom game only.

You do not need to read this file to do the exercises. It seals the game's two messages and
plays the receiver that checks your forged ciphertext. There is no associated data, because the
lab on the page uses none, and the key is always 32 bytes.

The code is slow, and the time it takes depends on the key and the data. Never use it for real
data. The kit's tests compare it with the published AES-GCM-SIV vectors of RFC 8452, Appendix C.2,
and with AES-GCM values made by OpenSSL.
"""

import hmac


def _times2(byte):
    """Multiply by x in AES's byte field."""
    byte <<= 1
    return byte ^ 0x11B if byte & 0x100 else byte


def _make_sbox():
    """The AES S-box: the inverse of each byte in the byte field, then a fixed affine map."""
    log, power, exp = [0] * 256, 1, [0] * 255
    for i in range(255):  # 3 generates every nonzero byte
        exp[i], log[power] = power, i
        power ^= _times2(power)
    box = []
    for byte in range(256):
        inverse = 0 if byte == 0 else exp[(255 - log[byte]) % 255]
        out = inverse
        for shift in (1, 2, 3, 4):
            out ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        box.append(out ^ 0x63)
    return bytes(box)


SBOX = _make_sbox()


def expand_key(key):
    """The 15 round keys of AES-256, each 16 bytes."""
    if len(key) != 32:
        raise ValueError("this kit uses AES-256 only: the key must be 32 bytes")
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    constant = 1
    for i in range(8, 60):
        word = list(words[-1])
        if i % 8 == 0:
            word = [SBOX[b] for b in word[1:] + word[:1]]
            word[0] ^= constant
            constant = _times2(constant)
        elif i % 8 == 4:
            word = [SBOX[b] for b in word]
        words.append([a ^ b for a, b in zip(words[i - 8], word)])
    return [bytes(sum(words[i:i + 4], [])) for i in range(0, 60, 4)]


def encrypt_block(round_keys, block):
    """One AES block. The state is kept column by column, as in FIPS 197."""
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for number in range(1, 15):
        state = [SBOX[b] for b in state]
        # ShiftRows: row r of column c comes from column c + r.
        state = [state[(4 * (c + r) + r) % 16] for c in range(4) for r in range(4)]
        if number < 14:  # the last round has no MixColumns
            mixed = []
            for c in range(4):
                a = state[4 * c:4 * c + 4]
                total = a[0] ^ a[1] ^ a[2] ^ a[3]
                mixed += [a[r] ^ total ^ _times2(a[r] ^ a[(r + 1) % 4]) for r in range(4)]
            state = mixed
        state = [a ^ b for a, b in zip(state, round_keys[number])]
    return bytes(state)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# ---------- AES-GCM (no associated data, 96-bit nonce) ----------

_R = 0xE1 << 120


def gf_mul(x, y):
    """GHASH's multiplication. Blocks are read big-endian; the first bit is the coefficient of x^0."""
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ _R if x & 1 else x >> 1
    return z


def ghash(h, data):
    """GHASH under the key h (a number) over data, then the length block for no associated data."""
    padded = data + bytes(-len(data) % 16) + (8 * len(data)).to_bytes(16, "big")
    y = 0
    for start in range(0, len(padded), 16):
        y = gf_mul(y ^ int.from_bytes(padded[start:start + 16], "big"), h)
    return y


def ghash_key(key):
    """H = AES_K(0^128), the key of GHASH."""
    return int.from_bytes(encrypt_block(expand_key(key), bytes(16)), "big")


def _gcm_stream(round_keys, nonce, data):
    out = b""
    for start in range(0, len(data), 16):
        counter = nonce + (start // 16 + 2).to_bytes(4, "big")  # J0 + 1, J0 + 2, ...
        out += _xor(data[start:start + 16], encrypt_block(round_keys, counter))
    return out


def _gcm_tag(round_keys, nonce, ciphertext):
    h = int.from_bytes(encrypt_block(round_keys, bytes(16)), "big")
    mask = encrypt_block(round_keys, nonce + (1).to_bytes(4, "big"))  # E_K(J0)
    return _xor(ghash(h, ciphertext).to_bytes(16, "big"), mask)


def gcm_encrypt(key, nonce, plaintext):
    """Return (ciphertext, tag)."""
    round_keys = expand_key(key)
    ciphertext = _gcm_stream(round_keys, nonce, plaintext)
    return ciphertext, _gcm_tag(round_keys, nonce, ciphertext)


def gcm_decrypt(key, nonce, ciphertext, tag):
    """The plaintext, or None when the tag does not belong to the ciphertext."""
    round_keys = expand_key(key)
    if not hmac.compare_digest(tag, _gcm_tag(round_keys, nonce, ciphertext)):
        return None
    return _gcm_stream(round_keys, nonce, ciphertext)


# ---------- AES-GCM-SIV, RFC 8452 (no associated data, 256-bit key) ----------

def _reverse(block):
    return block[::-1]


def polyval(h, data):
    """POLYVAL over whole blocks, through GHASH as RFC 8452, Appendix A, describes it."""
    key = gf_mul(int.from_bytes(_reverse(h), "big"), 1 << 126)  # mulX_GHASH(ByteReverse(H))
    y = 0
    for start in range(0, len(data), 16):
        y = gf_mul(y ^ int.from_bytes(_reverse(data[start:start + 16]), "big"), key)
    return _reverse(y.to_bytes(16, "big"))


def _siv_keys(key, nonce):
    """RFC 8452, section 4: the per-nonce authentication key and encryption key."""
    round_keys = expand_key(key)
    halves = [encrypt_block(round_keys, i.to_bytes(4, "little") + nonce)[:8] for i in range(6)]
    return b"".join(halves[:2]), b"".join(halves[2:])


def _siv_tag(auth_key, enc_round_keys, nonce, plaintext):
    lengths = (0).to_bytes(8, "little") + (8 * len(plaintext)).to_bytes(8, "little")
    s = bytearray(polyval(auth_key, plaintext + bytes(-len(plaintext) % 16) + lengths))
    for i in range(12):
        s[i] ^= nonce[i]
    s[15] &= 0x7F
    return encrypt_block(enc_round_keys, bytes(s))


def _siv_stream(enc_round_keys, tag, data):
    counter = bytearray(tag)
    counter[15] |= 0x80
    first = int.from_bytes(counter[:4], "little")
    out = b""
    for number, start in enumerate(range(0, len(data), 16)):
        block = ((first + number) % 2**32).to_bytes(4, "little") + bytes(counter[4:])
        out += _xor(data[start:start + 16], encrypt_block(enc_round_keys, block))
    return out


def gcm_siv_encrypt(key, nonce, plaintext):
    """Return (ciphertext, tag)."""
    auth_key, enc_key = _siv_keys(key, nonce)
    enc_round_keys = expand_key(enc_key)
    tag = _siv_tag(auth_key, enc_round_keys, nonce, plaintext)
    return _siv_stream(enc_round_keys, tag, plaintext), tag


def gcm_siv_decrypt(key, nonce, ciphertext, tag):
    """The plaintext, or None when the tag does not belong to the ciphertext."""
    auth_key, enc_key = _siv_keys(key, nonce)
    enc_round_keys = expand_key(enc_key)
    plaintext = _siv_stream(enc_round_keys, tag, ciphertext)
    if not hmac.compare_digest(tag, _siv_tag(auth_key, enc_round_keys, nonce, plaintext)):
        return None
    return plaintext
