R = 0xE1 << 120  # the field's polynomial x^128 + x^7 + x^2 + x + 1, in GCM's bit order
ONE = 1 << 127   # the number 1 of this field: the block 80 00 00 ... 00


def num(data: bytes) -> int:
    return int.from_bytes(data, "big")


def block(x: int) -> bytes:
    return x.to_bytes(16, "big")


def gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ R if x & 1 else x >> 1
    return z


def gf_pow(x: int, e: int) -> int:
    result = ONE
    while e:
        if e & 1:
            result = gf_mul(result, x)
        x = gf_mul(x, x)
        e >>= 1
    return result


def ghash(h: int, ciphertext: bytes) -> int:
    data = ciphertext + bytes(-len(ciphertext) % 16)
    data += (8 * len(ciphertext)).to_bytes(16, "big")
    y = 0
    for start in range(0, len(data), 16):
        y = gf_mul(y ^ num(data[start:start + 16]), h)
    return y


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    c1, t1 = info["ciphertext_1"], info["tag_1"]
    c2, t2 = info["ciphertext_2"], info["tag_2"]

    # Each tag is GHASH(H, ciphertext) XOR a mask, and the mask depends only on the key
    # and the nonce. Both messages used the same nonce, so the XOR of the two tags cancels it.
    # For one block, GHASH(H, c) = c*H*H + L*H (+ is XOR here), and both length blocks L
    # are the same, so that term cancels too:   t1 + t2 = (c1 + c2) * H^2
    # Divide by (c1 + c2): multiply by its inverse, gf_pow(x, 2**128 - 2).
    h_squared = gf_mul(num(t1) ^ num(t2), gf_pow(num(c1) ^ num(c2), 2**128 - 2))
    h = gf_pow(h_squared, 2**127)  # every number of this field has exactly one square root

    # With H known, the first pair gives the mask: mask = t1 + GHASH(H, c1).
    mask = num(t1) ^ ghash(h, c1)

    # Now any new ciphertext gets the tag the receiver computes. Here: both ciphertexts joined.
    new_ciphertext = c1 + c2
    return new_ciphertext, block(ghash(h, new_ciphertext) ^ mask)
