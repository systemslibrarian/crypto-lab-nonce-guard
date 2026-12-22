# Two messages were sealed with AES-GCM under the same key and the same nonce.
# Make the receiver accept a new 32-byte ciphertext that the sender never sent.
#
# GCM computes its tag in a field of 2**128 numbers. Here a 16-byte block is one number:
# num(b) turns a block into a number and block(x) turns it back. Adding two numbers
# is XOR (x ^ y). Multiplying them is gf_mul(x, y).

R = 0xE1 << 120  # the field's polynomial x^128 + x^7 + x^2 + x + 1, in GCM's bit order
ONE = 1 << 127   # the number 1 of this field: the block 80 00 00 ... 00


def num(data: bytes) -> int:
    """A 16-byte block as a number of the field."""
    return int.from_bytes(data, "big")


def block(x: int) -> bytes:
    """A number of the field as a 16-byte block."""
    return x.to_bytes(16, "big")


def gf_mul(x: int, y: int) -> int:
    """x times y in GCM's field."""
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ R if x & 1 else x >> 1
    return z


def gf_pow(x: int, e: int) -> int:
    """x to the power e: e copies of x multiplied together (by square and multiply). gf_pow(x, 0) is ONE."""
    result = ONE
    while e:
        if e & 1:
            result = gf_mul(result, x)
        x = gf_mul(x, x)
        e >>= 1
    return result


def ghash(h: int, ciphertext: bytes) -> int:
    """GHASH with the key h over a ciphertext, with no associated data, as AES-GCM computes it."""
    data = ciphertext + bytes(-len(ciphertext) % 16)    # fill the last block with zero bytes
    # The length block: the length of the associated data (0 here), then the ciphertext's length, in bits.
    data += (8 * len(ciphertext)).to_bytes(16, "big")
    y = 0
    for start in range(0, len(data), 16):
        y = gf_mul(y ^ num(data[start:start + 16]), h)
    return y


# Test values from RFC 8452, Appendix A: GHASH(H, X1, X2) = ((X1 * H) + X2) * H.
_H = num(bytes.fromhex("25629347589242761d31f826ba4b757b"))
_X1 = num(bytes.fromhex("4f4f95668c83dfb6401762bb2d01a262"))
_X2 = num(bytes.fromhex("d1a24ddd2721d006bbe45f20d3c9f362"))
assert gf_mul(gf_mul(_X1, _H) ^ _X2, _H) == num(bytes.fromhex("bd9b3997046731fb96251b91f9c99d7a"))
assert gf_mul(_H, ONE) == _H
# Two facts about this field: gf_pow(x, 2**128 - 2) is 1 / x when x is not 0,
# and gf_pow(x, 2**127) is the square root of x.


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    c1, t1 = info["ciphertext_1"], info["tag_1"]
    c2, t2 = info["ciphertext_2"], info["tag_2"]
    print("nonce       ", info["nonce"].hex(), "(the same for both messages)")
    print("ciphertext 1", c1.hex(), " tag 1", t1.hex())
    print("ciphertext 2", c2.hex(), " tag 2", t2.hex())

    # TODO: find GHASH's key H from the two pairs, then make the tag of a new ciphertext.
    # Return the new 32-byte ciphertext first, then its 16-byte tag.
    # For now this returns 32 zero bytes with the first tag, and the receiver refuses it.
    new_ciphertext = bytes(32)
    return new_ciphertext, t1
