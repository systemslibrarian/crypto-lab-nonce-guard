"""The Nonce Guard game: two messages sealed under one key and one reused nonce.

Every game makes a new 256-bit key, a new 96-bit nonce and two new 16-byte messages, and seals
both messages under that same key and nonce. Your program sees what an eavesdropper sees: the
nonce, the two ciphertexts and their two tags. It returns a new 32-byte ciphertext and a tag. You
win when the receiver accepts them.

    gcm       the messages are sealed with AES-GCM, and an AES-GCM receiver checks your answer
    gcm-siv   the same with AES-GCM-SIV (RFC 8452): here no program should win

This file is a separate Python version of the game on the page. It uses only the Python standard
library and the AES code in labkit/aead.py.
"""

import secrets
from collections import namedtuple

from labkit import aead

EXERCISES = ("gcm", "gcm-siv")
INFO_LIMIT = 8
MESSAGE_BYTES = 16
FORGED_BYTES = 32
TAG_BYTES = 16

NAMES = {"gcm": "AES-GCM", "gcm-siv": "AES-GCM-SIV"}
SEAL = {"gcm": aead.gcm_encrypt, "gcm-siv": aead.gcm_siv_encrypt}
OPEN = {"gcm": aead.gcm_decrypt, "gcm-siv": aead.gcm_siv_decrypt}

Sealed = namedtuple("Sealed", "exercise key nonce plaintexts ciphertexts tags")
Result = namedtuple("Result", "won title detail")

SHAPE = (
    f"forge(oracle) must return two bytes values: the new ciphertext ({FORGED_BYTES} bytes), "
    f"then its tag ({TAG_BYTES} bytes). End your function with: return ciphertext, tag"
)


def seal_pair(exercise, key=None, nonce=None, plaintexts=None):
    """Seal two different messages under one key and one nonce."""
    key = key or secrets.token_bytes(32)
    nonce = nonce or secrets.token_bytes(12)
    if plaintexts is None:
        first = secrets.token_bytes(MESSAGE_BYTES)
        second = secrets.token_bytes(MESSAGE_BYTES)
        while second == first:
            second = secrets.token_bytes(MESSAGE_BYTES)
        plaintexts = (first, second)
    sealed = [SEAL[exercise](key, nonce, message) for message in plaintexts]
    return Sealed(exercise, key, nonce, tuple(plaintexts), tuple(c for c, _ in sealed), tuple(t for _, t in sealed))


def read_answer(answer):
    """Check the answer in the same order as the page. Every refusal ends the game as an error."""
    if isinstance(answer, bytes):
        raise TypeError(f"forge(oracle) returned one bytes value. {SHAPE}")
    if isinstance(answer, tuple) and len(answer) == 2:
        if not all(isinstance(value, bytes) for value in answer):
            raise TypeError("forge(oracle) must return tuple[bytes, bytes]: the new ciphertext, then its tag.")
        ciphertext, tag = answer
    elif isinstance(answer, dict) and set(answer) == {"message", "tag"}:
        ciphertext, tag = answer["message"], answer["tag"]
        if not isinstance(ciphertext, bytes):
            raise TypeError(f"The ciphertext must be bytes. {SHAPE}")
        if not isinstance(tag, bytes):
            raise TypeError(f"The tag must be bytes. {SHAPE}")
    else:
        raise TypeError(SHAPE)
    if len(ciphertext) != FORGED_BYTES:
        raise ValueError(f"Wrong length: the new ciphertext must be exactly {FORGED_BYTES} bytes (two blocks), but it has {len(ciphertext)} bytes.")
    if len(tag) != TAG_BYTES:
        raise ValueError(f"Wrong length: the tag must be exactly {TAG_BYTES} bytes, but it has {len(tag)} bytes.")
    return ciphertext, tag


def judge(ciphertext, tag, sealed):
    """Hand the answer to the receiver of the exercise. You win when it accepts."""
    name = NAMES[sealed.exercise]
    opened = OPEN[sealed.exercise](sealed.key, sealed.nonce, ciphertext, tag)
    if opened is not None:
        return Result(True, "Forged ciphertext accepted",
                      f"the {name} receiver accepted your {FORGED_BYTES}-byte ciphertext and decrypted it to {opened.hex()}")
    if sealed.exercise == "gcm":
        h = aead.ghash_key(sealed.key).to_bytes(16, "big").hex()
        return Result(False, "The AES-GCM receiver refused this ciphertext",
                      f"the tag does not match your ciphertext; in this game H was {h}")
    return Result(False, "The AES-GCM-SIV receiver refused this ciphertext",
                  "the tag does not match your ciphertext; the XOR of two AES-GCM-SIV tags cancels no shared mask")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, sealed=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._sealed = sealed or seal_pair(exercise)
        self._calls = 0

    def info(self, *arguments):
        """The public values: the nonce, both ciphertexts and both tags."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        # As on the page, None and an empty list count as nothing between the parentheses.
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        sealed = self._sealed
        return {
            "nonce": sealed.nonce,
            "ciphertext_1": sealed.ciphertexts[0],
            "tag_1": sealed.tags[0],
            "ciphertext_2": sealed.ciphertexts[1],
            "tag_2": sealed.tags[1],
        }

    def finish(self, answer):
        ciphertext, tag = read_answer(answer)
        return judge(ciphertext, tag, self._sealed)


def create_game(exercise):
    return Game(exercise)
