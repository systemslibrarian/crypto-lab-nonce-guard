"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import aead  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "nonce-reuse-forgery.json").read_text(encoding="utf-8"))
KEY, NONCE = bytes.fromhex(FIXTURE["key"]), bytes.fromhex(FIXTURE["nonce"])
PLAINTEXTS = (bytes.fromhex(FIXTURE["plaintext_1"]), bytes.fromhex(FIXTURE["plaintext_2"]))
SOLUTION = (ROOT / "solutions" / "gcm.py").read_text(encoding="utf-8")
SQUARE_ROOT = "    h = gf_pow(h_squared, 2**127)"


def fixed(exercise):
    return oracle.seal_pair(exercise, KEY, NONCE, PLAINTEXTS)


def h(name):
    return bytes.fromhex(FIXTURE["gcm"][name])


def program(source):
    """Compile a program text the way run_game.py does, and return its entry point."""
    namespace = {"__name__": "__student__"}
    exec(compile(source, "<program>", "exec"), namespace)
    return namespace["forge"]


def play(source, exercise, sealed=None):
    game = oracle.Game(exercise, sealed)
    gate, errors = run_game.open_oracle(game)
    with contextlib.redirect_stdout(io.StringIO()):  # the starter prints what it received
        answer = program(source)(gate)
    if errors:
        raise errors[0]
    return game.finish(run_game.as_sent(answer))


class FixtureTests(unittest.TestCase):
    def test_published_aes_gcm_siv_rows_and_ghash_example_are_reproduced(self):
        for row in FIXTURE["rfc8452_c2_no_aad"]:
            key, nonce, plaintext = (bytes.fromhex(row[name]) for name in ("key", "nonce", "plaintext"))
            ciphertext, tag = aead.gcm_siv_encrypt(key, nonce, plaintext)
            self.assertEqual((ciphertext + tag).hex(), row["result"])
            self.assertEqual(aead.gcm_siv_decrypt(key, nonce, ciphertext, tag), plaintext)
        example = {name: int(value, 16) for name, value in FIXTURE["rfc8452_appendix_a_ghash"].items()}
        self.assertEqual(aead.gf_mul(aead.gf_mul(example["x1"], example["h"]) ^ example["x2"], example["h"]), example["ghash"])
        for row in FIXTURE["rfc8452_appendix_a_mulx_ghash"]:
            self.assertEqual(aead.gf_mul(int(row["in"], 16), 1 << 126), int(row["out"], 16))

    def test_openssl_values_are_reproduced_and_judged_as_required(self):
        gcm, siv = fixed("gcm"), fixed("gcm-siv")
        self.assertEqual([*gcm.ciphertexts, *gcm.tags], [h("ciphertext_1"), h("ciphertext_2"), h("tag_1"), h("tag_2")])
        names = ("ciphertext_1", "ciphertext_2", "tag_1", "tag_2")
        self.assertEqual([*siv.ciphertexts, *siv.tags], [bytes.fromhex(FIXTURE["gcm_siv"][name]) for name in names])
        self.assertEqual(aead.ghash_key(KEY), int(FIXTURE["gcm"]["h"], 16))
        self.assertEqual(aead.gf_mul(int.from_bytes(h("ciphertext_1"), "big"), int(FIXTURE["gcm"]["h"], 16)),
                         int(FIXTURE["gcm"]["c1_times_h"], 16))
        won = oracle.judge(h("forged_ciphertext"), h("forged_tag"), gcm)
        self.assertEqual((won.won, won.title), (True, "Forged ciphertext accepted"))
        self.assertIn(FIXTURE["gcm"]["forged_plaintext"], won.detail)
        lost = oracle.judge(h("forged_ciphertext"), h("control_tag"), gcm)
        self.assertEqual((lost.won, lost.title), (False, "The AES-GCM receiver refused this ciphertext"))
        self.assertIn(FIXTURE["gcm"]["h"], lost.detail)
        self.assertFalse(oracle.judge(h("forged_ciphertext"), h("forged_tag"), siv).won)
        steps = [bytes.fromhex(FIXTURE["gcm_siv"][name]) for name in ("gcm_steps_ciphertext", "gcm_steps_tag")]
        self.assertEqual(oracle.judge(*steps, siv).title, "The AES-GCM-SIV receiver refused this ciphertext")


class GameTests(unittest.TestCase):
    def test_each_receiver_wins_exactly_when_it_accepts(self):
        gcm, siv = fixed("gcm"), fixed("gcm-siv")
        flipped = bytes([h("forged_tag")[0] ^ 1]) + h("forged_tag")[1:]
        self.assertFalse(oracle.judge(h("forged_ciphertext"), flipped, gcm).won)
        self.assertFalse(oracle.judge(h("forged_ciphertext")[:-1] + b"\x00", h("forged_tag"), gcm).won)
        genuine = aead.gcm_siv_encrypt(KEY, NONCE, bytes(32))
        self.assertTrue(oracle.judge(*genuine, siv).won)
        self.assertFalse(oracle.judge(*genuine, gcm).won)

    def test_info_gives_the_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("gcm", fixed("gcm")).info()
        self.assertEqual(facts, {"nonce": NONCE, "ciphertext_1": h("ciphertext_1"), "tag_1": h("tag_1"),
                                 "ciphertext_2": h("ciphertext_2"), "tag_2": h("tag_2")})
        for exercise in oracle.EXERCISES:
            first, second = oracle.seal_pair(exercise), oracle.seal_pair(exercise)
            self.assertNotEqual(first.key, second.key)
            self.assertNotEqual(first.nonce, second.nonce)
            self.assertNotEqual(first.plaintexts, second.plaintexts)
            self.assertNotEqual(first.plaintexts[0], first.plaintexts[1])
            self.assertEqual([len(p) for p in first.plaintexts], [16, 16])
        game = oracle.create_game("gcm")
        self.assertNotIn(game._sealed.key, game.info().values())
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "info"])

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        game = oracle.Game("gcm", fixed("gcm"))
        good = (h("forged_ciphertext"), h("forged_tag"))
        self.assertTrue(game.finish(good).won)
        self.assertTrue(game.finish({"message": good[0], "tag": good[1]}).won)
        for wrong in (None, 7, "text", good[0], [good[0], good[1]], (good[0], good[1], good[1]),
                      (good[0], "x" * 16), {"ciphertext": good[0], "tag": good[1]}, {"message": "x" * 32, "tag": good[1]}):
            with self.assertRaises(TypeError, msg=repr(wrong)[:60]):
                game.finish(wrong)
        for wrong in ((bytes(16), good[1]), (bytes(33), good[1]), (good[0], bytes(15)), (good[0], bytes(17))):
            with self.assertRaises(ValueError):
                game.finish(wrong)
        busy = oracle.Game("gcm")
        for _ in range(oracle.INFO_LIMIT):
            busy.info()
        with self.assertRaises(RuntimeError):
            busy.info()

    def test_info_takes_no_argument_as_on_the_page(self):
        game = oracle.Game("gcm", fixed("gcm"))
        # The page receives oracle.info() as an empty list, so None and [] count as nothing there too.
        self.assertEqual(game.info(None), game.info())
        self.assertEqual(game.info([]), game.info())
        for wrong in (("please",), (0,), ([1],), (None, None)):
            with self.assertRaises(TypeError, msg=repr(wrong)) as caught:
                oracle.Game("gcm").info(*wrong)
            self.assertIn("nothing between the parentheses", str(caught.exception))
        # A key that the answer needs, but under another name, is refused by the shape check.
        for wrong in ({"ciphertext": bytes(32), "tag": bytes(16)}, {"message": bytes(32), "other": bytes(16)}):
            with self.assertRaises(TypeError) as caught:
                game.finish(wrong)
            self.assertTrue(str(caught.exception).startswith("forge(oracle) must return two bytes values"))


class ProgramTests(unittest.TestCase):
    def test_solution_wins_aes_gcm_and_never_aes_gcm_siv(self):
        for _ in range(3):
            self.assertTrue(play(SOLUTION, "gcm").won)
            self.assertFalse(play(SOLUTION, "gcm-siv").won)
        self.assertTrue(play(SOLUTION, "gcm", fixed("gcm")).won)

    def test_the_control_and_the_starter_lose(self):
        self.assertIn(SQUARE_ROOT, SOLUTION)
        control = SOLUTION.replace(SQUARE_ROOT, "    h = h_squared")
        starter = (ROOT / "starters" / "gcm.py").read_text(encoding="utf-8")
        for _ in range(2):
            self.assertEqual(play(control, "gcm").title, "The AES-GCM receiver refused this ciphertext")
            self.assertFalse(play(starter, "gcm").won)

    def test_the_field_facts_in_the_starter_hold(self):
        namespace = {}
        exec(compile((ROOT / "starters" / "gcm.py").read_text(encoding="utf-8"), "starter", "exec"), namespace)
        x = int.from_bytes(h("tag_1"), "big")
        self.assertEqual(namespace["gf_mul"](x, namespace["gf_pow"](x, 2**128 - 2)), namespace["ONE"])
        root = namespace["gf_pow"](x, 2**127)
        self.assertEqual(namespace["gf_mul"](root, root), x)
        self.assertEqual(namespace["ghash"](aead.ghash_key(KEY), h("forged_ciphertext")) ^ int(FIXTURE["gcm"]["mask"], 16),
                         int(FIXTURE["gcm"]["forged_tag"], 16))

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for name, extra, line in (
            ("solutions/gcm.py", [], "gcm: 2/2 wins"),
            ("solutions/gcm.py", ["--exercise", "gcm-siv"], "gcm-siv: 0/2 wins"),
            ("starters/gcm.py", [], "gcm: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / name), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
