# Nonce Guard Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-nonce-guard/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/gcm.py` and read it. It already has GCM's field: `gf_mul` multiplies two
   16-byte blocks as numbers, `gf_pow` raises a number to a power, and `ghash` computes GHASH.
2. Run it. It prints what the game gives you and returns 32 zero bytes with the first tag, so it
   wins no games yet.

   ```sh
   python3 run_game.py starters/gcm.py
   ```

3. Change the program until it wins.
4. Then run the same program against AES-GCM-SIV, where the same mistake was made:

   ```sh
   python3 run_game.py starters/gcm.py --exercise gcm-siv
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | How the sender sealed the two messages | What your program returns |
| --- | --- | --- |
| `gcm` | AES-GCM, one key and the same nonce twice | a new 32-byte ciphertext and its 16-byte tag |
| `gcm-siv` | AES-GCM-SIV, one key and the same nonce twice | the same, but here no program should win |

`oracle.info()` returns a dictionary with `nonce` (12 bytes), `ciphertext_1`, `tag_1`,
`ciphertext_2` and `tag_2` (16 bytes each). You may call `oracle.info()` up to 8 times per game.
Your program returns two values, the ciphertext first: `return ciphertext, tag`.

Every game makes a new key, a new nonce and two new messages of 16 bytes. You win when the
receiver accepts your ciphertext and tag under that key and nonce. The ciphertext must be exactly
32 bytes, two blocks, so it is never one the sender sent. Any other length, or a tag that is not
16 bytes, stops the game as an error.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the sender, the receiver and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: AES-256, AES-GCM and AES-GCM-SIV in plain Python, and small helper functions. You do
  not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`. The fixture holds values made with OpenSSL and the
  published AES-GCM-SIV test vectors of RFC 8452.

The code here is a small teaching program. Real software should use a maintained and reviewed
library, and never encrypt two messages under one key with the same AES-GCM nonce.
