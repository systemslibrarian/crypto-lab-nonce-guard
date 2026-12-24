# crypto-lab-nonce-guard

[![crypto-lab portfolio](https://img.shields.io/badge/crypto--lab-portfolio-blue?style=flat-square)](https://systemslibrarian.github.io/crypto-lab/)
[![Deploy to GitHub Pages](https://github.com/systemslibrarian/crypto-lab-nonce-guard/actions/workflows/pages.yml/badge.svg)](https://github.com/systemslibrarian/crypto-lab-nonce-guard/actions/workflows/pages.yml)

## What It Is

crypto-lab-nonce-guard is a browser-based comparison of AES-GCM (NIST SP 800-38D) and AES-GCM-SIV (RFC 8452) focused on nonce misuse resistance. Both are authenticated encryption schemes producing a ciphertext and authentication tag. AES-GCM requires strict nonce uniqueness — reusing a nonce allows an attacker to recover the XOR of two plaintexts and algebraically recover the GHASH authentication key, enabling tag forgery. AES-GCM-SIV derives a synthetic IV from the plaintext, associated data, key, and nonce. It provides nonce misuse resistance under RFC 8452's security assumptions and usage bounds, rather than GCM's catastrophic reuse behavior. Repeating identical full inputs reproduces the tag, IV, keystream, and ciphertext; ciphertext length and this equality remain visible. The security model is symmetric AEAD with a 256-bit key.

In the **Challenge**, students write the nonce-reuse forgery themselves in Python, measure how often the AES-GCM receiver accepts it, and then run the same program against AES-GCM-SIV, where it fails.

## When to Use It

- **Use AES-GCM when nonce uniqueness is strictly guaranteed** (sequential counter, single encryptor) and FIPS compliance is required — it is faster and universally supported.
- **Use AES-GCM-SIV in distributed systems** where multiple encryptors may accidentally generate the same nonce, accepting the two-pass throughput cost (approaching ~2× on long messages) and the loss of FIPS approval.
- **Consider AES-GCM-SIV when your supported library offers it and accidental nonce reuse is a realistic operational risk**, while observing RFC 8452's usage bounds. It is an AEAD, not a dedicated key-wrapping mode.
- **Do not use AES-GCM-SIV for streaming encryption** — it requires buffering the full plaintext before starting.
- **Do not use either scheme for password hashing** — they are not memory-hard and provide no protection against offline brute force of short secrets.
- **Do NOT treat this as production code** — it is a teaching demo that deliberately performs nonce-reuse attacks to illustrate the failure modes.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-nonce-guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)**

Enter two messages and toggle nonce reuse on. Click "Encrypt Both" to use the same sample key with both constructions. Each construction generates its own nonce pair; when reuse is on, AES-GCM reuses its first nonce for its second message and AES-GCM-SIV separately does the same with its own nonce. Click "Run Attack" to execute both failure levels against AES-GCM:

- **Level 1 (confidentiality):** the XOR recovery attack exposes `P1 ⊕ P2` directly from the two ciphertexts.
- **Level 2 (integrity):** Joux's forbidden attack is actually carried out **on your own two messages**. The solver sees only `C1, T1, C2, T2`, builds the key equation `GHASH_H(C1) ⊕ GHASH_H(C2) ⊕ (T1 ⊕ T2) = 0` — a degree-`n+1` polynomial in the unknown `H` over GF(2¹²⁸), one term per 16-byte block plus the length block — and **factors it**: gcd with `x^(2¹²⁸) − x` to isolate the roots in the field, then characteristic-2 Cantor–Zassenhaus trace splitting to separate them. Each candidate root is then used to forge a tag, and the real AES-GCM decryptor decides which one was the key. The recovered `H` is shown next to the true `H = AES-256(key, 0¹²⁸)` so you can see they match exactly, and the forged blob's decryption is printed to show the receiver really opens the attacker's chosen payload.
  - Two honest limits, both reachable by typing: two **identical** messages make the equation `0 = 0` and nothing is learned; a message over **512 bytes** is declined because the in-browser root search is quadratic in the degree. The cap is this page's runtime budget, not a limit of the attack.

The AES-GCM-SIV comparison uses empty associated data (AAD). With the same key and nonce, repeating the same plaintext therefore repeats the complete encrypted result. This equality is the additional leakage associated with nonce repetition under the construction's assumptions and bounds; ordinary ciphertext-length leakage also remains. This experiment does not establish a general forgery bound, and nonce uniqueness remains the recommended policy.

The page is ordered so you **break the scheme before you meet the math**: click first, then read why it happened. Every "why it cancels" step is shown as a two-stage animation (watch the shared keystream/mask fade out), never asserted as prose.

## Exhibits

1. **A — What is a Nonce?** GCM's strict per-key uniqueness rule, the RFC 5116 profile's 96-bit nonce shown as 12 live hex bytes, NIST GCM's support for other IV lengths, and AES-GCM-SIV's bounded misuse-resistance distinction.
2. **B — See It Break (Live Attack Demo).** Encrypt two messages under both schemes with a reused nonce, then run the attack. Level 1 recovers `P1 ⊕ P2`; Level 2 recovers `H` and forges a tag the real AES-GCM decryptor accepts, with recovered `H` shown next to the independently computed ground truth. An attacker-capability box frames what you started with (two ciphertexts + tags) versus what you now hold (the auth key).
3. **C — Why It Breaks.** The algebra behind what you just witnessed, with two **cancellation animations**: Level 1 shows the shared keystream fading out of `C1 ⊕ C2` to leave `P1 ⊕ P2`; Level 2 shows the shared mask fading out of `tag1 ⊕ tag2` to leave a pure equation in `H`. Heavy terms (GHASH, mask, GF(2¹²⁸)) get a one-line intuition gloss. An honest note states the two scope limits of the in-browser solver: the known-plaintext assumption behind the forged ciphertext, and the 512-byte cap on the root search.
4. **D — SIV: Misuse Resistance and Its Limits.** The RFC 8452 synthetic-IV construction, why the direct GCM tag-cancellation equation does not transfer to AES-encrypted POLYVAL outputs, and an **interactive tag-as-IV panel**: type a message and compare plaintext → SIV tag → derived AES-CTR IV → first ciphertext block. A "send the same message twice" vs "change the message" toggle illustrates deterministic equality for repeated full inputs, including the RFC's valid zero-length plaintext case.
5. **E — When to Use Which.** Side-by-side comparison table, three decision scenarios, and an honest list of AES-GCM-SIV's limitations (no FIPS approval, no online encryption, two passes).
6. **Challenge — Forge a ciphertext after nonce reuse.** Students write the Level 2 attack in Python in the page and count how often the receiver accepts their forgery, first under AES-GCM and then under AES-GCM-SIV. See [Challenge](#challenge-forge-an-aes-gcm-ciphertext-in-python) below.

The field arithmetic, GHASH, key-recovery, and forgery are covered by unit tests (`npm test`): the GF(2¹²⁸) implementation is cross-checked against `@noble/ciphers`' GHASH, and the attack tests assert `H` is recovered exactly and that a forged tag is accepted by the real primitive while a random tag is rejected.

## Challenge: Forge an AES-GCM Ciphertext in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-nonce-guard/#challenge) lets
students write and run Python in the page. It has two exercises at intermediate level.

| Exercise | How the sender sealed the two messages | What the program returns |
| --- | --- | --- |
| Forge an AES-GCM ciphertext after nonce reuse | AES-GCM, one key and the same nonce twice | a new 32-byte ciphertext and its 16-byte tag |
| Run the same attack against AES-GCM-SIV | AES-GCM-SIV, one key and the same nonce twice | the same; here no program should win |

Every game makes a new 256-bit key, a new nonce and two new 16-byte messages, and seals both
messages under that key with the same nonce, using this lab's own `encryptGCMNoble` and
`encryptSIV`. The program calls `oracle.info()` (free, at most 8 times per game) and receives only
the nonce, the two ciphertexts and the two tags. It returns `ciphertext, tag`.

A game is won when the receiver accepts the answer: the real AES-GCM or AES-GCM-SIV decryption
from `@noble/ciphers`, under the game's key and nonce. The ciphertext must be exactly 32 bytes,
so it is never one the sender sent. A wrong length, a wrong return type, an exception or a
timeout stops the run as an error and is never counted as a win.

Predicted results, which the tests confirm: the worked solution cancels the shared mask, solves
`t₁ ⊕ t₂ = (c₁ ⊕ c₂)·H²` for `H`, recovers the mask and wins every AES-GCM game. The starter wins
none, and neither does the solution without its square root. The same solution wins no
AES-GCM-SIV game, because there each tag is an AES encryption of a POLYVAL value and no shared mask
cancels. The result is about this lab's messages with a nonce reused on purpose, not about AES-GCM
used with unique nonces.

The rules of the game are in `src/challenge/nonce-reuse-forgery.ts`. Python runs in the browser
with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `nonce-guard-python-kit.zip`, which plays the same games on your
own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/),
with its own [README](python/README.md).

## What Can Go Wrong

- **Nonce reuse in AES-GCM:** reusing any (key, nonce) pair allows an attacker with two ciphertexts to recover `P1 ⊕ P2` and, via Joux's "forbidden attack," solve a polynomial equation over GF(2¹²⁸) for candidate GHASH keys H — enabling tag forgery under that nonce.
- **Random nonce collision:** with randomly generated 96-bit nonces, NIST SP 800-38D §8.3 caps the total at 2³² invocations across all devices sharing the key — the limit that holds the probability of a repeated IV at or below the 2⁻³² bound required by §8, and deliberately far stricter than the ~2⁴⁸ birthday bound of a 96-bit space. Rotate keys well before this limit.
- **Missing AAD binding:** failing to include the correct Additional Authenticated Data allows an attacker to swap AAD contexts (e.g., replay an old ciphertext in a new session).
- **AES-GCM-SIV equality leakage:** repeating the same key, nonce, AAD, and plaintext reproduces the tag and ciphertext. This lab uses empty AAD. Ciphertext lengths remain visible, and a few observed results do not establish the construction's security bounds.
- **Truncated tags:** AES-GCM allows tags shorter than 128 bits. Tags below 96 bits are vulnerable to forgery by online guessing. Always use 128-bit tags.

## Real-World Usage

- **TLS 1.3 (RFC 9846 §9.1):** AES-128-GCM (`TLS_AES_128_GCM_SHA256`) is the mandatory-to-implement cipher suite and AES-256-GCM (`TLS_AES_256_GCM_SHA384`) is SHOULD-implement. The per-record nonce (§5.3) is the 64-bit record sequence number, encoded in network byte order and left-padded with zeros to the IV length, XORed with "either the static `client_write_iv` or `server_write_iv`"; that write IV is fixed for the traffic key, and the sequence number starts at 0 with each new key and must not wrap, so no nonce repeats under one key.
- **QUIC (RFC 9001 §5.3):** uses AES-GCM with a nonce formed by XORing the zero-padded packet number into the packet-protection IV. Separately, Google's QUIC implementation began switching its *source-address tokens* — short messages that many servers encrypt independently under one shared key — to AES-GCM-SIV ([Langley, 2017](https://www.imperialviolet.org/2017/05/14/aesgcmsiv.html)); that is a cross-server nonce-coordination problem, not QUIC packet protection.
- **Google Tink:** offers AES-GCM-SIV (`AES128_GCM_SIV`, `AES256_GCM_SIV`) as a supported AEAD key type, documenting its nonce-misuse resistance and additional equality leakage, subject to security bounds; ordinary length leakage remains. It is also one of the accepted DEK types for KMS envelope encryption, though Tink recommends `AES128_GCM` for most uses.
- **WireGuard:** uses ChaCha20-Poly1305 rather than AES-GCM. Its design paper emphasizes efficient, side-channel-resistant software and strong performance on embedded platforms without dedicated AES instructions; changing the primitive does not eliminate nonce/counter management.
- **AWS Encryption SDK:** uses AES-GCM with a deterministic per-frame IV — the 32-bit frame sequence number, zero-padded to the 12-byte IV length — while the random message ID (16 bytes in message format v1, 32 in v2) is bound through the key and the AAD, not the IV: it is the HKDF `info` (after the algorithm ID) in non-committing suites and the HKDF salt in key-committing suites, and it leads the body AAD of every frame. Key-committing suites (format v2) also store a key commitment string so that each ciphertext decrypts to only a single plaintext.

**Sources reviewed 28 November 2026.** The lab behavior and lesson claims were checked against [NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), the [RFC 5116 AES-GCM profile](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1), [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452.html), the [2016 USENIX HTTPS nonce-reuse study](https://www.usenix.org/system/files/conference/woot16/woot16-paper-bock.pdf), the [W3C radio-group pattern](https://www.w3.org/WAI/ARIA/apg/patterns/radio/), and the [WireGuard design paper](https://www.wireguard.com/papers/wireguard.pdf). RFC 8452's zero-length test vector now remains a zero-byte plaintext in the interactive exhibit; its random-nonce recommendation and bounded misuse-resistance scope are distinguished from GCM's strict uniqueness requirement. NIST recommends 96-bit GCM IVs but supports other lengths, while RFC 5116's registered AES-GCM profile and RFC 8452 both fix the nonce at 12 bytes. The USENIX study found 184 repeating-nonce HTTPS servers and demonstrated an authenticity/content-injection break; it did not establish automatic full-plaintext recovery without known or guessed content.

The QUIC and AWS bullets were also re-read against the primary sources. Langley's [AES-GCM-SIV post](https://www.imperialviolet.org/2017/05/14/aesgcmsiv.html) describes AES-GCM-SIV for QUIC *source-address tokens*, not packet protection. The AWS Encryption SDK [message format](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/message-format.html), [body AAD](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/body-aad-reference.html) and [algorithms](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/algorithms-reference.html) references, and the SDK specification's [encrypt operation](https://github.com/awslabs/aws-encryption-sdk-specification/blob/master/client-apis/encrypt.md), place the message ID in the HKDF inputs and body AAD rather than in the IV. [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) §5.3 builds the per-record nonce from the padded 64-bit record sequence number XORed with the static write IV; and Tink's [AEAD documentation](https://developers.google.com/tink/aead) presents AES-GCM-SIV as resistant to accidental nonce misuse while recommending `AES128_GCM` for most uses. Neither RFC 8452 nor Tink's AEAD guidance makes AES-GCM-SIV a dedicated key-wrapping construction.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-nonce-guard
cd crypto-lab-nonce-guard
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # unit tests and the Python kit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser, accessibility and Challenge tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **44 unit tests**, 8 of them for the Challenge. They include the published AES-GCM-SIV vectors of
  RFC 8452, Appendix C.2, and its GHASH example from Appendix A.
- **17 tests for the Python kit**, which has its own separate Python version of AES-GCM, AES-GCM-SIV
  and the game.
- **28 browser tests**. They run real Python in the page, and the accessibility gate scans the panel
  after a finished run and after an error.
- **48 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/nonce-reuse-forgery.json` holds the values that the page and the kit must both
judge in the same way. They were made with OpenSSL through Python's `cryptography` package and
taken from RFC 8452, not from this lab's code.

## Wider-block proposal

The live demo now distinguishes the [1 June 2026 wGCM consultation](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd) from finalized GCM and AES key-size selection. It does not implement wGCM.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **GCM specification.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption mode specification for the GCM implementation.
- **Nonce reuse in deployed AES-GCM.** Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky, Philipp Jovanovic. Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS. USENIX Workshop on Offensive Technologies (WOOT), 2016. [IACR ePrint 2016/475](https://eprint.iacr.org/2016/475). An Internet-wide scan finds 184 HTTPS servers that repeat AES-GCM nonces, which fully breaks the authenticity of their connections, and a proof of concept injects content into such sessions: the study the page's opening cites, and the Level 2 forgery of Section B and the Challenge in a real protocol.
- **Key recovery for universal-hash MACs.** Helena Handschuh, Bart Preneel. Key-Recovery Attacks on Universal Hash Function Based MAC Algorithms. Advances in Cryptology – CRYPTO 2008, LNCS 5157, pp. 144–161, 2008. [doi:10.1007/978-3-540-85174-5_9](https://doi.org/10.1007/978-3-540-85174-5_9). Key-recovery attacks on message authentication codes built from universal hash functions, the family that GCM's GHASH belongs to: background for Section C2, where the lab recovers the GHASH key H and forges a tag, and for the Challenge, which asks for the same forgery.
- **Original SIV design paradigm.** Phillip Rogaway, Thomas Shrimpton. A Provable-Security Treatment of the Key-Wrap Problem. EUROCRYPT 2006, LNCS 4004, pp. 373–390, 2006. [doi:10.1007/11761679_23](https://doi.org/10.1007/11761679_23). The original SIV design paradigm is primary background for misuse-resistant authenticated encryption. AES-GCM-SIV is a distinct later construction; RFC 8452 separately defines the concrete mode demonstrated here.
- **Original GCM-SIV paper.** Shay Gueron, Yehuda Lindell. GCM-SIV: Full Nonce Misuse-Resistant Authenticated Encryption at Under One Cycle per Byte. Proceedings of the 22nd ACM SIGSAC Conference on Computer and Communications Security (CCS 2015), pp. 109–119, 2015. [doi:10.1145/2810103.2813613](https://doi.org/10.1145/2810103.2813613). Introduces GCM-SIV, which puts GCM's building blocks into the SIV paradigm so that encrypting the same message twice under one nonce only shows that it repeated, while different messages keep full security, with a security proof and AES-NI timings. RFC 8452's AES-GCM-SIV, the construction of Section D and of the Challenge's second exercise, builds on this design.
- **AES-GCM-SIV specification.** S. Gueron, A. Langley, Y. Lindell. AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption. RFC 8452, 2019. [doi:10.17487/RFC8452](https://doi.org/10.17487/RFC8452). The separate authenticated-encryption construction compared with GCM.
- **Security bound of AES-GCM-SIV.** Tetsu Iwata, Yannick Seurin. Reconsidering the Security Bound of AES-GCM-SIV. IACR Transactions on Symmetric Cryptology 2017(4), pp. 240–267, 2017. [doi:10.46586/tosc.v2017.i4.240-267](https://doi.org/10.46586/tosc.v2017.i4.240-267). Shows that an earlier security analysis of AES-GCM-SIV was incorrect and too optimistic, corrects the bound and re-assesses the guarantees for various parameters: background for Section E3, which calls AES-GCM-SIV's misuse resistance bounded and does not measure that bound.
- **AES block-cipher component.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated edition, NIST, 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Defines AES, the block cipher underlying the demonstrated GCM and GCM-SIV authenticated-encryption modes. Their nonce handling and authentication rules belong to the separate mode specifications.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [MAC Race](https://systemslibrarian.github.io/crypto-lab-mac-race/)
- [Ascon](https://systemslibrarian.github.io/crypto-lab-ascon/)
- [Padding Oracle](https://systemslibrarian.github.io/crypto-lab-padding-oracle/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
