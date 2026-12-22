import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import gcmSolution from '../python/solutions/gcm.py?raw';
import gcmStarter from '../python/starters/gcm.py?raw';
import {
  FORGED_BYTES,
  INFO_LIMIT,
  MESSAGE_BYTES,
  TAG_BYTES,
  createNonceReuseChallenge,
  type Forgery,
} from './challenge/nonce-reuse-forgery.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return { message: new Uint8Array(32), tag: new Uint8Array(16) }; }';

const FORGERY_SUCCESS = `Success is the share of fresh games you won. A game counts as won when the receiver accepts your new ${FORGED_BYTES}-byte ciphertext and its tag under the key and the nonce of that game. The result is about this lab’s two messages, sealed with one nonce used twice on purpose. It does not say that AES or AES-GCM is broken when every nonce is used only once.`;

const INPUT_HINT = `Return two values, the ciphertext first: return ciphertext, tag. The ciphertext must be exactly ${FORGED_BYTES} bytes (two blocks), and the tag exactly ${TAG_BYTES} bytes.`;

const API_HINT = `def forge(oracle) -> tuple[bytes, bytes]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "nonce" (12 bytes), "ciphertext_1", "tag_1", "ciphertext_2" and "tag_2" (${MESSAGE_BYTES} bytes each). Return the new ${FORGED_BYTES}-byte ciphertext, then its ${TAG_BYTES}-byte tag.`;

const BUDGET = `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game.`;

const GCM_SPEC = { href: 'https://doi.org/10.6028/NIST.SP.800-38D', label: 'NIST SP 800-38D: the AES-GCM specification, with GHASH and the tag' };
const SIV_SPEC = { href: 'https://doi.org/10.17487/RFC8452', label: 'RFC 8452, sections 4 and 5: how AES-GCM-SIV makes and checks its tag' };

export const nonceReuseGcm: StudentExercise<Forgery> = {
  id: 'nonce-reuse-gcm',
  label: 'Forge an AES-GCM ciphertext after nonce reuse',
  description: `Two messages were sealed with AES-GCM under the same key and the same nonce. Each message is one block of ${MESSAGE_BYTES} bytes.`,
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'ciphertext-forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'AES-GCM with a 256-bit key, a 96-bit nonce and no associated data, run by this lab’s own code. The tag is GHASH(H, ciphertext) XOR a mask. GHASH’s key is H = AES(key, 16 zero bytes). The mask is AES(key, the nonce followed by the four bytes 00 00 00 01), so it depends only on the key and the nonce. GHASH works in a field of 2¹²⁸ numbers, where adding is XOR.',
    game:
      `You receive the nonce, both ciphertexts and both tags, and nothing else. Return a new ciphertext of exactly ${FORGED_BYTES} bytes and the tag that the receiver will accept for it. The sender only sent ${MESSAGE_BYTES}-byte ciphertexts.`,
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often two tags made with one nonce are enough to forge a third: never, sometimes or always.',
    notes: [
      'The starter already has the field: gf_mul multiplies two numbers, gf_pow raises a number to a power, and ghash computes GHASH. In this field, gf_pow(x, 2**128 - 2) is 1 / x when x is not 0, and gf_pow(x, 2**127) is the square root of x.',
    ],
    links: [GCM_SPEC, { href: 'https://doi.org/10.17487/RFC8452', label: 'RFC 8452, Appendix A: a GHASH example, used as the starter’s test value' }],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: gcmStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: gcmSolution,
    title: 'Cancel the mask, solve for H, then tag any ciphertext',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Both tags carry the same mask, because the key and the nonce are the same. The XOR of the two tags cancels the mask. For two one-block messages of the same length it leaves t₁ ⊕ t₂ = (c₁ ⊕ c₂)·H². Dividing by c₁ ⊕ c₂ gives H², and its one square root gives H. The mask is then t₁ ⊕ GHASH(H, c₁), so every new ciphertext gets the tag that the receiver computes. With a new nonce for each message the two masks differ, and nothing cancels.',
  },
  createGame: () => createNonceReuseChallenge('gcm'),
};

export const nonceReuseGcmSiv: StudentExercise<Forgery> = {
  id: 'nonce-reuse-gcm-siv',
  label: 'Run the same attack against AES-GCM-SIV',
  description: `The same mistake with AES-GCM-SIV: two messages of ${MESSAGE_BYTES} bytes, sealed under one key and one reused nonce.`,
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'ciphertext-forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction:
      'AES-GCM-SIV (RFC 8452) with a 256-bit key and no associated data, run by this lab’s own code. From the key and the nonce it makes a new POLYVAL key and a new AES key. The tag is AES of a POLYVAL value of the plaintext and the nonce. The tag, with one bit set, is also the first counter block of the encryption.',
    game:
      'You receive the same kind of public values as in the first exercise. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will win here.',
    links: [SIV_SPEC, { href: 'https://doi.org/10.17487/RFC8452', label: 'RFC 8452, section 9: what a repeated nonce costs in AES-GCM-SIV' }],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: gcmStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: gcmSolution,
    title: 'The same program, against AES-GCM-SIV',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Here each tag is an AES encryption of a POLYVAL value, so the XOR of two tags cancels no shared mask. The program still solves its equation and gets a number, but that number is not a key that the receiver uses, so the receiver refuses the tag. The nonce was reused in both exercises. Only the construction changed.',
  },
  createGame: () => createNonceReuseChallenge('gcm-siv'),
};

/** The shared quick reference describes other return shapes. This lab's forge returns a ciphertext and a tag. */
const RETURN_SHAPE = 'Return shape in this lab: <code>forge</code> returns two values, the new ciphertext first and then its tag: <code>return ciphertext, tag</code>. Both are bytes.';

export function mountNonceGuardChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [nonceReuseGcm, nonceReuseGcmSiv],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Forge a ciphertext that the AES-GCM receiver accepts, using only two messages sealed with one reused nonce.',
    intro:
      'In Section B, Level 2 recovered the GHASH key H and forged a tag for you. Here you write that attack yourself in Python and measure how often it works. Your program sees only what an eavesdropper sees: one nonce, two ciphertexts and their two tags. In the second exercise the same mistake is made with AES-GCM-SIV, and the same program should fail.',
    rules:
      `Every game makes a new 256-bit key, a new nonce and two new ${MESSAGE_BYTES}-byte messages, and seals both messages under that key with the same nonce. You win a game when the receiver accepts your new ${FORGED_BYTES}-byte ciphertext and its ${TAG_BYTES}-byte tag under that key and nonce. The receiver is the real AES-GCM or AES-GCM-SIV decryption that this lab uses. An exception, a wrong return type, a wrong length or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key, nonce and messages. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the receiver decided. The key, H and the two messages are never shown to your program. After a lost AES-GCM game, the result shows the real H of that game, so that you can compare it with yours.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect each exercise to be won.',
        'Run the starter without changing it. Explain why the receiver refuses 32 zero bytes with the first tag.',
        'Write the XOR of the two tags as an equation and say which part cancels. Then write the forgery and compare your measured success with your prediction.',
        'Switch to AES-GCM-SIV and run the same program. Explain why the receiver refuses its tag there.',
        'Name the value that both AES-GCM tags share when the nonce repeats, and say what AES-GCM-SIV does differently.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and two sentences that answer the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'nonce-guard-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'nonce-guard-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes:')) item.innerHTML = RETURN_SHAPE;
      }
    },
  });
}
