/**
 * Challenge game: two messages sealed under one key and one reused nonce, then a forged ciphertext.
 *
 * Every game makes a new 256-bit key, a new 96-bit nonce and two new 16-byte messages, and seals
 * both messages under that same key and nonce with the lab's own code: `encryptGCMNoble` in the
 * first exercise, `encryptSIV` in the second. The student's program receives only what an
 * eavesdropper sees: the nonce, the two ciphertexts and the two tags. It returns a new 32-byte
 * ciphertext and a tag. The answer is judged by the receiver the lab itself uses: the real
 * AES-GCM decryption from @noble/ciphers (as in `runForbiddenAttack`), or the real AES-GCM-SIV
 * decryption from the same library. Nothing here re-implements GHASH, POLYVAL or AES.
 */

import { gcm, gcmsiv, unsafe } from '@noble/ciphers/aes.js';
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { encryptGCMNoble, encryptSIV, generateKey, generateNonce, randomBytes, toHex } from '../crypto.ts';

/** Which construction sealed the two messages, and so which receiver judges the answer. */
export type Receiver = 'gcm' | 'gcm-siv';

/** `oracle.info()` is free and returns the same values every time within one game. */
export const INFO_LIMIT = 8;
/** Each of the two messages is one 16-byte block, so each ciphertext is one block too. */
export const MESSAGE_BYTES = 16;
/** The forged ciphertext is two blocks: a length the sender never used. */
export const FORGED_BYTES = 32;
/** Both constructions use a 16-byte tag. */
export const TAG_BYTES = 16;

const NAMES: Readonly<Record<Receiver, string>> = { gcm: 'AES-GCM', 'gcm-siv': 'AES-GCM-SIV' };

/** One game's secret values and the public values made from them. */
export interface SealedPair {
  readonly receiver: Receiver;
  /** The 256-bit key. It never reaches the student's program. */
  readonly key: Uint8Array;
  /** One nonce, used for both messages on purpose. */
  readonly nonce: Uint8Array;
  /** The two messages. They never reach the student's program. */
  readonly plaintexts: readonly [Uint8Array, Uint8Array];
  readonly ciphertexts: readonly [Uint8Array, Uint8Array];
  readonly tags: readonly [Uint8Array, Uint8Array];
}

export interface SealOptions {
  /** Fixed values for tests. Real games always draw new ones. */
  readonly key?: Uint8Array;
  readonly nonce?: Uint8Array;
  readonly plaintexts?: readonly [Uint8Array, Uint8Array];
}

const same = (a: Uint8Array, b: Uint8Array): boolean => toHex(a) === toHex(b);

/** Two different random messages of one block each. */
function freshPlaintexts(): [Uint8Array, Uint8Array] {
  const first = randomBytes(MESSAGE_BYTES);
  let second = randomBytes(MESSAGE_BYTES);
  while (same(first, second)) second = randomBytes(MESSAGE_BYTES);
  return [first, second];
}

/** Seal two messages under one key and one nonce with the lab's own encryption. */
export function sealPair(receiver: Receiver, options: SealOptions = {}): SealedPair {
  const key = options.key ?? generateKey();
  const nonce = options.nonce ?? generateNonce();
  const plaintexts = options.plaintexts ?? freshPlaintexts();
  const seal = receiver === 'gcm' ? encryptGCMNoble : encryptSIV;
  const first = seal(key, nonce, plaintexts[0]);
  const second = seal(key, nonce, plaintexts[1]);
  return {
    receiver,
    key,
    nonce,
    plaintexts,
    ciphertexts: [first.ciphertext, second.ciphertext],
    tags: [first.tag, second.tag],
  };
}

/** GHASH's key H = AES_K(0¹²⁸), shown only after a game, the way crypto.ts computes it for display. */
export function ghashKey(key: Uint8Array): Uint8Array {
  const block = new Uint8Array(16);
  unsafe.encryptBlock(unsafe.expandKeyLE(key), block);
  return block;
}

/** The student's answer: a new ciphertext and the tag that should go with it. */
export interface Forgery {
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
}

export interface ForgeryEvaluation {
  /** The receiver checked the tag against the ciphertext, under the game's key and nonce, and accepted it. */
  readonly accepted: boolean;
  /** What the receiver decrypted, or null when it refused. */
  readonly opened: Uint8Array | null;
  readonly won: boolean;
}

/** Hand the answer to the real receiver of this exercise and state the win condition. */
export function evaluateForgery(answer: Forgery, pair: SealedPair): ForgeryEvaluation {
  const blob = new Uint8Array(answer.ciphertext.length + answer.tag.length);
  blob.set(answer.ciphertext, 0);
  blob.set(answer.tag, answer.ciphertext.length);
  const open = pair.receiver === 'gcm' ? gcm(pair.key, pair.nonce) : gcmsiv(pair.key, pair.nonce);
  let opened: Uint8Array | null = null;
  try {
    opened = open.decrypt(blob);
  } catch {
    // The receiver refused: the tag does not belong to this ciphertext under this key and nonce.
  }
  const accepted = opened !== null;
  return { accepted, opened, won: accepted };
}

/** Say what happened in plain words. */
export function explainForgery(
  result: ForgeryEvaluation,
  pair: SealedPair,
): { readonly title: string; readonly detail: string } {
  const name = NAMES[pair.receiver];
  if (result.won) {
    return {
      title: 'Forged ciphertext accepted',
      detail: `The ${name} receiver checked your tag, accepted your ${FORGED_BYTES}-byte ciphertext under the reused nonce and decrypted it to ${toHex(result.opened!)}. The sender never sent this ciphertext.`,
    };
  }
  if (pair.receiver === 'gcm') {
    return {
      title: 'The AES-GCM receiver refused this ciphertext',
      detail: `The tag does not match your ciphertext. In this game H was ${toHex(ghashKey(pair.key))}. If your H is different, check how you solved for H. If it is the same, check the mask and the GHASH of your new ciphertext.`,
    };
  }
  return {
    title: 'The AES-GCM-SIV receiver refused this ciphertext',
    detail: 'The tag does not match your ciphertext. AES-GCM-SIV encrypts its POLYVAL value with AES to make the tag, so the XOR of two tags cancels no shared mask, and the equation that gives H in AES-GCM does not hold here.',
  };
}

const SHAPE = `forge(oracle) must return two bytes values: the new ciphertext (${FORGED_BYTES} bytes), then its tag (${TAG_BYTES} bytes). End your function with: return ciphertext, tag`;

/** Read the answer strictly. Every refusal here ends the game as an error, never as a loss. */
export function readForgery(raw: unknown): Forgery {
  if (raw instanceof Uint8Array) {
    throw new Error(`forge(oracle) returned one bytes value. ${SHAPE}`);
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(SHAPE);
  }
  const keys = Reflect.ownKeys(raw);
  const prototype: unknown = Object.getPrototypeOf(raw);
  if ((prototype !== Object.prototype && prototype !== null) || keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')) {
    throw new Error(SHAPE);
  }
  const { message: ciphertext, tag } = raw as { message: unknown; tag: unknown };
  if (!(ciphertext instanceof Uint8Array)) throw new Error(`The ciphertext must be bytes. ${SHAPE}`);
  if (!(tag instanceof Uint8Array)) throw new Error(`The tag must be bytes. ${SHAPE}`);
  if (ciphertext.length !== FORGED_BYTES) {
    throw new Error(`Wrong length: the new ciphertext must be exactly ${FORGED_BYTES} bytes (two blocks), but it has ${ciphertext.length} bytes.`);
  }
  if (tag.length !== TAG_BYTES) {
    throw new Error(`Wrong length: the tag must be exactly ${TAG_BYTES} bytes, but it has ${tag.length} bytes.`);
  }
  return { ciphertext, tag };
}

/** What `oracle.info()` discloses: the public values only. */
export function publicValues(pair: SealedPair): WireValue {
  return {
    nonce: pair.nonce.slice(),
    ciphertext_1: pair.ciphertexts[0].slice(),
    tag_1: pair.tags[0].slice(),
    ciphertext_2: pair.ciphertexts[1].slice(),
    tag_2: pair.tags[1].slice(),
  };
}

/** One fresh game for the browser Challenge. */
export function createNonceReuseChallenge(receiver: Receiver, options: SealOptions = {}): StudentGame<Forgery> {
  const pair = sealPair(receiver, options);
  return createBudgetedGame<Forgery>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicValues(pair);
        },
      },
    },
    parseResult: readForgery,
    judge(answer: Forgery): KitJudgement {
      const result = evaluateForgery(answer, pair);
      return {
        won: result.won,
        ...explainForgery(result, pair),
        record: {
          exercise: receiver,
          receiver: NAMES[receiver],
          nonce: toHex(pair.nonce),
          forged_ciphertext: toHex(answer.ciphertext),
          forged_tag: toHex(answer.tag),
          receiver_decision: result.accepted ? 'accept' : 'refuse',
          opened_plaintext: result.opened ? toHex(result.opened) : null,
          ...(receiver === 'gcm' ? { ghash_key_h: toHex(ghashKey(pair.key)) } : {}),
        },
      };
    },
  });
}
