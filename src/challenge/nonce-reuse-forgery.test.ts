import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { encryptGCMNoble, encryptSIV, toHex } from '../crypto.ts';
import { forgeTag, ghashH, recoverGhashKey } from '../forbidden.ts';
import { bytesToField, fieldToBytes, gmul } from '../gf128.ts';
import fixtureText from '../../python/fixtures/nonce-reuse-forgery.json?raw';
import {
  FORGED_BYTES,
  INFO_LIMIT,
  MESSAGE_BYTES,
  TAG_BYTES,
  createNonceReuseChallenge,
  evaluateForgery,
  explainForgery,
  ghashKey,
  readForgery,
  sealPair,
  type Forgery,
  type Receiver,
  type SealOptions,
} from './nonce-reuse-forgery.ts';

/** Values made with the cryptography package (OpenSSL) and published rows of RFC 8452. */
const fixture = JSON.parse(fixtureText) as {
  rfc8452_appendix_a_ghash: Record<'h' | 'x1' | 'x2' | 'ghash', string>;
  rfc8452_c2_no_aad: { plaintext: string; key: string; nonce: string; result: string }[];
  key: string;
  nonce: string;
  plaintext_1: string;
  plaintext_2: string;
  gcm: Record<'ciphertext_1' | 'tag_1' | 'ciphertext_2' | 'tag_2' | 'h' | 'h_squared' | 'mask' | 'c1_times_h'
    | 'forged_ciphertext' | 'forged_tag' | 'forged_plaintext' | 'control_tag', string>;
  gcm_siv: Record<'ciphertext_1' | 'tag_1' | 'ciphertext_2' | 'tag_2' | 'gcm_steps_ciphertext' | 'gcm_steps_tag', string>;
};

const bytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const FIXED: SealOptions = {
  key: bytes(fixture.key),
  nonce: bytes(fixture.nonce),
  plaintexts: [bytes(fixture.plaintext_1), bytes(fixture.plaintext_2)],
};
const RECEIVERS: readonly Receiver[] = ['gcm', 'gcm-siv'];

type Info = Record<'nonce' | 'ciphertext_1' | 'tag_1' | 'ciphertext_2' | 'tag_2', Uint8Array>;
const info = async (game: StudentGame<Forgery>): Promise<Info> => await game.oracles.info(null) as unknown as Info;

/** The page's runner hands a returned (ciphertext, tag) pair over as { message, tag }. */
const asSent = (ciphertext: Uint8Array, tag: Uint8Array): unknown => ({ message: ciphertext, tag });

/**
 * The worked attack, written with the lab's own Level 2 code: recover H and the mask from the two
 * pairs, then make the tag of the two ciphertexts joined. With `squareRoot: false` it is the control:
 * it uses H² where H belongs.
 */
function attack(given: Info, squareRoot = true): { ciphertext: Uint8Array; tag: Uint8Array } {
  const recovered = recoverGhashKey(given.ciphertext_1, given.tag_1, given.ciphertext_2, given.tag_2);
  const ciphertext = new Uint8Array([...given.ciphertext_1, ...given.ciphertext_2]);
  if (squareRoot) return { ciphertext, tag: forgeTag(recovered, ciphertext) };
  const h = bytesToField(recovered.H);
  const wrongH = gmul(h, h);
  const wrongMask = fieldToBytes(bytesToField(given.tag_1) ^ ghashH(wrongH, given.ciphertext_1));
  return { ciphertext, tag: forgeTag({ H: fieldToBytes(wrongH), mask: wrongMask }, ciphertext) };
}

async function play(receiver: Receiver, squareRoot = true, options: SealOptions = {}) {
  const game = createNonceReuseChallenge(receiver, options);
  const forged = attack(await info(game), squareRoot);
  return game.finish(game.parseResult(asSent(forged.ciphertext, forged.tag)));
}

describe('Nonce reuse forgery Challenge', () => {
  it('pins the free info calls, the lengths and exactly the public values info() discloses', async () => {
    expect([INFO_LIMIT, MESSAGE_BYTES, FORGED_BYTES, TAG_BYTES]).toEqual([8, 16, 32, 16]);
    const gcm = await info(createNonceReuseChallenge('gcm', FIXED));
    expect(Object.fromEntries(Object.entries(gcm).map(([name, value]) => [name, toHex(value)]))).toEqual({
      nonce: fixture.nonce,
      ciphertext_1: fixture.gcm.ciphertext_1,
      tag_1: fixture.gcm.tag_1,
      ciphertext_2: fixture.gcm.ciphertext_2,
      tag_2: fixture.gcm.tag_2,
    });
    const siv = await info(createNonceReuseChallenge('gcm-siv', FIXED));
    expect(Object.fromEntries(Object.entries(siv).map(([name, value]) => [name, toHex(value)]))).toEqual({
      nonce: fixture.nonce,
      ciphertext_1: fixture.gcm_siv.ciphertext_1,
      tag_1: fixture.gcm_siv.tag_1,
      ciphertext_2: fixture.gcm_siv.ciphertext_2,
      tag_2: fixture.gcm_siv.tag_2,
    });
    // Nothing secret travels: not the key, not H, not a plaintext.
    const shown = JSON.stringify([gcm, siv].map((values) => Object.values(values).map((value) => toHex(value))));
    for (const secret of [fixture.key.slice(0, 32), fixture.gcm.h, fixture.plaintext_1, fixture.plaintext_2]) {
      expect(shown).not.toContain(secret);
    }
    // Every call within one game gives the same values.
    const game = createNonceReuseChallenge('gcm');
    expect(await info(game)).toEqual(await info(game));
  });

  it('reproduces the OpenSSL and RFC 8452 values, and judges the fixture as they require', () => {
    const gcm = sealPair('gcm', FIXED);
    expect([...gcm.ciphertexts, ...gcm.tags].map((value) => toHex(value))).toEqual([
      fixture.gcm.ciphertext_1, fixture.gcm.ciphertext_2, fixture.gcm.tag_1, fixture.gcm.tag_2,
    ]);
    expect(toHex(ghashKey(bytes(fixture.key)))).toBe(fixture.gcm.h);
    const siv = sealPair('gcm-siv', FIXED);
    expect([...siv.ciphertexts, ...siv.tags].map((value) => toHex(value))).toEqual([
      fixture.gcm_siv.ciphertext_1, fixture.gcm_siv.ciphertext_2, fixture.gcm_siv.tag_1, fixture.gcm_siv.tag_2,
    ]);
    // RFC 8452, Appendix C.2: the lab's AES-GCM-SIV encryption gives the published results.
    for (const row of fixture.rfc8452_c2_no_aad) {
      const sealed = encryptSIV(bytes(row.key), bytes(row.nonce), bytes(row.plaintext));
      expect(toHex(sealed.ciphertext) + toHex(sealed.tag)).toBe(row.result);
    }
    // RFC 8452, Appendix A: the starter's test value holds in the lab's field code too.
    const a = fixture.rfc8452_appendix_a_ghash;
    const h = bytesToField(bytes(a.h));
    expect(toHex(fieldToBytes(gmul(gmul(bytesToField(bytes(a.x1)), h) ^ bytesToField(bytes(a.x2)), h)))).toBe(a.ghash);

    const forged = { ciphertext: bytes(fixture.gcm.forged_ciphertext), tag: bytes(fixture.gcm.forged_tag) };
    const won = evaluateForgery(forged, gcm);
    expect(won.won).toBe(true);
    expect(toHex(won.opened!)).toBe(fixture.gcm.forged_plaintext);
    expect(evaluateForgery({ ...forged, tag: bytes(fixture.gcm.control_tag) }, gcm)).toEqual({ accepted: false, opened: null, won: false });
    // The same answer means nothing to AES-GCM-SIV, and neither do the GCM steps applied to its pairs.
    expect(evaluateForgery(forged, siv).won).toBe(false);
    const steps = { ciphertext: bytes(fixture.gcm_siv.gcm_steps_ciphertext), tag: bytes(fixture.gcm_siv.gcm_steps_tag) };
    expect(evaluateForgery(steps, siv).won).toBe(false);
  });

  it('is won by the worked attack against AES-GCM, and never by the control or against AES-GCM-SIV', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      expect(await play('gcm')).toMatchObject({ won: true, title: 'Forged ciphertext accepted' });
      expect(await play('gcm', false)).toMatchObject({ won: false, title: 'The AES-GCM receiver refused this ciphertext' });
      expect(await play('gcm-siv')).toMatchObject({ won: false, title: 'The AES-GCM-SIV receiver refused this ciphertext' });
    }
    // The starter's answer: 32 zero bytes with the first tag.
    const game = createNonceReuseChallenge('gcm');
    const given = await info(game);
    expect(await game.finish(game.parseResult(asSent(new Uint8Array(32), given.tag_1)))).toMatchObject({ won: false });
  });

  it('makes a new key, nonce and two new messages for every game, and seals both under one nonce', async () => {
    for (const receiver of RECEIVERS) {
      const [first, second] = [sealPair(receiver), sealPair(receiver)];
      expect(toHex(first.key)).not.toBe(toHex(second.key));
      expect(toHex(first.nonce)).not.toBe(toHex(second.nonce));
      for (const index of [0, 1]) expect(toHex(first.plaintexts[index]!)).not.toBe(toHex(second.plaintexts[index]!));
      for (const pair of [first, second]) {
        expect(pair.plaintexts.map((value) => value.length)).toEqual([MESSAGE_BYTES, MESSAGE_BYTES]);
        expect(toHex(pair.plaintexts[0])).not.toBe(toHex(pair.plaintexts[1]));
        // Each value really is the lab's encryption of that message under the one shared nonce.
        const seal = receiver === 'gcm' ? encryptGCMNoble : encryptSIV;
        for (const index of [0, 1] as const) {
          const again = seal(pair.key, pair.nonce, pair.plaintexts[index]);
          expect(toHex(again.ciphertext) + toHex(again.tag)).toBe(toHex(pair.ciphertexts[index]) + toHex(pair.tags[index]));
        }
      }
    }
    // An answer that won one game is refused in the next one.
    const first = createNonceReuseChallenge('gcm');
    const forged = attack(await info(first));
    expect((await first.finish(first.parseResult(asSent(forged.ciphertext, forged.tag)))).won).toBe(true);
    const next = createNonceReuseChallenge('gcm');
    expect((await next.finish(next.parseResult(asSent(forged.ciphertext, forged.tag)))).won).toBe(false);
  });

  it('is won exactly when the receiver of the exercise accepts the ciphertext and tag', () => {
    const gcm = sealPair('gcm', FIXED);
    const siv = sealPair('gcm-siv', FIXED);
    const ciphertext = bytes(fixture.gcm.forged_ciphertext);
    const tag = bytes(fixture.gcm.forged_tag);
    const flip = (value: Uint8Array, index: number): Uint8Array => value.map((byte, at) => (at === index ? byte ^ 1 : byte));
    expect(evaluateForgery({ ciphertext, tag }, gcm)).toMatchObject({ accepted: true, won: true });
    expect(evaluateForgery({ ciphertext: flip(ciphertext, 31), tag }, gcm)).toMatchObject({ accepted: false, won: false });
    expect(evaluateForgery({ ciphertext, tag: flip(tag, 0) }, gcm)).toMatchObject({ accepted: false, won: false });
    // A genuine 32-byte AES-GCM-SIV encryption under the game's key and nonce is accepted by its receiver.
    const genuine = encryptSIV(bytes(fixture.key), bytes(fixture.nonce), new Uint8Array(32).fill(7));
    expect(evaluateForgery(genuine, siv)).toMatchObject({ accepted: true, won: true });
    expect(evaluateForgery(genuine, gcm)).toMatchObject({ accepted: false, won: false });
    expect(evaluateForgery({ ciphertext, tag }, siv)).toMatchObject({ accepted: false, won: false });
  });

  it('says what happened in plain words', () => {
    const gcm = sealPair('gcm', FIXED);
    const siv = sealPair('gcm-siv', FIXED);
    const explain = (answer: Forgery, pair = gcm): string => {
      const { title, detail } = explainForgery(evaluateForgery(answer, pair), pair);
      return `${title}: ${detail}`;
    };
    const forged = { ciphertext: bytes(fixture.gcm.forged_ciphertext), tag: bytes(fixture.gcm.forged_tag) };
    expect(explain(forged)).toBe(`Forged ciphertext accepted: The AES-GCM receiver checked your tag, accepted your 32-byte ciphertext under the reused nonce and decrypted it to ${fixture.gcm.forged_plaintext}. The sender never sent this ciphertext.`);
    expect(explain({ ...forged, tag: bytes(fixture.gcm.control_tag) })).toBe(`The AES-GCM receiver refused this ciphertext: The tag does not match your ciphertext. In this game H was ${fixture.gcm.h}. If your H is different, check how you solved for H. If it is the same, check the mask and the GHASH of your new ciphertext.`);
    expect(explain(forged, siv)).toBe('The AES-GCM-SIV receiver refused this ciphertext: The tag does not match your ciphertext. AES-GCM-SIV encrypts its POLYVAL value with AES to make the tag, so the XOR of two tags cancels no shared mask, and the equation that gives H in AES-GCM does not hold here.');
    const genuine = encryptSIV(bytes(fixture.key), bytes(fixture.nonce), new Uint8Array(32));
    expect(explain(genuine, siv)).toContain('The AES-GCM-SIV receiver checked your tag, accepted your 32-byte ciphertext');
  });

  it('stops the game on a wrong return type, a wrong length, an argument to info() or too many calls', async () => {
    const ciphertext = new Uint8Array(FORGED_BYTES);
    const tag = new Uint8Array(TAG_BYTES);
    expect(readForgery(asSent(ciphertext, tag))).toEqual({ ciphertext, tag });
    expect(() => readForgery(ciphertext)).toThrow(/returned one bytes value.*return ciphertext, tag/);
    // A wrong shape gets the shape message itself, not a later message about one of the two values.
    for (const wrong of [null, undefined, 7, 'text', [ciphertext, tag], { ciphertext, tag }, { message: ciphertext, other: tag },
      { message: ciphertext, tag, extra: tag }, { message: ciphertext }]) {
      expect(() => readForgery(wrong)).toThrow(/^forge\(oracle\) must return two bytes values/);
    }
    expect(() => readForgery({ message: 'x'.repeat(FORGED_BYTES), tag })).toThrow(/The ciphertext must be bytes/);
    expect(() => readForgery({ message: [...ciphertext], tag })).toThrow(/The ciphertext must be bytes/);
    expect(() => readForgery({ message: ciphertext, tag: 'x'.repeat(TAG_BYTES) })).toThrow(/The tag must be bytes/);
    for (const length of [0, 16, 31, 33, 64]) {
      expect(() => readForgery(asSent(new Uint8Array(length), tag))).toThrow(new RegExp(`exactly 32 bytes \\(two blocks\\), but it has ${length} bytes`));
    }
    for (const length of [0, 15, 17]) {
      expect(() => readForgery(asSent(ciphertext, new Uint8Array(length)))).toThrow(new RegExp(`tag must be exactly 16 bytes, but it has ${length} bytes`));
    }

    const game = createNonceReuseChallenge('gcm');
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);
    const busy = createNonceReuseChallenge('gcm');
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records the receiver decision with the result', async () => {
    const game = createNonceReuseChallenge('gcm', FIXED);
    const outcome = await game.finish(game.parseResult(asSent(bytes(fixture.gcm.forged_ciphertext), bytes(fixture.gcm.forged_tag))));
    expect(outcome.record).toEqual({
      exercise: 'gcm',
      receiver: 'AES-GCM',
      nonce: fixture.nonce,
      forged_ciphertext: fixture.gcm.forged_ciphertext,
      forged_tag: fixture.gcm.forged_tag,
      receiver_decision: 'accept',
      opened_plaintext: fixture.gcm.forged_plaintext,
      ghash_key_h: fixture.gcm.h,
    });
    const siv = createNonceReuseChallenge('gcm-siv', FIXED);
    const refused = await siv.finish(siv.parseResult(asSent(bytes(fixture.gcm.forged_ciphertext), bytes(fixture.gcm.forged_tag))));
    expect(refused.record).toEqual({
      exercise: 'gcm-siv',
      receiver: 'AES-GCM-SIV',
      nonce: fixture.nonce,
      forged_ciphertext: fixture.gcm.forged_ciphertext,
      forged_tag: fixture.gcm.forged_tag,
      receiver_decision: 'refuse',
      opened_plaintext: null,
    });
  });
});
