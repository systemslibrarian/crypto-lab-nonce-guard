import { describe, expect, it } from 'vitest';
import lesson from '../index.html?raw';

describe('the distributed random-nonce example', () => {
  it('counts both servers against one key and bounds any collision', () => {
    const calls = 2n * (2n ** 31n);
    const pairs = calls * (calls - 1n) / 2n;
    const possibleNonces = 2n ** 96n;
    expect(calls).toBe(2n ** 32n);
    // Union bound: each pair has probability 1 / 2^96 of matching.
    expect(pairs * (2n ** 33n)).toBeLessThan(possibleNonces);
    expect(lesson).toContain('Two servers making 2³¹ encryptions each');
    expect(lesson).toContain('below 2⁻³³');
  });
});
