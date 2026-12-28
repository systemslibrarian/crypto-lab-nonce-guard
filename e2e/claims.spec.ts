import { expect, test, type Page } from '@playwright/test';

/**
 * Read the `.hex-output` block that follows a given `.output-label`, so a test
 * can compare two computed values the page prints rather than trusting a badge.
 */
async function valueUnderLabel(page: Page, label: string): Promise<string> {
  return page.evaluate((needle) => {
    const labels = Array.from(document.querySelectorAll('.output-label'));
    const hit = labels.find((el) => (el.textContent ?? '').includes(needle));
    let next = hit?.nextElementSibling ?? null;
    while (next && !next.classList.contains('hex-output')) {
      if (next.classList.contains('output-label')) return '';
      next = next.nextElementSibling;
    }
    return next ? (next.textContent ?? '').trim() : '';
  }, label);
}

async function runAttack(page: Page, m1: string, m2: string): Promise<void> {
  await page.locator('#msg1').fill(m1);
  await page.locator('#msg2').fill(m2);
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-attack').click();
}

test('attack output accurately distinguishes XOR bytes from decoded plaintext', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-attack').click();

  const output = page.locator('#gcm-attack-output');
  await expect(output).toContainText('Recovered P₁ ⊕ P₂');
  await expect(output).toContainText('ASCII PREVIEW OF XOR BYTES (NOT DECODED PLAINTEXT)');
  await expect(output).toContainText('It is not either plaintext');
  await expect(output).not.toContainText('DECODED (PRINTABLE)');
});

test('Level 1 turns the XOR into a recovered Message 2 and checks it byte-for-byte', async ({
  page,
}) => {
  await page.goto('.');
  const m2 = 'Wire nine thousand to Mallory';
  await runAttack(page, 'Transfer one thousand to Alice', m2);

  const output = page.locator('#gcm-attack-output');
  await expect(output).toContainText('APPLYING THAT EXTRA INFORMATION');
  // The recovered text is computed as (C₁ ⊕ C₂) ⊕ P₁ — it must be the real M2.
  expect(await valueUnderLabel(page, 'APPLYING THAT EXTRA INFORMATION')).toBe(m2);
  await expect(output).toContainText('MESSAGE 2 RECOVERED IN FULL');

  // Failure path of the same badge: a crib shorter than Message 2 can only
  // recover the prefix the keystream covers, and the page must say so.
  await runAttack(page, 'short crib', 'a much longer second message than the crib');
  await expect(output).toContainText('MESSAGE 2 PARTIALLY RECOVERED');
  await expect(output).not.toContainText('MESSAGE 2 RECOVERED IN FULL');
  expect(await valueUnderLabel(page, 'APPLYING THAT EXTRA INFORMATION')).toBe('a much lon');
});

test('Level 2 recovers the real GHASH key from the learner-supplied messages', async ({ page }) => {
  await page.goto('.');
  // Deliberately unequal lengths and multiple blocks: outside the closed-form
  // single-block case, so this can only pass if the polynomial is really solved.
  await runAttack(
    page,
    'learner-selected first message that spans more than one AES block',
    'a second learner message of a different length entirely',
  );

  const output = page.locator('#gcm-attack-output');
  await expect(
    output.getByRole('heading', {
      name: 'Level 2 — Key recovery and forgery from your two messages',
    }),
  ).toBeVisible();
  await expect(output).toContainText('Computed from your Message 1 and Message 2');
  await expect(output).not.toContainText('Not derived from your Message 1 or Message 2');
  await expect(output).not.toContainText('two fixed 16-byte probes');

  // The equation that was solved must be the multi-block one, not H².
  await expect(output).toContainText('KEY EQUATION SOLVED');
  await expect(output).toContainText('Degree');

  // Recovery is exact: the value derived from ciphertexts and tags alone must
  // equal the independently computed E_K(0¹²⁸).
  const recovered = await valueUnderLabel(page, 'Recovered H (from ciphertexts + tags only)');
  const truth = await valueUnderLabel(page, 'True H = AES-256(key, 0¹²⁸) (ground truth)');
  expect(recovered).toHaveLength(32);
  expect(recovered).toBe(truth);

  await expect(output).toContainText('H RECOVERED EXACTLY');
  await expect(output).toContainText('FORGERY ACCEPTED');
  await expect(output).toContainText('INTEGRITY BROKEN');
  // The forged blob really opens under the receiver's key.
  await expect(output).toContainText('WHAT THE RECEIVER DECRYPTS FROM THE FORGED BLOB');
  expect(
    await valueUnderLabel(page, 'WHAT THE RECEIVER DECRYPTS FROM THE FORGED BLOB'),
  ).toContain('PWNED');
});

test('Level 2 declines honestly when two identical messages carry no information', async ({
  page,
}) => {
  await page.goto('.');
  await runAttack(page, 'identical text', 'identical text');

  const output = page.locator('#gcm-attack-output');
  const status = page.locator('#demo-status');
  await expect(output).toContainText('NO KEY RECOVERED — the two ciphertexts are identical');
  await expect(output).toContainText('0 = 0');
  await expect(output).not.toContainText('H RECOVERED EXACTLY');
  await expect(output).not.toContainText('FORGERY ACCEPTED');
  await expect(output).not.toContainText('INTEGRITY BROKEN');
  await expect(status).toContainText('Level 2 recovered nothing');
  await expect(status).not.toContainText('recovered exactly');
});

test('Level 2 declines, rather than faking, past its stated root-search budget', async ({
  page,
}) => {
  await page.goto('.');
  const long = 'A'.repeat(600);
  await runAttack(page, long, `${long}B`);

  const output = page.locator('#gcm-attack-output');
  const status = page.locator('#demo-status');
  await expect(output).toContainText('NOT RUN — a message is longer than 512 bytes');
  await expect(output).toContainText('not a limit of Joux');
  await expect(output).not.toContainText('H RECOVERED EXACTLY');
  await expect(output).not.toContainText('INTEGRITY BROKEN');
  await expect(status).toContainText('declined to run');

  // And it recovers: shortening a message brings the break straight back.
  await runAttack(page, 'back under the cap', 'a different short message');
  await expect(output).toContainText('H RECOVERED EXACTLY');
  await expect(output).toContainText('INTEGRITY BROKEN');
});

test('the stored-data scenario claims no more about Tink or RFC 8452 than they do', async ({ page }) => {
  await page.goto('.');

  // Tink's AEAD documentation presents AES-GCM-SIV as a supported key type
  // "resistant to accidental nonce misuse" and recommends AES128_GCM for most
  // uses; neither that page nor RFC 8452 defines it as a key-wrapping mode.
  const scenario = page.locator('.scenario', { hasText: 'Stored data with fallible nonce coordination' });
  await expect(scenario).toContainText('offers AES-GCM-SIV as a supported AEAD key type');
  await expect(scenario).toContainText('recommends AES128_GCM for most uses');
  await expect(scenario).not.toContainText('uses it for key wrapping');
  await expect(scenario).not.toContainText('designed for this');
  await expect(scenario).toContainText('not a claim that RFC 8452 defines a dedicated key-wrapping mode');
});

test('the screen-reader announcement claims the integrity break only when the badges do', async ({
  page,
}) => {
  await page.goto('.');
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-attack').click();

  const output = page.locator('#gcm-attack-output');
  const status = page.locator('#demo-status');
  await expect(status).not.toBeEmpty();

  // The visible badges are computed from the run; the announcement must report
  // that same outcome rather than a fixed success story.
  const brokeIntegrity = await output.getByText('INTEGRITY BROKEN').count();
  if (brokeIntegrity > 0) {
    await expect(output).toContainText('H RECOVERED EXACTLY');
    await expect(output).toContainText('FORGERY ACCEPTED');
    await expect(status).toContainText('recovered exactly');
    await expect(status).toContainText('forged tag was accepted');
  } else {
    await expect(status).not.toContainText('H was recovered exactly');
  }

  // Unique nonces must never announce any break at all.
  // The checkbox itself is visually hidden behind the styled switch, so drive
  // it through its visible label the way a pointer or keyboard user would.
  await page.locator('#nonce-toggle-label').click();
  await expect(page.locator('#same-nonce')).not.toBeChecked();
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-attack').click();
  await expect(status).toContainText('nonce-reuse attacks on this page do not apply');
  await expect(status).not.toContainText('recovered exactly');
});

test('the SIV exhibit preserves RFC 8452 zero-length plaintexts', async ({ page }) => {
  await page.goto('.');
  await page.locator('#siv-input').fill('');

  const messageA = page.locator('#siv-tag-output');
  await expect(messageA.locator('.hex-output').nth(0)).toHaveText('(empty — 0 bytes)');
  await expect(messageA.locator('.hex-output').nth(3)).toHaveText('(empty — 0 bytes)');
  await expect(messageA.locator('.hex-output').nth(1)).toHaveText(/^[0-9a-f]{32}$/);

  await page.locator('#siv-mode-diff').click();
  const messageB = page.locator('#siv-compare-output');
  await expect(messageB.locator('.hex-output').nth(0)).toHaveText('21');
});

test('the SIV text control makes no false one-byte claim and supports radio keys', async ({ page }) => {
  await page.goto('.');
  const same = page.locator('#siv-mode-same');
  const diff = page.locator('#siv-mode-diff');

  await expect(diff).toHaveText('Change the message');
  await expect(page.locator('#section-d')).not.toContainText('Change one byte');
  await same.focus();
  await page.keyboard.press('ArrowRight');
  await expect(diff).toBeFocused();
  await expect(diff).toHaveAttribute('aria-checked', 'true');
  await expect(diff).toHaveAttribute('tabindex', '0');
  await expect(same).toHaveAttribute('tabindex', '-1');
  await page.keyboard.press('ArrowDown');
  await expect(same).toBeFocused();
  await expect(same).toHaveAttribute('aria-checked', 'true');
});

test('editing an input retires stale encryption and attack evidence', async ({ page }) => {
  await page.goto('.');
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-attack').click();
  await expect(page.locator('#gcm-attack-output')).toContainText('Recovered P₁ ⊕ P₂');

  await page.locator('#msg2').fill('new message after the run');
  await expect(page.locator('#btn-attack')).toBeDisabled();
  await expect(page.locator('#btn-attack')).toHaveAttribute('aria-disabled', 'true');
  await expect(page.locator('#gcm-output')).toContainText('Inputs changed — encrypt again');
  await expect(page.locator('#siv-output')).toContainText('Inputs changed — encrypt again');
  await expect(page.locator('#gcm-output')).not.toContainText('Recovered P₁ ⊕ P₂');
  await expect(page.locator('#demo-status')).toContainText('Previous encryption and attack evidence was cleared');
});

test('lesson text scopes nonce lengths, plaintext recovery, and per-scheme nonce draws', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('#section-a')).toContainText('NIST SP 800-38D recommends 96-bit IVs but permits other supported lengths');
  await expect(page.locator('#section-a')).toContainText('bounded misuse resistance');
  await expect(page.locator('#section-b > .section-lead')).toContainText('Each construction generates its own nonce pair');
  await expect(page.locator('#section-c > .section-lead')).toContainText('known or guessed content');
  await expect(page.locator('.cl-hero-why-text')).toContainText('breaking authenticity and enabling content injection');
  await expect(page.locator('.cl-hero-why-text')).not.toContainText('handing attackers full plaintext recovery');
  await expect(page.getByRole('navigation', { name: 'Related demos' })).toHaveCount(1);
});

test('the page declares an icon that the site really serves', async ({ page }) => {
  await page.goto('.');
  const href = await page.locator('link[rel="icon"]').getAttribute('href');
  expect(href).toBeTruthy();
  const response = await page.request.get(new URL(href!, page.url()).href);
  expect(response.status()).toBe(200);
  expect(response.headers()['content-type']).toContain('image/svg+xml');
});

test('the safe branch renders two actually distinct nonces for each construction', async ({ page }) => {
  await page.goto('.');
  await page.locator('#nonce-toggle-label').click();
  await expect(page.locator('#same-nonce')).not.toBeChecked();
  await page.locator('#btn-encrypt').click();

  for (const panel of ['#gcm-output', '#siv-output']) {
    const nonces = page.locator(`${panel} > .hex-output`);
    const nonce1 = await nonces.nth(0).textContent();
    const nonce2 = await nonces.nth(1).textContent();
    expect(nonce1).toMatch(/^[0-9a-f]{24}$/);
    expect(nonce2).toMatch(/^[0-9a-f]{24}$/);
    expect(nonce2).not.toBe(nonce1);
  }
});
