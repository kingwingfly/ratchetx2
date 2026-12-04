import { expect, test, type Page } from '@playwright/test';
import {
  TEST_PASSPHRASE,
  createVault,
  ensureSignedIn,
  establishChat,
  lockVault,
  openSettings,
  readIdentityInfo,
  sendTextMessage,
  triggerSync,
  unlockVault,
} from './helpers.ts';

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Call `POST /handshake.v3.HandshakeService/GetManifestV3` directly against the local Worker DO
 * and decode `(certSeq, revokedBeforeSeq)` from the protobuf response.
 */
async function fetchRelayManifestMeta(
  page: Page,
  accountIdHex: string,
): Promise<{ certSeq: number; revokedBeforeSeq: number }> {
  return page.evaluate(async (hexId) => {
    const accountId = new Uint8Array(hexId.length / 2);
    for (let i = 0; i < accountId.length; i++) {
      accountId[i] = parseInt(hexId.slice(i * 2, i * 2 + 2), 16);
    }
    // GetManifestV3Request { bytes account_id = 1; } -> tag 0x0a, len 32, bytes[32]
    const reqBody = new Uint8Array(2 + accountId.length);
    reqBody[0] = 0x0a;
    reqBody[1] = accountId.length;
    reqBody.set(accountId, 2);

    const res = await fetch('/handshake.v3.HandshakeService/GetManifestV3', {
      method: 'POST',
      headers: {
        'content-type': 'application/proto',
        'connect-protocol-version': '1',
      },
      body: reqBody,
    });
    if (!res.ok) {
      throw new Error(`GetManifestV3 failed with status ${res.status}: ${await res.text()}`);
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    let pos = 0;
    const readVarint = (): bigint => {
      let result = 0n;
      let shift = 0n;
      while (pos < buf.length) {
        const b = buf[pos++];
        result |= BigInt(b & 0x7f) << shift;
        if ((b & 0x80) === 0) return result;
        shift += 7n;
      }
      throw new Error('truncated varint in GetManifestV3Response');
    };

    let certSeq = 0;
    let revokedBeforeSeq = 0;
    while (pos < buf.length) {
      const tag = Number(readVarint());
      const field = tag >>> 3;
      const wire = tag & 0x7;
      if (wire === 0) {
        const val = Number(readVarint());
        if (field === 2) certSeq = val;
        if (field === 3) revokedBeforeSeq = val;
      } else if (wire === 2) {
        const len = Number(readVarint());
        pos += len;
      } else if (wire === 1) {
        pos += 8;
      } else if (wire === 5) {
        pos += 4;
      } else {
        throw new Error(`unexpected wire type ${wire}`);
      }
    }
    return { certSeq, revokedBeforeSeq };
  }, accountIdHex);
}

test.describe('Pure-PQC v3 identity, invites, and operational cert lifecycle', () => {
  test('enforces 86-char base64url root_pk invites preserving &server=, rejects legacy hex keys, uses v3 RPC routes, and exposes Pure-PQC Cat-5 Settings', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    const rpcPaths: string[] = [];
    alicePage.on('request', (req) => {
      const url = new URL(req.url());
      if (url.pathname.startsWith('/handshake.') || url.pathname.startsWith('/mailbox.')) {
        rpcPaths.push(url.pathname);
      }
    });

    try {
      await createVault(alicePage, 'AliceV3');
      await createVault(bobPage, 'BobV3');
      const bobIdentity = await readIdentityInfo(bobPage);

      // 1. Verify Bob's invite QR renders cleanly with the 86-char base64url root_pk link.
      await bobPage.getByRole('button', { name: 'Your identity' }).click();
      const bobDialog = bobPage.locator('dialog.modal');
      await bobDialog
        .getByRole('button', { name: 'Share your invitation link as a QR code' })
        .click();
      await expect(bobDialog.locator('svg.qr-svg path')).toBeVisible();
      await bobDialog.getByRole('button', { name: 'Back', exact: true }).click();
      await bobDialog.getByRole('button', { name: 'Cancel', exact: true }).click();

      // 2. Verify Settings exposes Pure-PQC Cat-5 + Operational Signing Key panel and has NO
      //    legacy PQ suite picker, strict_pq toggle, classical approval, or isolated_contacts UI.
      const settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Pure PQC · Cat-5');
      await expect(settingsDialog).toContainText('SLH-DSA-SHA2-256f');
      await expect(settingsDialog).toContainText('ML-DSA-87');
      await expect(settingsDialog).toContainText('ML-KEM-1024');
      await expect(
        settingsDialog.getByRole('heading', { name: 'Operational Signing Key', exact: true }),
      ).toBeVisible();
      await expect(settingsDialog).toContainText('Cert #1');
      await expect(settingsDialog).toContainText('Active certificate #1 (ML-DSA-87)');
      await expect(settingsDialog).toContainText(
        /Expires .+\. Renews automatically in the background after 50 days\./,
      );
      await expect(
        settingsDialog.getByRole('button', { name: 'Rotate key', exact: true }),
      ).toBeVisible();
      await expect(
        settingsDialog.getByRole('button', { name: 'Revoke compromised key', exact: true }),
      ).toBeVisible();
      await expect(settingsDialog.locator('select')).toHaveCount(0);
      await expect(settingsDialog.locator('input[type="checkbox"]')).toHaveCount(0);
      await expect(settingsDialog).not.toContainText(/strict_pq|ML-KEM-768|classical|isolated/i);
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(settingsDialog).not.toHaveAttribute('open', '');

      // 3. Reject legacy 64-hex (32-byte) key in New Chat dialog.
      const legacyHexKey = 'ab'.repeat(32);
      await alicePage.locator('.sidebar').getByRole('button', { name: 'New chat' }).click();
      const aliceDialog = alicePage.locator('dialog.modal');
      await expect(aliceDialog.getByRole('heading', { name: 'New chat' })).toBeVisible();
      await aliceDialog.locator('#peer-key').fill(legacyHexKey);
      await aliceDialog.locator('#peer-name').fill('LegacyPeer');
      await aliceDialog.getByRole('button', { name: 'Start', exact: true }).click();
      await expect(aliceDialog.locator('.error')).toContainText(/not an identity key/i);
      await aliceDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(aliceDialog).not.toHaveAttribute('open', '');

      // 4. Reject legacy 64-hex invitation fragment `#chat=<64hex>&name=Legacy` on fresh navigation.
      await lockVault(alicePage);
      await alicePage.goto('/auth');
      await alicePage.goto(`/#chat=${legacyHexKey}&name=Legacy`);
      await unlockVault(alicePage, TEST_PASSPHRASE);
      await expect(aliceDialog.getByRole('heading', { name: 'New chat' })).toHaveCount(0);

      // 5. Valid 86-char base64url root_pk invite with `&server=` preserves `&server=` across
      //    vault unlock, opens New Chat pre-filled, warns on relay mismatch, and disables Start.
      const thirdPartyServer = 'https://other.example';
      await lockVault(alicePage);
      await alicePage.goto('/auth');
      await alicePage.goto(
        `/#chat=${bobIdentity.key}&name=BobRemote&server=${encodeURIComponent(thirdPartyServer)}`,
      );
      await unlockVault(alicePage, TEST_PASSPHRASE);
      await expect(aliceDialog.getByRole('heading', { name: 'New chat' })).toBeVisible();
      await expect(aliceDialog.locator('#peer-key')).toHaveValue(bobIdentity.key);
      await expect(aliceDialog.locator('#peer-name')).toHaveValue('BobRemote');
      await expect(aliceDialog.locator('.warning')).toContainText(thirdPartyServer);
      await expect(aliceDialog.getByRole('button', { name: 'Start', exact: true })).toBeDisabled();
      await aliceDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(aliceDialog).not.toHaveAttribute('open', '');

      // 6. Verify all wire RPCs used Pure-PQC v3 paths (`handshake.v3` / `mailbox.v3`) and zero v2.
      expect(rpcPaths.some((p) => p.startsWith('/handshake.v3.HandshakeService/'))).toBe(true);
      expect(rpcPaths.some((p) => p.startsWith('/mailbox.v3.MailboxService/'))).toBe(true);
      expect(rpcPaths.some((p) => p.includes('.v1.') || p.includes('.v2.'))).toBe(false);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test('graceful operational key rotation ("Rotate key") increments cert_seq via slh_signer, preserves ongoing messaging, and accepts pre-superseded_at in-flight initials', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const carolCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();
    const carolPage = await carolCtx.newPage();

    const pageErrors: string[] = [];
    alicePage.on('pageerror', (err) => pageErrors.push(`alice: ${err.message}`));
    bobPage.on('pageerror', (err) => pageErrors.push(`bob: ${err.message}`));
    carolPage.on('pageerror', (err) => pageErrors.push(`carol: ${err.message}`));

    try {
      // Establish ongoing Alice <-> Bob chat on Alice's Cert #1.
      await establishChat(alicePage, bobPage, 'AliceRot', 'BobRot');
      const aliceIdentity = await readIdentityInfo(alicePage);

      // Create Carol, publish Carol's prekeys, then lock Carol so Carol is offline when Alice
      // sends her Cert #1 initial message.
      await createVault(carolPage, 'CarolOffline');
      const carolIdentity = await readIdentityInfo(carolPage);
      await lockVault(carolPage);

      // While Carol is offline, Alice (on Cert #1) sends a chat request to Carol.
      await alicePage.locator('.sidebar').getByRole('button', { name: 'New chat' }).click();
      const aliceDialog = alicePage.locator('dialog.modal');
      await expect(aliceDialog.getByRole('heading', { name: 'New chat' })).toBeVisible();
      await aliceDialog.locator('#peer-key').fill(carolIdentity.key);
      await aliceDialog.locator('#peer-name').fill('CarolOffline');
      await aliceDialog.getByRole('button', { name: 'Start', exact: true }).click();
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeVisible();

      // Pause Alice's `slh_signer` loader briefly so we deterministically verify off-thread
      // signing progress UI before releasing it to complete graceful rotation.
      let releaseSigner: (() => void) | null = null;
      const signerGate = new Promise<void>((resolve) => {
        releaseSigner = resolve;
      });
      let slhSignerLoads = 0;
      const holdSigner = async (route: import('@playwright/test').Route) => {
        slhSignerLoads += 1;
        await signerGate;
        await route.continue().catch(() => {});
      };
      await alicePage.route('**/assets/slh_signer-*_loader.js', holdSigner);

      const settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Active certificate #1 (ML-DSA-87)');
      const rotateBtn = settingsDialog.getByRole('button', { name: 'Rotate key', exact: true });
      const revokeBtn = settingsDialog.getByRole('button', {
        name: 'Revoke compromised key',
        exact: true,
      });
      await rotateBtn.click();

      await expect(settingsDialog.locator('.error.working')).toBeVisible();
      await expect(settingsDialog.locator('.error.working')).toContainText(
        /Signing new operational key off-thread \(SLH-DSA-SHA2-256f\)/,
      );
      await expect(rotateBtn).toBeDisabled();
      await expect(revokeBtn).toBeDisabled();
      await expect.poll(() => slhSignerLoads).toBe(1);

      // Release the paused `slh_signer` request BEFORE unrouting so the active route completes cleanly.
      releaseSigner!();
      await expect(settingsDialog).toContainText('Active certificate #2 (ML-DSA-87)');
      await alicePage.unroute('**/assets/slh_signer-*_loader.js', holdSigner);
      await expect(settingsDialog).toContainText('Cert #2');
      await expect(settingsDialog.locator('.error.working')).toHaveCount(0);
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(settingsDialog).not.toHaveAttribute('open', '');

      const relayMeta = await fetchRelayManifestMeta(alicePage, aliceIdentity.accountId);
      expect(relayMeta).toEqual({ certSeq: 2, revokedBeforeSeq: 0 });

      // Ongoing Alice <-> Bob messaging continues seamlessly after Alice rotated to Cert #2.
      await alicePage.locator('.chat-item', { hasText: 'BobRot' }).click();
      await expect(alicePage.locator('.pane-title strong')).toHaveText('BobRot');
      const postRotateAlice = 'Message after graceful Cert #1 -> #2 rotation!';
      await sendTextMessage(alicePage, postRotateAlice);
      await expect(bobPage.locator('.messages .bubble', { hasText: postRotateAlice })).toBeVisible();

      const postRotateBob = 'Reply from Bob after Alice rotated!';
      await sendTextMessage(bobPage, postRotateBob);
      await expect(
        alicePage.locator('.messages .bubble', { hasText: postRotateBob }),
      ).toBeVisible();

      // Now unlock Carol: the in-flight initial enqueued BEFORE `superseded_at` (signed by Alice's
      // superseded Cert #1) MUST be verified via GetManifestV3(requested_cert_seq=1) and accepted!
      await unlockVault(carolPage, TEST_PASSPHRASE);
      const carolChatItem = carolPage.locator('.chat-item').first();
      await expect(carolChatItem).toBeVisible();
      await carolChatItem.click();
      const acceptPrompt = carolPage.getByRole('button', { name: /accept or delete/i });
      await expect(acceptPrompt).toBeVisible();
      await acceptPrompt.click();
      const carolDialog = carolPage.locator('dialog.modal');
      await expect(carolDialog.getByRole('heading', { name: 'Chat request' })).toBeVisible();
      await carolDialog.getByRole('button', { name: 'Accept', exact: true }).click();
      await expect(carolDialog).not.toHaveAttribute('open', '');

      const carolReply = 'Carol accepted pre-superseded_at Cert #1 initial!';
      await sendTextMessage(carolPage, carolReply);
      await alicePage.locator('.chat-item', { hasText: 'CarolOffline' }).click();
      await expect(alicePage.locator('.pane-title strong')).toHaveText('CarolOffline');
      await expect(alicePage.locator('.messages .bubble', { hasText: carolReply })).toBeVisible();

      expect(pageErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
      await carolCtx.close();
    }
  });

  test('compromise revocation ("Revoke compromised key" 2-step guard) advances cert_seq & revoked_before_seq and rejects in-flight initials from revoked key', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const daveCtx = await browser.newContext();
    const eveCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const davePage = await daveCtx.newPage();
    const evePage = await eveCtx.newPage();

    const pageErrors: string[] = [];
    alicePage.on('pageerror', (err) => pageErrors.push(`alice: ${err.message}`));
    davePage.on('pageerror', (err) => pageErrors.push(`dave: ${err.message}`));
    evePage.on('pageerror', (err) => pageErrors.push(`eve: ${err.message}`));

    try {
      await createVault(alicePage, 'AliceRevoke');
      const aliceIdentity = await readIdentityInfo(alicePage);

      // Create Dave, publish prekeys, then lock Dave so Alice's Cert #1 initial stays in flight
      // inside Dave's DO inbox when Alice compromise-revokes Cert #1.
      await createVault(davePage, 'DaveOffline');
      const daveIdentity = await readIdentityInfo(davePage);
      await lockVault(davePage);

      // Create Eve (stays online to verify fresh Cert #2 sessions succeed post-revocation).
      await createVault(evePage, 'EveFresh');
      const eveIdentity = await readIdentityInfo(evePage);

      // While Dave is offline, Alice (on Cert #1) sends an initial message to Dave.
      await alicePage.locator('.sidebar').getByRole('button', { name: 'New chat' }).click();
      const aliceDialog = alicePage.locator('dialog.modal');
      await aliceDialog.locator('#peer-key').fill(daveIdentity.key);
      await aliceDialog.locator('#peer-name').fill('DaveOffline');
      await aliceDialog.getByRole('button', { name: 'Start', exact: true }).click();
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeVisible();

      // Track `slh_signer` worker fetches during the 2-step compromise revocation guard.
      let slhSignerLoads = 0;
      await alicePage.route('**/assets/slh_signer-*_loader.js', async (route) => {
        slhSignerLoads += 1;
        await route.continue();
      });

      const settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Active certificate #1 (ML-DSA-87)');

      // 1st click arms ConfirmGuard WITHOUT spawning `slh_signer` or rotating yet.
      const revokeBtn = settingsDialog.getByRole('button', {
        name: 'Revoke compromised key',
        exact: true,
      });
      await revokeBtn.click();
      const confirmRevokeBtn = settingsDialog.getByRole('button', {
        name: 'Confirm revoke compromised key',
        exact: true,
      });
      await expect(confirmRevokeBtn).toBeVisible();
      await expect(settingsDialog.locator('.isolated-confirm')).toContainText(
        /Compromise revocation immediately invalidates every earlier operational certificate/i,
      );
      expect(slhSignerLoads).toBe(0);
      await expect(settingsDialog).toContainText('Active certificate #1 (ML-DSA-87)');

      // 2nd click executes compromise revocation via `slh_signer` and publishes Cert #2 with
      // `compromise_revoke = true`.
      await confirmRevokeBtn.click();
      await expect(settingsDialog).toContainText('Active certificate #2 (ML-DSA-87)');
      await expect(settingsDialog).toContainText('Cert #2');
      await expect.poll(() => slhSignerLoads).toBeGreaterThanOrEqual(1);
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(settingsDialog).not.toHaveAttribute('open', '');

      // Verify on the real Worker DO that BOTH `cert_seq` and `revoked_before_seq` advanced to 2!
      const relayMeta = await fetchRelayManifestMeta(alicePage, aliceIdentity.accountId);
      expect(relayMeta).toEqual({ certSeq: 2, revokedBeforeSeq: 2 });

      // Now unlock Dave: Dave fetches his inbox, sees Alice's in-flight Cert #1 initial, queries
      // GetManifestV3 (revoked_before_seq == 2), and REJECTS the revoked initial!
      await unlockVault(davePage, TEST_PASSPHRASE);
      await triggerSync(davePage);
      await expect(davePage.locator('.activity')).toContainText(/rejected initial message/i);
      await expect(davePage.locator('.chat-item')).toHaveCount(0);

      // Fresh chat started by Alice under Cert #2 with Eve succeeds cleanly!
      await alicePage.locator('.sidebar').getByRole('button', { name: 'New chat' }).click();
      await aliceDialog.locator('#peer-key').fill(eveIdentity.key);
      await aliceDialog.locator('#peer-name').fill('EveFresh');
      await aliceDialog.getByRole('button', { name: 'Start', exact: true }).click();
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeVisible();

      const eveChatItem = evePage.locator('.chat-item').first();
      await expect(eveChatItem).toBeVisible();
      await eveChatItem.click();
      await evePage.getByRole('button', { name: /accept or delete/i }).click();
      const eveDialog = evePage.locator('dialog.modal');
      await expect(eveDialog.getByRole('heading', { name: 'Chat request' })).toBeVisible();
      await eveDialog.getByRole('button', { name: 'Accept', exact: true }).click();
      await expect(eveDialog).not.toHaveAttribute('open', '');

      const postRevokeMsg = 'Fresh Cert #2 session after revoking Cert #1!';
      await sendTextMessage(alicePage, postRevokeMsg);
      await expect(evePage.locator('.messages .bubble', { hasText: postRevokeMsg })).toBeVisible();

      expect(pageErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
      await daveCtx.close();
      await eveCtx.close();
    }
  });

  test('mocked-clock day-50 automatic cert renewal and reactive CertExpired recovery', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext();
    const bobCtx = await browser.newContext();
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    const pageErrors: string[] = [];
    alicePage.on('pageerror', (err) => pageErrors.push(`alice: ${err.message}`));
    bobPage.on('pageerror', (err) => pageErrors.push(`bob: ${err.message}`));

    try {
      // Part A: Mocked-clock day-50 automatic renewal (`Cert #1 -> Cert #2`).
      // Start browser clock 55 days in the past so Cert #1 is minted with `issued_at = now - 55d`
      // and `expires_at = now + 35d`.
      const pastStart = Date.now() - 55 * DAY_MS;
      await alicePage.clock.install({ time: pastStart });

      // Keep the pre-sign-in 403 `PublishV3` response's `Date` aligned with `pastStart` while the
      // browser clock is mocked 55 days in the past.
      const pastDateHeader = new Date(pastStart).toUTCString();
      const alignPastDate = async (route: import('@playwright/test').Route) => {
        const resp = await route.fetch();
        const headers = { ...resp.headers(), date: pastDateHeader };
        await route.fulfill({ response: resp, headers });
      };
      await alicePage.route('**/handshake.v3.HandshakeService/PublishV3', alignPastDate);

      await createVault(alicePage, 'AliceClock', TEST_PASSPHRASE, { signIn: false });
      const aliceIdentity = await readIdentityInfo(alicePage);

      // Confirm Cert #1 is active at Day 0 (`pastStart`) and capture its displayed expiry date.
      let settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Active certificate #1 (ML-DSA-87)');
      const cert1ExpiryText =
        (
          await settingsDialog
            .locator('.settings-section', { hasText: 'Operational Signing Key' })
            .locator('small')
            .textContent()
        )?.trim() ?? '';
      expect(cert1ExpiryText).toMatch(/^Expires .+\. Renews automatically/);
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(settingsDialog).not.toHaveAttribute('open', '');

      await alicePage.unroute('**/handshake.v3.HandshakeService/PublishV3', alignPastDate);

      // Lock vault, then advance mocked clock by +55 days back to real wall time (matching the
      // live `wrangler dev` Worker clock with zero drift, making Cert #1 55 days old >= 50 days).
      await lockVault(alicePage);
      await alicePage.clock.setSystemTime(Date.now());

      let day50SlhLoads = 0;
      await alicePage.route('**/assets/slh_signer-*_loader.js', async (route) => {
        day50SlhLoads += 1;
        await route.continue();
      });

      // Unlock + sign in: `publish_with_rotation_gate` sees `needs_cert_renewal() == true` and
      // automatically rotates Cert #1 -> Cert #2 via off-thread `slh_signer` against the live DO!
      await unlockVault(alicePage, TEST_PASSPHRASE);
      await ensureSignedIn(alicePage);

      await expect(alicePage.locator('.activity')).toContainText(
        /rotated operational signing key to cert #2/i,
      );
      expect(day50SlhLoads).toBeGreaterThanOrEqual(1);

      settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Active certificate #2 (ML-DSA-87)');
      const cert2ExpiryText =
        (
          await settingsDialog
            .locator('.settings-section', { hasText: 'Operational Signing Key' })
            .locator('small')
            .textContent()
        )?.trim() ?? '';
      expect(cert2ExpiryText).toMatch(/^Expires .+\. Renews automatically/);
      expect(cert2ExpiryText).not.toBe(cert1ExpiryText);
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();
      await expect(settingsDialog).not.toHaveAttribute('open', '');

      let relayMeta = await fetchRelayManifestMeta(alicePage, aliceIdentity.accountId);
      expect(relayMeta).toEqual({ certSeq: 2, revokedBeforeSeq: 0 });

      // Part B: Reactive `CertExpired` recovery (`Cert #2 -> Cert #3`) on a live session!
      await createVault(bobPage, 'BobClock');
      const bobIdentity = await readIdentityInfo(bobPage);

      await alicePage.locator('.sidebar').getByRole('button', { name: 'New chat' }).click();
      const aliceDialog = alicePage.locator('dialog.modal');
      await aliceDialog.locator('#peer-key').fill(bobIdentity.key);
      await aliceDialog.locator('#peer-name').fill('BobClock');
      await aliceDialog.getByRole('button', { name: 'Start', exact: true }).click();

      const bobChatItem = bobPage.locator('.chat-item').first();
      await expect(bobChatItem).toBeVisible();
      await bobChatItem.click();
      await bobPage.getByRole('button', { name: /accept or delete/i }).click();
      const bobDialog = bobPage.locator('dialog.modal');
      await bobDialog.getByRole('button', { name: 'Accept', exact: true }).click();
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeHidden();

      // Inject a single real Connect `ErrorKind::CertExpired` response on `FetchSignedV3`
      // (`handshake.v3.ErrorDetail { reason = ERROR_REASON_CERT_EXPIRED (1) }` -> base64 `"CAE"`).
      let injectedCertExpired = false;
      const injectCertExpiredOnce = async (route: import('@playwright/test').Route) => {
        if (!injectedCertExpired) {
          injectedCertExpired = true;
          await route.fulfill({
            status: 401,
            headers: {
              'content-type': 'application/json',
              date: new Date().toUTCString(),
            },
            body: JSON.stringify({
              code: 'unauthenticated',
              message: 'operational delegation certificate expired',
              details: [{ type: 'handshake.v3.ErrorDetail', value: 'CAE' }],
            }),
          });
          return;
        }
        await route.continue();
      };
      await alicePage.route('**/mailbox.v3.MailboxService/FetchSignedV3', injectCertExpiredOnce);

      // Trigger sync: Alice receives `CertExpired`, drops `mailbox_lock`, rotates Cert #2 -> #3
      // via off-thread `slh_signer` against the live Worker DO, and retries `FetchSignedV3`!
      const slhBeforeExpired = day50SlhLoads;
      await triggerSync(alicePage);
      await expect.poll(() => injectedCertExpired).toBe(true);
      await expect
        .poll(() => fetchRelayManifestMeta(alicePage, aliceIdentity.accountId))
        .toEqual({ certSeq: 3, revokedBeforeSeq: 0 });
      expect(day50SlhLoads).toBeGreaterThan(slhBeforeExpired);

      await alicePage.unroute(
        '**/mailbox.v3.MailboxService/FetchSignedV3',
        injectCertExpiredOnce,
      );

      settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Active certificate #3 (ML-DSA-87)');
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();

      // Bidirectional messaging with Bob works seamlessly after reactive `CertExpired` recovery!
      const afterRecoveryBob = 'Bob message received after Alice recovered CertExpired!';
      await sendTextMessage(bobPage, afterRecoveryBob);
      await expect(
        alicePage.locator('.messages .bubble', { hasText: afterRecoveryBob }),
      ).toBeVisible();

      const afterRecoveryAlice = 'Alice reply on Cert #3 after expiry recovery!';
      await sendTextMessage(alicePage, afterRecoveryAlice);
      await expect(
        bobPage.locator('.messages .bubble', { hasText: afterRecoveryAlice }),
      ).toBeVisible();

      expect(pageErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });
});
