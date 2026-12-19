import { expect, test, type Page } from '@playwright/test';
import {
  TEST_PASSPHRASE,
  createVault,
  ensureSignedIn,
  establishChat,
  lockVault,
  openSettings,
  protoFields,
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
  const accountId = Buffer.from(accountIdHex, 'hex');
  const path = '/handshake.v3.HandshakeService/GetManifestV3';
  const origin = new URL(page.url()).origin;
  const response = await page.request.post(new URL(path, origin).href, {
    headers: { origin, 'content-type': 'application/proto', 'connect-protocol-version': '1' },
    data: Buffer.concat([Buffer.from([0x0a, accountId.length]), accountId]),
  });
  expect(response.ok()).toBe(true);
  const fields = protoFields(await response.body());
  return { certSeq: fields.uint(2), revokedBeforeSeq: fields.uint(3) };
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
      await expect(
        settingsDialog.getByRole('heading', { name: 'Call privacy', exact: true }),
      ).toBeVisible();
      const checkboxes = settingsDialog.locator('input[type="checkbox"]');
      await expect(checkboxes).toHaveCount(1);
      const relayOnlyToggle = settingsDialog.getByTestId('relay-only-toggle');
      await expect(relayOnlyToggle).toBeVisible();
      await expect(relayOnlyToggle).not.toBeChecked();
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
      await aliceCtx.route('**/assets/slh_signer-*_loader.js', holdSigner);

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
      await aliceCtx.unroute('**/assets/slh_signer-*_loader.js', holdSigner);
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
      await aliceCtx.route('**/assets/slh_signer-*_loader.js', async (route) => {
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
      const [ownerRead, publish] = await Promise.all([
        alicePage.waitForResponse('**/handshake.v3.HandshakeService/GetOwnStateV3'),
        alicePage.waitForResponse('**/handshake.v3.HandshakeService/PublishV3'),
        confirmRevokeBtn.click(),
      ]);
      expect(ownerRead.ok()).toBe(true);
      expect(protoFields(ownerRead.request().postDataBuffer()!).uint(3)).toBe(1);
      expect(publish.ok()).toBe(true);
      const mutation = protoFields(publish.request().postDataBuffer()!);
      expect(mutation.uint(3)).toBe(2);
      expect(mutation.uint(9)).toBe(1);
      expect(mutation.bytes(12)).toHaveLength(16);
      const base = protoFields(mutation.bytes(13));
      expect(base.uint(1)).toBe(1);
      expect(base.uint(2)).toBeGreaterThan(0);
      expect(protoFields(await publish.body()).bytes(8)).toEqual(mutation.bytes(12));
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
      const aliceShort = `${aliceIdentity.accountId.slice(0, 4)} ${aliceIdentity.accountId.slice(4, 8)}`;
      const rejection = davePage.locator('.activity li').filter({
        hasText: `rejected initial message from ${aliceShort}:`,
      });
      await expect(rejection.first()).toContainText('delegation certificate revoked');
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
      // A socket hint could open a second receive loop while the expiry test holds new polls.
      await alicePage.routeWebSocket('**/notifications*', (ws) => ws.close());
      // Mint cert 1 in the past. Once the KDF starts, the certificate is signed. Move to
      // just before renewal so the real relay accepts the Genesis request and its timestamp.
      const renewalAt = Date.now() - 30_000;
      const beforeRenewal = renewalAt - 60_000;
      await alicePage.clock.setFixedTime(renewalAt - 50 * DAY_MS);
      let advancedClockOnKdf = false;
      const advanceClockOnKdf = async (route: import('@playwright/test').Route) => {
        // Distinguish the dedicated `vault_kdf` Worker script request from any Service Worker
        // `fetch()` precache request (`Round 8g M9`), advancing the mocked clock strictly once
        // the real KDF worker launches during vault creation.
        const isWorkerScript = route.request().resourceType() === 'script';
        if (
          !advancedClockOnKdf &&
          isWorkerScript &&
          (await alicePage.locator('dialog.modal .error.working').isVisible().catch(() => false))
        ) {
          advancedClockOnKdf = true;
          await alicePage.clock.setFixedTime(beforeRenewal);
        }
        await route.continue();
      };
      await aliceCtx.route('**/assets/vault_kdf-*_loader.js', advanceClockOnKdf);
      const rpcPath = /\/(?:handshake|mailbox)\.v3\.[^/]+\/[^/]+$/;
      const alignRelayDate = async (route: import('@playwright/test').Route) => {
        const response = await route.fetch();
        const headers = { ...response.headers(), date: new Date(beforeRenewal).toUTCString() };
        await route.fulfill({ response, headers });
      };
      await alicePage.route(rpcPath, alignRelayDate);
      await createVault(alicePage, 'AliceClock');
      expect(
        advancedClockOnKdf,
        'M9: mocked clock must advance deterministically on the dedicated vault_kdf worker load',
      ).toBe(true);
      const aliceIdentity = await readIdentityInfo(alicePage);
      expect(await fetchRelayManifestMeta(alicePage, aliceIdentity.accountId))
        .toEqual({ certSeq: 1, revokedBeforeSeq: 0 });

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

      await lockVault(alicePage);
      await alicePage.unroute(rpcPath, alignRelayDate);
      // Reopen after day 50 with the relay's actual clock and the committed cert-1 base.
      await alicePage.clock.setSystemTime(Date.now());

      let day50SlhLoads = 0;
      await aliceCtx.route('**/assets/slh_signer-*_loader.js', async (route) => {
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
      await triggerSync(alicePage);
      await expect(alicePage.locator('.banner.awaiting-acceptance')).toBeHidden();

      const fetchPath = '**/mailbox.v3.MailboxService/FetchSignedV3';
      const listPath = '**/handshake.v3.HandshakeService/ListInitialMessagesV3';
      let armed = false;
      let failed = false;
      let resumePolling!: () => void;
      const pollingGate = new Promise<void>((resolve) => { resumePolling = resolve; });
      // Every HTTP sync visits ListInitialMessagesV3 before FetchSignedV3. Hold fresh
      // rounds after the injected failure so only the in-progress receive can retry.
      await alicePage.route(listPath, async (route) => {
        if (failed) await pollingGate;
        await route.continue();
      });
      await alicePage.route(fetchPath, async (route) => {
        if (!armed || failed) {
          await route.continue();
          return;
        }
        failed = true;
        await route.fulfill({
          status: 401,
          contentType: 'application/json',
          headers: { date: new Date().toUTCString() },
          body: JSON.stringify({
            code: 'unauthenticated',
            message: 'operational delegation certificate expired',
            details: [{ type: 'handshake.v3.ErrorDetail', value: 'CAE' }],
          }),
        });
      });

      const slhBeforeExpired = day50SlhLoads;
      try {
        armed = true;
        const [rejected, retried] = await Promise.all([
          alicePage.waitForResponse((r) => r.url().endsWith('/FetchSignedV3') && r.status() === 401),
          alicePage.waitForResponse((r) =>
            r.url().endsWith('/FetchSignedV3') && r.ok()
            && protoFields(r.request().postDataBuffer()!).uint(3) === 3),
          triggerSync(alicePage),
        ]);
        expect((await rejected.json()).details).toEqual([{ type: 'handshake.v3.ErrorDetail', value: 'CAE' }]);
        expect(await retried.finished()).toBeNull();
        expect(retried.status()).toBe(200);
        const before = protoFields(rejected.request().postDataBuffer()!);
        const after = protoFields(retried.request().postDataBuffer()!);
        expect(before.uint(3)).toBe(2);
        expect(after.uint(3)).toBe(3);
        expect(before.bytes(2).toString('hex')).toBe(aliceIdentity.accountId);
        // Audience, recipient, cursor, count, byte budget, and piggyback ACK define the fetch.
        expect(after.bytes(1)).toEqual(before.bytes(1));
        expect(after.bytes(2)).toEqual(before.bytes(2));
        for (const field of [5, 6, 7, 8]) expect(after.uint(field)).toBe(before.uint(field));
        expect(after.bytes(9)).toHaveLength(4627);
        expect(after.bytes(9).equals(before.bytes(9))).toBe(false);
      } finally {
        resumePolling();
        await alicePage.unroute(listPath);
        await alicePage.unroute(fetchPath);
      }
      relayMeta = await fetchRelayManifestMeta(alicePage, aliceIdentity.accountId);
      expect(relayMeta).toEqual({ certSeq: 3, revokedBeforeSeq: 0 });
      expect(day50SlhLoads).toBeGreaterThan(slhBeforeExpired);

      settingsDialog = await openSettings(alicePage);
      await expect(settingsDialog).toContainText('Active certificate #3 (ML-DSA-87)');
      await settingsDialog.getByRole('button', { name: 'Close', exact: true }).click();

      // Bidirectional messaging with Bob works seamlessly after reactive `CertExpired` recovery!
      const afterRecoveryBob = 'Bob message received after Alice recovered CertExpired!';
      await Promise.all([
        bobPage.waitForResponse((r) => r.url().endsWith('/PushV3') && r.ok()),
        sendTextMessage(bobPage, afterRecoveryBob),
      ]);
      await triggerSync(alicePage);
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
