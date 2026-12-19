import { expect, test, type Locator, type Page } from '@playwright/test';
import {
  ROLLBACK_ANCHOR_KEY,
  TEST_PASSPHRASE,
  createVault,
  establishChat,
  lockVault,
  openSettings,
  sendTextMessage,
  unlockVault,
} from './helpers.ts';

const THEME_STORAGE_KEY = 'e2ee-chat.theme.v1';

interface PaletteSpec {
  slug: string;
  themeColor: string;
  label: string;
  colorScheme: 'light' | 'dark';
  bodyBg: string;
  selectTestId: string;
  cardId: string;
}

const ALL_PALETTES: readonly PaletteSpec[] = [
  {
    slug: 'liquid-glass-light',
    themeColor: '#eef3f9',
    label: 'Liquid Glass (Light)',
    colorScheme: 'light',
    bodyBg: 'rgb(238, 243, 249)',
    selectTestId: 'theme-lg-light',
    cardId: 'liquid-glass',
  },
  {
    slug: 'liquid-glass-dark',
    themeColor: '#0f1520',
    label: 'Liquid Glass (Dark)',
    colorScheme: 'dark',
    bodyBg: 'rgb(12, 18, 28)',
    selectTestId: 'theme-lg-dark',
    cardId: 'liquid-glass',
  },
  {
    slug: 'atom-one-light',
    themeColor: '#fafafa',
    label: 'Atom One Light',
    colorScheme: 'light',
    bodyBg: 'rgb(250, 250, 250)',
    selectTestId: 'theme-select-atom-one-light',
    cardId: 'atom-one-light',
  },
  {
    slug: 'atom-one-dark',
    themeColor: '#282c34',
    label: 'Atom One Dark',
    colorScheme: 'dark',
    bodyBg: 'rgb(40, 44, 52)',
    selectTestId: 'theme-select-atom-one-dark',
    cardId: 'atom-one-dark',
  },
  {
    slug: 'sakura-aqua-neko',
    themeColor: '#fff4f7',
    label: 'Sakura Aqua Neko',
    colorScheme: 'light',
    bodyBg: 'rgb(255, 244, 247)',
    selectTestId: 'theme-select-sakura-aqua-neko',
    cardId: 'sakura-aqua-neko',
  },
  {
    slug: 'terminal-forest',
    themeColor: '#0b0f0e',
    label: 'Terminal Forest',
    colorScheme: 'dark',
    bodyBg: 'rgb(11, 15, 14)',
    selectTestId: 'theme-select-terminal-forest',
    cardId: 'terminal-forest',
  },
  {
    slug: 'pure-oled-black',
    themeColor: '#000000',
    label: 'Pure OLED Black',
    colorScheme: 'dark',
    bodyBg: 'rgb(0, 0, 0)',
    selectTestId: 'theme-select-pure-oled-black',
    cardId: 'pure-oled-black',
  },
] as const;

const EXPECTED_CARD_IDS = [
  'liquid-glass',
  'atom-one-light',
  'atom-one-dark',
  'sakura-aqua-neko',
  'terminal-forest',
  'pure-oled-black',
] as const;

interface CspViolation {
  violatedDirective: string;
  effectiveDirective: string;
  blockedURI: string;
}

interface StrictGuard {
  assertClean: () => Promise<void>;
}

/**
 * Attach strict CSP (`securitypolicyviolation`), uncaught `pageerror`, and console-error
 * monitors to `page` so every theme test enforces zero CSP violations and zero runtime errors.
 */
async function attachStrictGuards(page: Page): Promise<StrictGuard> {
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const brokenAssets: string[] = [];

  await page.addInitScript(() => {
    const violations: Array<{
      violatedDirective: string;
      effectiveDirective: string;
      blockedURI: string;
    }> = [];
    (window as unknown as { __cspViolations: typeof violations }).__cspViolations = violations;
    document.addEventListener('securitypolicyviolation', (e) => {
      violations.push({
        violatedDirective: e.violatedDirective,
        effectiveDirective: e.effectiveDirective,
        blockedURI: e.blockedURI,
      });
    });
  });

  page.on('pageerror', (err) => {
    pageErrors.push(err.message || String(err));
  });
  page.on('response', (res) => {
    const status = res.status();
    if (status < 400) return;
    const pathname = new URL(res.url()).pathname;
    // Expected Connect-RPC responses when a new vault hasn't published/signed in yet.
    if (
      (status === 403 || status === 404) &&
      (pathname.startsWith('/handshake.v3.') || pathname.startsWith('/mailbox.v3.'))
    ) {
      return;
    }
    brokenAssets.push(`${status} ${pathname}`);
  });
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      // Ignore pre-existing Chromium parse warning on `index.html` IPv6 localhost connect-src tokens.
      if (/directive 'connect-src' contains an invalid source: '(?:http|ws):\/\/\[::1\]:\*'/.test(text)) {
        return;
      }
      // Browser logs network 403/404 from expected first-boot RPC calls; actual asset 4xx/5xx are
      // checked strictly via `brokenAssets` above.
      if (/^Failed to load resource: the server responded with a status of (?:403|404)\b/.test(text)) {
        return;
      }
      consoleErrors.push(text);
    }
  });

  return {
    async assertClean() {
      const violations = await page.evaluate(() => {
        const list = (window as unknown as { __cspViolations?: CspViolation[] }).__cspViolations;
        if (!Array.isArray(list)) {
          throw new Error('CSP violation probe __cspViolations is missing');
        }
        return list;
      });
      expect(violations, 'Expected zero CSP securitypolicyviolation events').toEqual([]);
      expect(pageErrors, 'Expected zero uncaught pageerror events').toEqual([]);
      expect(brokenAssets, 'Expected zero failed static asset or unexpected HTTP responses').toEqual(
        [],
      );
      expect(consoleErrors, 'Expected zero unexpected console errors').toEqual([]);
    },
  };
}

async function readDomTheme(page: Page) {
  return page.evaluate((storageKey) => {
    const html = document.documentElement;
    const htmlStyle = getComputedStyle(html);
    const bodyStyle = getComputedStyle(document.body);
    const meta = document.querySelector('meta[name="theme-color"]');
    return {
      dataTheme: html.getAttribute('data-theme'),
      themeColor: meta?.getAttribute('content') ?? null,
      storage: window.localStorage.getItem(storageKey),
      colorScheme: htmlStyle.colorScheme,
      bodyBg: bodyStyle.backgroundColor,
      bodyColor: bodyStyle.color,
      htmlHasInlineStyle: html.hasAttribute('style'),
      bodyHasInlineStyle: document.body.hasAttribute('style'),
    };
  }, THEME_STORAGE_KEY);
}

async function readAnchorRevision(page: Page): Promise<number> {
  return page.evaluate((key) => {
    const raw = window.localStorage.getItem(key);
    if (!raw) return 0;
    const parts = raw.split(':');
    return parts.length === 3 ? Number(parts[1]) : 0;
  }, ROLLBACK_ANCHOR_KEY);
}

async function assertZeroInlineStylesInAppearance(dialog: Locator): Promise<void> {
  const inlineCount = await dialog.evaluate((el) => {
    const offenders: string[] = [];
    if (document.documentElement.hasAttribute('style')) {
      offenders.push('html');
    }
    const header = el.querySelector('.settings-header');
    if (header) {
      if (header.hasAttribute('style')) {
        offenders.push('settings-header');
      }
      for (const node of header.querySelectorAll('[style]')) {
        offenders.push(`settings-header:${node.tagName.toLowerCase()}.${node.className}`);
      }
    }
    const section = el.querySelector('[data-testid="appearance-section"]');
    if (section) {
      if (section.hasAttribute('style')) {
        offenders.push('appearance-section');
      }
      for (const node of section.querySelectorAll('[style]')) {
        offenders.push(`${node.tagName.toLowerCase()}.${node.className}`);
      }
    }
    return offenders;
  });
  expect(
    inlineCount,
    'Expected zero inline style attributes on <html>, settings-header, or appearance-section',
  ).toEqual([]);
}

interface CloseButtonBox {
  x: number;
  y: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

async function assertThemePickerFolded(
  dialog: Locator,
  expected?: { swatch?: string; label?: string; hint?: string },
): Promise<void> {
  const toggle = dialog.getByTestId('theme-picker-toggle');
  await expect(toggle).toBeVisible();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(toggle).toHaveAttribute('aria-controls', 'theme-picker-panel');
  await expect(toggle).not.toHaveClass(/\bopen\b/);
  await expect(toggle.locator('.theme-disclosure-action')).toHaveText('Choose theme');
  const panel = dialog.getByTestId('theme-picker-panel');
  await expect(panel).toBeAttached();
  await expect(panel).toHaveAttribute('id', 'theme-picker-panel');
  await expect(panel).toBeHidden();
  await expect(dialog.getByTestId('theme-grid')).toHaveCount(0);

  const swatch = toggle.locator('.theme-swatch');
  await expect(swatch).toBeVisible();
  if (expected?.swatch !== undefined) {
    await expect(swatch).toHaveAttribute('data-swatch', expected.swatch);
  } else {
    await expect(swatch).toHaveAttribute('data-swatch', /.+/);
  }

  const label = toggle.locator('.theme-disclosure-copy strong');
  const hint = toggle.locator('.theme-disclosure-copy small');
  await expect(label).toBeVisible();
  await expect(hint).toBeVisible();
  if (expected?.label !== undefined) {
    await expect(label).toHaveText(expected.label);
  }
  if (expected?.hint !== undefined) {
    await expect(hint).toHaveText(expected.hint);
  }
}

async function expandThemePicker(dialog: Locator): Promise<void> {
  const toggle = dialog.getByTestId('theme-picker-toggle');
  await expect(toggle).toBeVisible();
  if ((await toggle.getAttribute('aria-expanded')) !== 'true') {
    await toggle.click();
  }
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(toggle).toHaveClass(/\bopen\b/);
  await expect(toggle.locator('.theme-disclosure-action')).toHaveText('Hide themes');
  await expect(dialog.getByTestId('theme-picker-panel')).toBeVisible();
  await expect(dialog.getByTestId('theme-grid')).toBeVisible();
}

async function collapseThemePicker(dialog: Locator): Promise<void> {
  const toggle = dialog.getByTestId('theme-picker-toggle');
  await expect(toggle).toBeVisible();
  if ((await toggle.getAttribute('aria-expanded')) !== 'false') {
    await toggle.click();
  }
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(toggle).not.toHaveClass(/\bopen\b/);
  await expect(toggle.locator('.theme-disclosure-action')).toHaveText('Choose theme');
  const panel = dialog.getByTestId('theme-picker-panel');
  await expect(panel).toBeAttached();
  await expect(panel).toBeHidden();
  await expect(dialog.getByTestId('theme-grid')).toHaveCount(0);
}

async function assertPinnedHeaderCloseButton(
  dialog: Locator,
  viewport: { width: number; height: number },
  contextLabel: string,
): Promise<CloseButtonBox> {
  const closeButtons = dialog.getByRole('button', { name: 'Close', exact: true });
  await expect(closeButtons, `${contextLabel}: strictly one Close button in Settings`).toHaveCount(1);
  await expect(closeButtons).toHaveAttribute('data-testid', 'settings-close');

  const closeBtn = dialog.locator('.settings-header [data-testid="settings-close"]');
  await expect(closeBtn, `${contextLabel}: Close button visible inside settings-header`).toBeVisible();
  await expect(closeBtn, `${contextLabel}: Close button enabled`).toBeEnabled();
  await expect(closeBtn).toHaveAttribute('aria-label', 'Close');

  const geom = await dialog.evaluate((el) => {
    const header = el.querySelector<HTMLElement>('.settings-header');
    const title = header?.querySelector<HTMLElement>('h2');
    const btn = header?.querySelector<HTMLElement>('[data-testid="settings-close"]');
    if (!header || !title || !btn) {
      throw new Error('Missing .settings-header, heading, or settings-close button');
    }
    const dialogRect = el.getBoundingClientRect();
    const headerRect = header.getBoundingClientRect();
    const titleRect = title.getBoundingClientRect();
    const btnRect = btn.getBoundingClientRect();
    const centerX = btnRect.left + btnRect.width / 2;
    const centerY = btnRect.top + btnRect.height / 2;
    const hit = document.elementFromPoint(centerX, centerY);
    const hitInsideClose = Boolean(hit && (hit === btn || btn.contains(hit)));
    return {
      dialog: {
        x: dialogRect.left,
        y: dialogRect.top,
        right: dialogRect.right,
        width: dialogRect.width,
      },
      header: {
        y: headerRect.top,
        bottom: headerRect.bottom,
      },
      title: {
        right: titleRect.right,
      },
      close: {
        x: btnRect.left,
        y: btnRect.top,
        right: btnRect.right,
        bottom: btnRect.bottom,
        width: btnRect.width,
        height: btnRect.height,
      },
      hitInsideClose,
    };
  });

  expect(geom.close.width, `${contextLabel}: Close button width`).toBeGreaterThan(20);
  expect(geom.close.height, `${contextLabel}: Close button height`).toBeGreaterThan(20);
  expect(geom.close.x, `${contextLabel}: Close button within viewport left`).toBeGreaterThanOrEqual(0);
  expect(geom.close.y, `${contextLabel}: Close button within viewport top`).toBeGreaterThanOrEqual(0);
  expect(geom.close.right, `${contextLabel}: Close button within viewport right`).toBeLessThanOrEqual(
    viewport.width + 1,
  );
  expect(geom.close.bottom, `${contextLabel}: Close button within viewport bottom`).toBeLessThanOrEqual(
    viewport.height + 1,
  );
  expect(geom.close.x, `${contextLabel}: Close button to the right of Settings heading`).toBeGreaterThan(
    geom.title.right,
  );
  expect(geom.close.x, `${contextLabel}: Close button in upper-right quadrant`).toBeGreaterThanOrEqual(
    geom.dialog.x + geom.dialog.width * 0.7,
  );
  expect(
    geom.dialog.right - geom.close.right,
    `${contextLabel}: Close button near right edge of dialog`,
  ).toBeLessThanOrEqual(32);
  expect(geom.close.y, `${contextLabel}: Close button inside header top`).toBeGreaterThanOrEqual(
    geom.header.y - 1,
  );
  expect(geom.close.bottom, `${contextLabel}: Close button inside header bottom`).toBeLessThanOrEqual(
    geom.header.bottom + 1,
  );
  expect(geom.close.y - geom.dialog.y, `${contextLabel}: Close button near dialog top`).toBeLessThanOrEqual(
    32,
  );
  expect(geom.hitInsideClose, `${contextLabel}: Close button unoccluded and clickable`).toBe(true);

  return geom.close;
}

function parseRgba(css: string): [number, number, number, number] {
  const match = css.match(
    /rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)(?:\s*,\s*(\d+(?:\.\d+)?))?\s*\)/,
  );
  if (!match) {
    throw new Error(`Could not parse CSS color: ${css}`);
  }
  return [
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    match[4] === undefined ? 1 : Number(match[4]),
  ];
}

function relativeLuminance(rgb: [number, number, number]): number {
  const linear = rgb.map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2];
}

function contrastRatio(fg: [number, number, number], bg: [number, number, number]): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

test.describe('multi-theme appearance switcher (#42)', () => {
  test('defaults to Liquid Glass System Auto and tracks OS prefers-color-scheme live without reload', async ({
    page,
  }) => {
    const guard = await attachStrictGuards(page);

    // 1. Fresh load under light OS preference -> liquid-glass-light + #eef3f9.
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/');
    await expect(page.locator('dialog.modal').getByRole('heading', { name: 'Create your vault' })).toBeVisible();

    const lightBoot = await readDomTheme(page);
    expect(lightBoot.dataTheme).toBe('liquid-glass-light');
    expect(lightBoot.themeColor).toBe('#eef3f9');
    expect(lightBoot.colorScheme).toBe('light');
    expect(lightBoot.bodyBg).toBe('rgb(238, 243, 249)');
    expect(lightBoot.storage).toBeNull();
    expect(lightBoot.htmlHasInlineStyle).toBe(false);
    expect(lightBoot.bodyHasInlineStyle).toBe(false);

    // 2. Live OS transition to dark updates html[data-theme] and theme-color without reloading.
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect
      .poll(async () => {
        const s = await readDomTheme(page);
        return { dataTheme: s.dataTheme, themeColor: s.themeColor, colorScheme: s.colorScheme };
      })
      .toEqual({
        dataTheme: 'liquid-glass-dark',
        themeColor: '#0f1520',
        colorScheme: 'dark',
      });

    // 3. Live OS transition back to light restores liquid-glass-light + #eef3f9.
    await page.emulateMedia({ colorScheme: 'light' });
    await expect
      .poll(async () => {
        const s = await readDomTheme(page);
        return { dataTheme: s.dataTheme, themeColor: s.themeColor, colorScheme: s.colorScheme };
      })
      .toEqual({
        dataTheme: 'liquid-glass-light',
        themeColor: '#eef3f9',
        colorScheme: 'light',
      });

    // 4. Fresh reload starting under dark OS boots directly into liquid-glass-dark via init.js.
    await guard.assertClean();
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('dialog.modal').getByRole('heading', { name: 'Create your vault' })).toBeVisible();
    const darkBoot = await readDomTheme(page);
    expect(darkBoot.dataTheme).toBe('liquid-glass-dark');
    expect(darkBoot.themeColor).toBe('#0f1520');
    expect(darkBoot.colorScheme).toBe('dark');
    expect(darkBoot.bodyBg).toBe('rgb(12, 18, 28)');

    await guard.assertClean();
  });

  test('opens Settings with folded theme picker, toggles expand/collapse, resets folded on reopen, and pins Close button in upper-right header', async ({
    browser,
  }) => {
    const viewport = { width: 1280, height: 800 };
    const ctx = await browser.newContext({ viewport, colorScheme: 'light' });
    const page = await ctx.newPage();

    try {
      const guard = await attachStrictGuards(page);
      await createVault(page, 'AliceFolded', TEST_PASSPHRASE, { signIn: false });

      const dialog = await openSettings(page);
      await expect(dialog).toHaveClass(/\bsettings\b/);

      // 1. Folded by default with active swatch, summary copy, and pinned upper-right Close button.
      await assertThemePickerFolded(dialog, {
        swatch: 'liquid-glass-light',
        label: 'Liquid Glass (Light)',
        hint: 'Light: Liquid Glass (Light) · Dark: Liquid Glass (Dark) (OS: Light)',
      });
      await expect(dialog.getByTestId('theme-active-badge')).toHaveText(
        'System · Liquid Glass (Light)',
      );
      await assertPinnedHeaderCloseButton(dialog, viewport, 'desktop folded');
      await assertZeroInlineStylesInAppearance(dialog);

      // 2. Live OS color-scheme flip updates the folded swatch and summary without expanding.
      await page.emulateMedia({ colorScheme: 'dark' });
      await assertThemePickerFolded(dialog, {
        swatch: 'liquid-glass-dark',
        label: 'Liquid Glass (Dark)',
        hint: 'Light: Liquid Glass (Light) · Dark: Liquid Glass (Dark) (OS: Dark)',
      });
      await page.emulateMedia({ colorScheme: 'light' });
      await assertThemePickerFolded(dialog, {
        swatch: 'liquid-glass-light',
        label: 'Liquid Glass (Light)',
        hint: 'Light: Liquid Glass (Light) · Dark: Liquid Glass (Dark) (OS: Light)',
      });

      // 3. Clicking the toggle expands the panel + 6-card grid and updates action copy to "Hide themes".
      await expandThemePicker(dialog);
      await dialog.getByTestId('theme-mode-fixed').click();
      await dialog.getByTestId('theme-select-sakura-aqua-neko').click();
      await expect(dialog.getByTestId('theme-picker-toggle').locator('.theme-swatch')).toHaveAttribute(
        'data-swatch',
        'sakura-aqua-neko',
      );
      await expect(
        dialog.getByTestId('theme-picker-toggle').locator('.theme-disclosure-copy strong'),
      ).toHaveText('Sakura Aqua Neko');
      await expect(
        dialog.getByTestId('theme-picker-toggle').locator('.theme-disclosure-copy small'),
      ).toHaveText('Always uses Sakura Aqua Neko regardless of OS appearance.');

      // 4. Clicking the toggle again collapses the picker back to "Choose theme" with updated summary.
      await collapseThemePicker(dialog);
      await assertThemePickerFolded(dialog, {
        swatch: 'sakura-aqua-neko',
        label: 'Sakura Aqua Neko',
        hint: 'Always uses Sakura Aqua Neko regardless of OS appearance.',
      });

      // 5. Expanding, closing via the pinned header Close button, and reopening starts folded again.
      await expandThemePicker(dialog);
      await dialog.getByTestId('settings-close').click();
      await expect(dialog).not.toHaveAttribute('open', '');

      const reopened = await openSettings(page);
      await assertThemePickerFolded(reopened, {
        swatch: 'sakura-aqua-neko',
        label: 'Sakura Aqua Neko',
        hint: 'Always uses Sakura Aqua Neko regardless of OS appearance.',
      });
      await assertPinnedHeaderCloseButton(reopened, viewport, 'desktop reopened');

      // 6. Pinned Close button closes immediately without scrolling.
      await reopened.getByTestId('settings-close').click();
      await expect(reopened).not.toHaveAttribute('open', '');

      await guard.assertClean();
    } finally {
      await ctx.close();
    }
  });

  test('switches through all 6 theme cards / 7 palettes in Fixed mode with expected styles, badges, wallpaper, and zero CSP/inline-style violations', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'light',
    });
    const bobCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'light',
    });
    const alicePage = await aliceCtx.newPage();
    const bobPage = await bobCtx.newPage();

    try {
      const aliceGuard = await attachStrictGuards(alicePage);
      const bobGuard = await attachStrictGuards(bobPage);

      await establishChat(alicePage, bobPage, 'AliceTheme', 'BobTheme');
      await sendTextMessage(alicePage, 'Checking theme bubbles and chat wallpaper!');
      await expect(
        bobPage.locator('.messages .bubble', { hasText: 'Checking theme bubbles and chat wallpaper!' }),
      ).toBeVisible();

      const dialog = await openSettings(alicePage);
      await expect(dialog).toHaveClass(/\bsettings\b/);

      // Appearance section must be the first section at the top of Settings body.
      const firstSectionTestId = await dialog
        .locator('form.settings-form > .settings-body > section.settings-section')
        .first()
        .getAttribute('data-testid');
      expect(firstSectionTestId).toBe('appearance-section');

      // Existing Settings switch-row count must remain 1 (call privacy toggle compatibility).
      await expect(dialog.locator('label.switch-row')).toHaveCount(1);

      // Theme picker starts folded by default; expand it before inspecting and cycling cards.
      await assertThemePickerFolded(dialog, {
        swatch: 'liquid-glass-light',
        label: 'Liquid Glass (Light)',
      });
      await expandThemePicker(dialog);

      // Verify all 6 theme thumbnail cards appear in canonical order.
      const cardIds = await dialog
        .locator('[data-testid="theme-grid"] > .theme-card')
        .evaluateAll((els) => els.map((el) => el.getAttribute('data-theme-card')));
      expect(cardIds).toEqual([...EXPECTED_CARD_IDS]);

      for (const cardId of EXPECTED_CARD_IDS) {
        await expect(dialog.locator(`[data-testid="theme-card-${cardId}"]`)).toBeVisible();
        await expect(dialog.locator(`.theme-preview[data-preview="${cardId}"]`)).toBeVisible();
      }

      // Switch to Fixed mode (locks onto currently resolved Liquid Glass Light without jumping).
      await expect(dialog.locator('.theme-mode-toggle')).toHaveAttribute('role', 'group');
      await expect(dialog.getByTestId('theme-mode-auto')).toHaveAttribute('aria-pressed', 'true');
      await expect(dialog.getByTestId('theme-mode-fixed')).toHaveAttribute('aria-pressed', 'false');
      await dialog.getByTestId('theme-mode-fixed').click();
      await expect(dialog.getByTestId('theme-mode-fixed')).toHaveAttribute('aria-pressed', 'true');
      await expect(dialog.getByTestId('theme-mode-auto')).toHaveAttribute('aria-pressed', 'false');
      await expect(dialog.getByTestId('theme-mode-fixed')).not.toHaveAttribute('role', 'radio');
      await expect(dialog.getByTestId('theme-mode-auto')).not.toHaveAttribute('role', 'radio');
      await expect(dialog.getByTestId('theme-active-badge')).toHaveText(
        'Fixed · Liquid Glass (Light)',
      );

      // Cycle through all 7 concrete palettes (testing dark first so Liquid Glass Light also triggers a change).
      const orderedPalettes: PaletteSpec[] = [
        ALL_PALETTES[1], // liquid-glass-dark
        ALL_PALETTES[0], // liquid-glass-light
        ALL_PALETTES[2], // atom-one-light
        ALL_PALETTES[3], // atom-one-dark
        ALL_PALETTES[4], // sakura-aqua-neko
        ALL_PALETTES[5], // terminal-forest
        ALL_PALETTES[6], // pure-oled-black
      ];

      for (const palette of orderedPalettes) {
        await dialog.getByTestId(palette.selectTestId).click();

        await expect(alicePage.locator('html')).toHaveAttribute('data-theme', palette.slug);
        await expect(dialog.getByTestId('theme-active-badge')).toHaveText(
          `Fixed · ${palette.label}`,
        );
        await expect(dialog.getByTestId('theme-mode-hint')).toHaveText(
          `Always uses ${palette.label} regardless of OS appearance.`,
        );
        await expect(dialog.getByTestId('theme-picker-toggle').locator('.theme-swatch')).toHaveAttribute(
          'data-swatch',
          palette.slug,
        );
        await expect(
          dialog.getByTestId('theme-picker-toggle').locator('.theme-disclosure-copy strong'),
        ).toHaveText(palette.label);

        const activeCard = dialog.getByTestId(`theme-card-${palette.cardId}`);
        await expect(activeCard).toHaveClass(/\bselected\b/);
        await expect(activeCard.locator('.theme-slot-badge.active')).toHaveText('Active');

        const expectedStorage = `v1|fixed|${palette.slug}|liquid-glass-light|liquid-glass-dark`;
        await expect
          .poll(async () => (await readDomTheme(alicePage)).storage)
          .toBe(expectedStorage);
        const state = await readDomTheme(alicePage);
        expect(state.dataTheme).toBe(palette.slug);
        expect(state.themeColor).toBe(palette.themeColor);
        expect(state.storage).toBe(expectedStorage);
        expect(state.colorScheme).toBe(palette.colorScheme);
        expect(state.bodyBg).toBe(palette.bodyBg);

        // Verify computed luminance and WCAG AA text readability against page background.
        const [bgR, bgG, bgB] = parseRgba(state.bodyBg);
        const [fgR, fgG, fgB] = parseRgba(state.bodyColor);
        const lum = relativeLuminance([bgR, bgG, bgB]);
        if (palette.colorScheme === 'light') {
          expect(lum, `${palette.slug} background luminance should be light`).toBeGreaterThan(0.7);
        } else {
          expect(lum, `${palette.slug} background luminance should be dark`).toBeLessThan(0.08);
        }
        const ratio = contrastRatio([fgR, fgG, fgB], [bgR, bgG, bgB]);
        expect(ratio, `${palette.slug} body text contrast ratio must meet WCAG AA`).toBeGreaterThanOrEqual(
          4.5,
        );

        // Verify theme-specific signature computed styles.
        if (palette.slug === 'pure-oled-black') {
          const sidebarBg = await alicePage
            .locator('.sidebar')
            .evaluate((el) => getComputedStyle(el).backgroundColor);
          expect(sidebarBg).toBe('rgb(0, 0, 0)');
        }
        if (palette.slug === 'sakura-aqua-neko') {
          const wallpaper = await alicePage.locator('.messages').evaluate((el) => {
            const s = getComputedStyle(el);
            return { backgroundImage: s.backgroundImage, backgroundSize: s.backgroundSize };
          });
          expect(wallpaper.backgroundImage).toContain('data:image/svg+xml');
          expect(wallpaper.backgroundSize).toBe('144px 144px');
        } else {
          const wallpaper = await alicePage
            .locator('.messages')
            .evaluate((el) => getComputedStyle(el).backgroundImage);
          expect(wallpaper).toBe('none');
        }

        await assertZeroInlineStylesInAppearance(dialog);
      }

      // Fixed mode must ignore OS colorScheme flips.
      await alicePage.emulateMedia({ colorScheme: 'light' });
      expect((await readDomTheme(alicePage)).dataTheme).toBe('pure-oled-black');
      await alicePage.emulateMedia({ colorScheme: 'dark' });
      expect((await readDomTheme(alicePage)).dataTheme).toBe('pure-oled-black');

      // Clicking Liquid Glass card body in Fixed mode from a non-LG theme adopts OS-matched variant
      // (`dark` -> `liquid-glass-dark`), and clicking it again after OS changes keeps that LG variant.
      await dialog.getByTestId('theme-select-liquid-glass').click();
      await expect(alicePage.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-dark');
      await expect(dialog.getByTestId('theme-lg-dark')).toHaveAttribute('aria-pressed', 'true');
      await expect(dialog.getByTestId('theme-lg-light')).toHaveAttribute('aria-pressed', 'false');

      await alicePage.emulateMedia({ colorScheme: 'light' });
      await dialog.getByTestId('theme-select-liquid-glass').click();
      await expect(alicePage.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-dark');

      await aliceGuard.assertClean();
      await bobGuard.assertClean();
    } finally {
      await aliceCtx.close();
      await bobCtx.close();
    }
  });

  test('supports System Auto polarity-aware pairing (Atom One Light + Pure OLED Black and Liquid Glass card/chips)', async ({
    page,
  }) => {
    const guard = await attachStrictGuards(page);
    await page.emulateMedia({ colorScheme: 'light' });
    await createVault(page, 'AliceAuto', TEST_PASSPHRASE, { signIn: false });

    const dialog = await openSettings(page);
    await assertThemePickerFolded(dialog, {
      swatch: 'liquid-glass-light',
      label: 'Liquid Glass (Light)',
    });
    await expandThemePicker(dialog);
    await expect(dialog.locator('.theme-mode-toggle')).toHaveAttribute('role', 'group');
    await expect(dialog.getByTestId('theme-mode-auto')).toHaveAttribute('aria-pressed', 'true');
    await expect(dialog.getByTestId('theme-mode-fixed')).toHaveAttribute('aria-pressed', 'false');

    // Pair Atom One Light (light slot) + Pure OLED Black (dark slot).
    await dialog.getByTestId('theme-select-atom-one-light').click();
    await dialog.getByTestId('theme-select-pure-oled-black').click();

    await expect(dialog.getByTestId('theme-card-atom-one-light')).toHaveClass(/\bselected-light\b/);
    await expect(
      dialog.getByTestId('theme-card-atom-one-light').locator('.theme-slot-badge.light'),
    ).toHaveText('Light');
    await expect(dialog.getByTestId('theme-card-pure-oled-black')).toHaveClass(/\bselected-dark\b/);
    await expect(
      dialog.getByTestId('theme-card-pure-oled-black').locator('.theme-slot-badge.dark'),
    ).toHaveText('Dark');

    await expect(dialog.getByTestId('theme-active-badge')).toHaveText('System · Atom One Light');
    await expect(dialog.getByTestId('theme-mode-hint')).toHaveText(
      'Light: Atom One Light · Dark: Pure OLED Black (OS: Light)',
    );
    const expectedAutoStorage = 'v1|auto|liquid-glass-light|atom-one-light|pure-oled-black';
    await expect
      .poll(async () => (await readDomTheme(page)).storage)
      .toBe(expectedAutoStorage);
    let state = await readDomTheme(page);
    expect(state.dataTheme).toBe('atom-one-light');
    expect(state.themeColor).toBe('#fafafa');
    expect(state.storage).toBe(expectedAutoStorage);

    // Flip OS to dark -> live switches to Pure OLED Black without reload.
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'pure-oled-black');
    await expect(dialog.getByTestId('theme-active-badge')).toHaveText('System · Pure OLED Black');
    await expect(dialog.getByTestId('theme-mode-hint')).toHaveText(
      'Light: Atom One Light · Dark: Pure OLED Black (OS: Dark)',
    );
    state = await readDomTheme(page);
    expect(state.themeColor).toBe('#000000');
    expect(state.bodyBg).toBe('rgb(0, 0, 0)');

    // Flip OS back to light -> live returns to Atom One Light.
    await page.emulateMedia({ colorScheme: 'light' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'atom-one-light');
    expect((await readDomTheme(page)).themeColor).toBe('#fafafa');

    // Liquid Glass Light chip updates ONLY the light slot while keeping Pure OLED Black as dark.
    await dialog.getByTestId('theme-lg-light').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-light');
    await expect(dialog.getByTestId('theme-lg-light')).toHaveAttribute('aria-pressed', 'true');
    await expect(dialog.getByTestId('theme-lg-dark')).toHaveAttribute('aria-pressed', 'false');
    await expect(dialog.getByTestId('theme-mode-hint')).toHaveText(
      'Light: Liquid Glass (Light) · Dark: Pure OLED Black (OS: Light)',
    );
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'pure-oled-black');

    // Liquid Glass Dark chip updates ONLY the dark slot while keeping Sakura Aqua Neko as light.
    await dialog.getByTestId('theme-select-sakura-aqua-neko').click();
    await dialog.getByTestId('theme-lg-dark').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-dark');
    await expect(dialog.getByTestId('theme-lg-dark')).toHaveAttribute('aria-pressed', 'true');
    await expect(dialog.getByTestId('theme-lg-light')).toHaveAttribute('aria-pressed', 'false');
    await expect(dialog.getByTestId('theme-mode-hint')).toHaveText(
      'Light: Sakura Aqua Neko · Dark: Liquid Glass (Dark) (OS: Dark)',
    );
    await page.emulateMedia({ colorScheme: 'light' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'sakura-aqua-neko');

    // Clicking the Liquid Glass card body in Auto pairs BOTH Light & Dark Liquid Glass slots.
    await dialog.getByTestId('theme-select-atom-one-light').click();
    await dialog.getByTestId('theme-select-pure-oled-black').click();
    await dialog.getByTestId('theme-select-liquid-glass').click();

    const lgCard = dialog.getByTestId('theme-card-liquid-glass');
    await expect(lgCard).toHaveClass(/\bselected-light\b/);
    await expect(lgCard).toHaveClass(/\bselected-dark\b/);
    await expect(lgCard.locator('.theme-slot-badge.light')).toHaveText('Light');
    await expect(lgCard.locator('.theme-slot-badge.dark')).toHaveText('Dark');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-light');

    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-dark');
    await expect(dialog.getByTestId('theme-active-badge')).toHaveText(
      'System · Liquid Glass (Dark)',
    );

    await assertZeroInlineStylesInAppearance(dialog);
    await guard.assertClean();
  });

  test('persists across reload with zero-flash pre-unlock and restores authoritative Vault theme if localStorage is cleared or tampered', async ({
    page,
  }) => {
    const guard = await attachStrictGuards(page);
    await page.emulateMedia({ colorScheme: 'light' });
    await createVault(page, 'AlicePersist', TEST_PASSPHRASE, { signIn: false });

    const dialog = await openSettings(page);
    await assertThemePickerFolded(dialog);
    await expandThemePicker(dialog);
    const revBefore = await readAnchorRevision(page);
    await dialog.getByTestId('theme-mode-fixed').click();
    await expect.poll(() => readAnchorRevision(page)).toBeGreaterThan(revBefore);

    const revAfterFixed = await readAnchorRevision(page);
    await dialog.getByTestId('theme-select-sakura-aqua-neko').click();
    // Wait for the Sakura Aqua Neko Vault v4 save to commit (anchor revision increments) and
    // mirror into `localStorage` strictly after durable persistence.
    await expect.poll(() => readAnchorRevision(page)).toBeGreaterThan(revAfterFixed);
    const expectedStorage = 'v1|fixed|sakura-aqua-neko|liquid-glass-light|liquid-glass-dark';
    await expect.poll(async () => (await readDomTheme(page)).storage).toBe(expectedStorage);
    await guard.assertClean();

    // 1. Reload directly -> locked screen immediately paints saved theme via init.js + localStorage.
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(
      page.locator('dialog.modal').getByRole('heading', { name: 'Unlock your vault' }),
    ).toBeVisible();
    const preUnlockState = await readDomTheme(page);
    expect(preUnlockState.dataTheme).toBe('sakura-aqua-neko');
    expect(preUnlockState.themeColor).toBe('#fff4f7');
    expect(preUnlockState.bodyBg).toBe('rgb(255, 244, 247)');

    // 2. Clear localStorage while locked -> reload falls back to default Liquid Glass on locked screen,
    //    then unlocking restores authoritative Sakura Aqua Neko from encrypted Vault AppState and
    //    re-syncs localStorage.
    await guard.assertClean();
    await page.evaluate((k) => window.localStorage.removeItem(k), THEME_STORAGE_KEY);
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(
      page.locator('dialog.modal').getByRole('heading', { name: 'Unlock your vault' }),
    ).toBeVisible();
    expect((await readDomTheme(page)).dataTheme).toBe('liquid-glass-light');
    expect((await readDomTheme(page)).themeColor).toBe('#eef3f9');

    await unlockVault(page, TEST_PASSPHRASE);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'sakura-aqua-neko');
    const restoredAfterClear = await readDomTheme(page);
    expect(restoredAfterClear.themeColor).toBe('#fff4f7');
    expect(restoredAfterClear.storage).toBe(expectedStorage);

    // 3. Tamper localStorage with a different valid theme while locked -> pre-unlock shows tampered
    //    mirror, then unlock restores authoritative Vault theme and repairs localStorage.
    await guard.assertClean();
    await lockVault(page);
    await page.evaluate(
      (k) =>
        window.localStorage.setItem(
          k,
          'v1|fixed|pure-oled-black|atom-one-light|pure-oled-black',
        ),
      THEME_STORAGE_KEY,
    );
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(
      page.locator('dialog.modal').getByRole('heading', { name: 'Unlock your vault' }),
    ).toBeVisible();
    expect((await readDomTheme(page)).dataTheme).toBe('pure-oled-black');

    await unlockVault(page, TEST_PASSPHRASE);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'sakura-aqua-neko');
    const restoredAfterTamper = await readDomTheme(page);
    expect(restoredAfterTamper.themeColor).toBe('#fff4f7');
    expect(restoredAfterTamper.storage).toBe(expectedStorage);

    // 4. Corrupt localStorage garbage fails closed to default pre-unlock, then Vault restores on unlock.
    await guard.assertClean();
    await lockVault(page);
    await page.evaluate(
      (k) => window.localStorage.setItem(k, 'v1|fixed|__proto__|invalid|garbage'),
      THEME_STORAGE_KEY,
    );
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(
      page.locator('dialog.modal').getByRole('heading', { name: 'Unlock your vault' }),
    ).toBeVisible();
    expect((await readDomTheme(page)).dataTheme).toBe('liquid-glass-light');

    await unlockVault(page, TEST_PASSPHRASE);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'sakura-aqua-neko');
    expect((await readDomTheme(page)).storage).toBe(expectedStorage);

    await guard.assertClean();
  });

  test('vault reset clears localStorage theme mirror and resets DOM back to default Liquid Glass System Auto', async ({
    page,
  }) => {
    const guard = await attachStrictGuards(page);
    await page.emulateMedia({ colorScheme: 'light' });
    await createVault(page, 'AliceReset', TEST_PASSPHRASE, { signIn: false });

    const dialog = await openSettings(page);
    await assertThemePickerFolded(dialog);
    await expandThemePicker(dialog);
    const revBefore = await readAnchorRevision(page);
    await dialog.getByTestId('theme-mode-fixed').click();
    await expect.poll(() => readAnchorRevision(page)).toBeGreaterThan(revBefore);

    const revAfterFixed = await readAnchorRevision(page);
    await dialog.getByTestId('theme-select-pure-oled-black').click();
    await expect.poll(() => readAnchorRevision(page)).toBeGreaterThan(revAfterFixed);
    const expectedResetStorage =
      'v1|fixed|pure-oled-black|liquid-glass-light|liquid-glass-dark';
    await expect.poll(async () => (await readDomTheme(page)).storage).toBe(expectedResetStorage);
    await dialog.getByRole('button', { name: 'Close', exact: true }).click();
    await expect(dialog).not.toHaveAttribute('open', '');

    await lockVault(page);
    expect((await readDomTheme(page)).dataTheme).toBe('pure-oled-black');
    expect((await readDomTheme(page)).storage).toBe(expectedResetStorage);

    const modal = page.locator('dialog.modal');
    // 1st click arms ConfirmGuard without clearing theme mirror yet.
    await modal.getByRole('button', { name: 'Forgot it: start over', exact: true }).click();
    const confirmBtn = modal.getByRole('button', {
      name: 'Delete it all, for good?',
      exact: true,
    });
    await expect(confirmBtn).toBeVisible();
    expect((await readDomTheme(page)).storage).not.toBeNull();

    // 2nd click destroys vault, clears localStorage mirror, and restores default Liquid Glass Auto.
    await confirmBtn.click();
    await expect(modal.getByRole('heading', { name: 'Create your vault' })).toBeVisible();

    const afterReset = await readDomTheme(page);
    expect(afterReset.storage).toBeNull();
    expect(afterReset.dataTheme).toBe('liquid-glass-light');
    expect(afterReset.themeColor).toBe('#eef3f9');

    // Confirm System Auto live tracking is restored after vault reset.
    await page.emulateMedia({ colorScheme: 'dark' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'liquid-glass-dark');
    expect((await readDomTheme(page)).themeColor).toBe('#0f1520');

    await guard.assertClean();
  });

  test('renders 3-column desktop (1280x800) and 2-column mobile (390x844) Settings grids with pinned Close button on scroll and zero horizontal overflow', async ({
    browser,
  }) => {
    const viewports = [
      { label: 'desktop', width: 1280, height: 800, expectedCols: 3 },
      { label: 'mobile', width: 390, height: 844, expectedCols: 2 },
    ] as const;

    for (const vp of viewports) {
      const ctx = await browser.newContext({
        viewport: { width: vp.width, height: vp.height },
        colorScheme: 'light',
      });
      const page = await ctx.newPage();

      try {
        const guard = await attachStrictGuards(page);
        await createVault(page, `User-${vp.label}`, TEST_PASSPHRASE, { signIn: false });
        const dialog = await openSettings(page);

        // Starts folded with pinned upper-right Close button immediately accessible.
        await assertThemePickerFolded(dialog, {
          swatch: 'liquid-glass-light',
          label: 'Liquid Glass (Light)',
        });
        await assertPinnedHeaderCloseButton(dialog, vp, `${vp.label} folded`);

        await expandThemePicker(dialog);
        const closeBeforeScroll = await assertPinnedHeaderCloseButton(
          dialog,
          vp,
          `${vp.label} expanded top`,
        );

        const metrics = await dialog.evaluate((el) => {
          const grid = el.querySelector<HTMLElement>('[data-testid="theme-grid"]');
          const section = el.querySelector<HTMLElement>('[data-testid="appearance-section"]');
          const form = el.querySelector<HTMLElement>('form.settings-form');
          const header = el.querySelector<HTMLElement>('.settings-header');
          const body = el.querySelector<HTMLElement>('.settings-body');
          if (!grid || !section || !form || !header || !body) {
            throw new Error('Missing expected Settings appearance elements');
          }
          const gridCols = getComputedStyle(grid)
            .gridTemplateColumns.trim()
            .split(/\s+/)
            .filter(Boolean).length;
          const cards = Array.from(grid.querySelectorAll<HTMLElement>('.theme-card'));
          const cardRects = cards.map((card) => {
            const r = card.getBoundingClientRect();
            return {
              id: card.getAttribute('data-theme-card'),
              left: Math.round(r.left),
              right: Math.round(r.right),
              top: Math.round(r.top),
              width: Math.round(r.width),
              overflowX: card.scrollWidth - card.clientWidth,
            };
          });
          const modalRect = el.getBoundingClientRect();
          const chips = Array.from(
            el.querySelectorAll<HTMLElement>('[data-testid="theme-card-liquid-glass"] .theme-chip'),
          );
          const lgRect = cards[0].getBoundingClientRect();
          const chipsInsideCard = chips.every((chip) => {
            const r = chip.getBoundingClientRect();
            return r.left >= lgRect.left - 1 && r.right <= lgRect.right + 1 && r.width > 0;
          });
          return {
            gridCols,
            modalWidth: modalRect.width,
            viewportWidth: window.innerWidth,
            modalOverflowX: el.scrollWidth - el.clientWidth,
            formOverflowX: form.scrollWidth - form.clientWidth,
            headerOverflowX: header.scrollWidth - header.clientWidth,
            bodyOverflowX: body.scrollWidth - body.clientWidth,
            sectionOverflowX: section.scrollWidth - section.clientWidth,
            docOverflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            cardRects,
            chipsInsideCard,
          };
        });

        expect(metrics.gridCols, `${vp.label} theme-grid column count`).toBe(vp.expectedCols);
        expect(metrics.cardRects).toHaveLength(6);
        expect(metrics.modalWidth, `${vp.label} modal fits viewport`).toBeLessThanOrEqual(
          metrics.viewportWidth,
        );
        expect(metrics.modalOverflowX, `${vp.label} modal horizontal overflow`).toBeLessThanOrEqual(1);
        expect(metrics.formOverflowX, `${vp.label} form horizontal overflow`).toBeLessThanOrEqual(1);
        expect(metrics.headerOverflowX, `${vp.label} header horizontal overflow`).toBeLessThanOrEqual(1);
        expect(metrics.bodyOverflowX, `${vp.label} body horizontal overflow`).toBeLessThanOrEqual(1);
        expect(metrics.sectionOverflowX, `${vp.label} appearance section overflow`).toBeLessThanOrEqual(1);
        expect(metrics.docOverflowX, `${vp.label} document horizontal overflow`).toBeLessThanOrEqual(1);
        expect(metrics.chipsInsideCard, `${vp.label} Liquid Glass chips fit inside card`).toBe(true);

        for (const card of metrics.cardRects) {
          expect(card.width, `${vp.label} card ${card.id} width`).toBeGreaterThan(100);
          expect(card.overflowX, `${vp.label} card ${card.id} horizontal overflow`).toBeLessThanOrEqual(1);
        }

        // Verify distinct visual rows match expected grid packing (2 rows on desktop, 3 rows on mobile).
        const uniqueRows = new Set(metrics.cardRects.map((c) => Math.round(c.top / 20)));
        expect(uniqueRows.size, `${vp.label} visual card row count`).toBe(6 / vp.expectedCols);

        // Verify theme switching works cleanly on this viewport too.
        await dialog.getByTestId('theme-mode-fixed').click();
        await dialog.getByTestId('theme-select-sakura-aqua-neko').click();
        await expect(page.locator('html')).toHaveAttribute('data-theme', 'sakura-aqua-neko');

        await assertZeroInlineStylesInAppearance(dialog);

        // Scroll `.settings-body` to the bottom with the picker expanded and verify `[data-testid="settings-close"]`
        // remains pinned at the top-right inside the viewport and closes Settings without scrolling back up.
        const scrollState = await dialog.evaluate((el) => {
          const body = el.querySelector<HTMLElement>('.settings-body');
          if (!body) throw new Error('Missing .settings-body');
          body.scrollTop = body.scrollHeight;
          return {
            dialogScrollTop: el.scrollTop,
            scrollTop: body.scrollTop,
            clientHeight: body.clientHeight,
            scrollHeight: body.scrollHeight,
          };
        });
        expect(
          scrollState.scrollHeight,
          `${vp.label} expanded settings-body must overflow vertically to exercise scrolling`,
        ).toBeGreaterThan(scrollState.clientHeight);
        expect(scrollState.scrollTop, `${vp.label} settings-body scrolled down`).toBeGreaterThan(0);
        expect(
          scrollState.scrollTop + scrollState.clientHeight,
          `${vp.label} settings-body reached bottom`,
        ).toBeGreaterThanOrEqual(scrollState.scrollHeight - 2);
        expect(scrollState.dialogScrollTop, `${vp.label} outer dialog did not scroll`).toBe(0);

        const closeAfterScroll = await assertPinnedHeaderCloseButton(
          dialog,
          vp,
          `${vp.label} expanded bottom`,
        );
        expect(
          Math.abs(closeAfterScroll.y - closeBeforeScroll.y),
          `${vp.label} Close button y position unchanged when scrolled to bottom`,
        ).toBeLessThanOrEqual(1);
        expect(
          Math.abs(closeAfterScroll.x - closeBeforeScroll.x),
          `${vp.label} Close button x position unchanged when scrolled to bottom`,
        ).toBeLessThanOrEqual(1);

        // Close Settings directly from the scrolled state without scrolling back up.
        await dialog.getByTestId('settings-close').click();
        await expect(dialog).not.toHaveAttribute('open', '');

        // Reopening Settings starts folded again on this viewport too.
        const reopened = await openSettings(page);
        await assertThemePickerFolded(reopened, {
          swatch: 'sakura-aqua-neko',
          label: 'Sakura Aqua Neko',
        });
        await reopened.getByTestId('settings-close').click();
        await expect(reopened).not.toHaveAttribute('open', '');

        await guard.assertClean();
      } finally {
        await ctx.close();
      }
    }
  });

  test('parser-blocking init.js paints saved dark theme under light OS before body exists or WASM loads (M1 + diff P2-13)', async ({
    browser,
  }) => {
    const ctx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'light',
    });
    // Record the exact document timing when `html[data-theme]` is stamped BEFORE `<body>` parses!
    await ctx.addInitScript((storageKey: string) => {
      try {
        window.localStorage.setItem(
          storageKey,
          'v1|fixed|pure-oled-black|liquid-glass-light|liquid-glass-dark',
        );
      } catch {
        // Ignore on about:blank before origin is established.
      }
      const events: Array<{ readyState: string; hasBody: boolean; theme: string | null }> = [];
      (window as unknown as { __e2eThemeBootEvents?: typeof events }).__e2eThemeBootEvents =
        events;
      const obs = new MutationObserver(() => {
        events.push({
          readyState: document.readyState,
          hasBody: Boolean(document.body),
          theme: document.documentElement.getAttribute('data-theme'),
        });
      });
      obs.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-theme'],
      });
    }, THEME_STORAGE_KEY);
    const page = await ctx.newPage();
    let releaseAppBundle: (() => void) | null = null;
    const appBundleGate = new Promise<void>((resolve) => {
      releaseAppBundle = resolve;
    });
    let heldAppBundle = false;
    const holdAppBundle = async (route: import('@playwright/test').Route) => {
      heldAppBundle = true;
      await appBundleGate;
      await route.continue().catch(() => {});
    };

    try {
      // Hold the main JS bundle so Rust/WASM cannot mount yet; parser-blocking `init-*.js`
      // MUST stamp `data-theme="pure-oled-black"` while `document.readyState === "loading"` and
      // BEFORE `document.body` even exists!
      await ctx.route('**/assets/e2ee_chat_web-*.js', holdAppBundle);
      await page.goto('/', { waitUntil: 'domcontentloaded' });
      await expect.poll(() => heldAppBundle).toBe(true);

      const bootEvents = await page.evaluate(
        () =>
          (
            window as unknown as {
              __e2eThemeBootEvents?: Array<{
                readyState: string;
                hasBody: boolean;
                theme: string | null;
              }>;
            }
          ).__e2eThemeBootEvents ?? [],
      );
      expect(
        bootEvents.some(
          (e) => e.theme === 'pure-oled-black' && e.readyState === 'loading' && !e.hasBody,
        ),
        `M1: data-theme must be stamped while document is loading before <body> parses (got ${JSON.stringify(bootEvents)})`,
      ).toBe(true);

      // Confirm Rust has not mounted any modal yet (boot-fallback is still in DOM).
      await expect(page.locator('#boot-fallback')).toBeAttached();
      const earlyState = await readDomTheme(page);
      expect(earlyState.dataTheme).toBe('pure-oled-black');
      expect(earlyState.themeColor).toBe('#000000');
      expect(earlyState.bodyBg).toBe('rgb(0, 0, 0)');

      // Release main app bundle and verify clean mount.
      await ctx.unroute('**/assets/e2ee_chat_web-*.js', holdAppBundle);
      releaseAppBundle?.();
      await expect(
        page.locator('dialog.modal').getByRole('heading', { name: 'Create your vault' }),
      ).toBeVisible();
    } finally {
      await ctx.unroute('**/assets/e2ee_chat_web-*.js', holdAppBundle).catch(() => {});
      releaseAppBundle?.();
      await ctx.close();
    }
  });

  test('forced-colors high-contrast mode preserves system colors on privacy switch across hover and focus (M6 + diff P2-12)', async ({
    browser,
  }) => {
    const ctx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'dark',
      forcedColors: 'active',
      reducedMotion: 'reduce',
    });
    const page = await ctx.newPage();
    try {
      const guard = await attachStrictGuards(page);
      await createVault(page, 'AliceHC', TEST_PASSPHRASE, { signIn: false });
      const dialog = await openSettings(page);

      const switchRow = dialog.locator('label.switch-row').first();
      const checkbox = switchRow.locator('input[type="checkbox"]');
      const track = switchRow.locator('.switch-track');
      await expect(switchRow).toBeVisible();
      await expect(checkbox).toBeEnabled();

      const readTrackBg = () => track.evaluate((el) => getComputedStyle(el).backgroundColor);

      await page.mouse.move(0, 0);
      const uncheckedBg = await readTrackBg();
      await switchRow.hover();
      expect(await readTrackBg()).toBe(uncheckedBg);

      await checkbox.focus();
      await expect(checkbox).toBeFocused();
      await switchRow.click();
      await expect(checkbox).toBeChecked();
      await expect(checkbox).toBeEnabled();

      // Move pointer completely away before sampling unhovered checked state, then hover and verify
      // hovering keeps the exact same system `Highlight` color (never leaking `--accent-fill-hover`,
      // without touching inline styles under strict `style-src 'self'` CSP!).
      await page.mouse.move(0, 0);
      await expect.poll(readTrackBg).not.toBe(uncheckedBg);
      const checkedUnhoveredBg = await readTrackBg();
      await switchRow.hover();
      expect(await readTrackBg()).toBe(checkedUnhoveredBg);

      await dialog.getByTestId('settings-close').click();
      await expect(dialog).not.toHaveAttribute('open', '');
      await guard.assertClean();
    } finally {
      await ctx.close();
    }
  });

  test('real mobile touch contexts enforce coarse pointer, no autofocus, Enter newline vs tap Send, and landscape ergonomics (M10)', async ({
    browser,
  }) => {
    const mobileCtx = await browser.newContext({
      viewport: { width: 390, height: 844 },
      hasTouch: true,
      isMobile: true,
      colorScheme: 'light',
    });
    const peerCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'light',
    });
    const mobilePage = await mobileCtx.newPage();
    const peerPage = await peerCtx.newPage();

    try {
      const guard = await attachStrictGuards(mobilePage);
      const isCoarse = await mobilePage.evaluate(
        () => window.matchMedia('(hover: none) and (pointer: coarse)').matches,
      );
      expect(isCoarse, 'M10: touch mobile context must match coarse pointer media query').toBe(true);

      await establishChat(mobilePage, peerPage, 'AliceTouch', 'BobPeer');

      // Opening a chat on touch devices must NOT autofocus the composer textarea.
      const composer = mobilePage.locator('.composer textarea');
      await expect(composer).toBeVisible();
      await expect(composer).toHaveAttribute('enterkeyhint', 'enter');
      await expect(composer).not.toBeFocused();

      // Plain Enter inserts a newline rather than submitting; tapping Send submits exactly once.
      await composer.tap();
      await composer.type('Line one');
      await mobilePage.keyboard.press('Enter');
      await composer.type('Line two');
      expect(await composer.inputValue()).toBe('Line one\nLine two');
      await expect(peerPage.locator('.messages .bubble', { hasText: 'Line one' })).toHaveCount(0);

      await mobilePage.getByRole('button', { name: 'Send', exact: true }).tap();
      await expect(
        peerPage.locator('.messages .bubble', { hasText: 'Line one' }),
      ).toHaveCount(1);

      // Verify zero horizontal overflow across 320px portrait, 420px portrait, and 667x375 landscape.
      for (const vp of [
        { width: 320, height: 568 },
        { width: 420, height: 844 },
        { width: 667, height: 375 },
      ]) {
        await mobilePage.setViewportSize(vp);
        const overflow = await mobilePage.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        expect(overflow, `zero horizontal overflow at ${vp.width}x${vp.height}`).toBeLessThanOrEqual(1);
      }

      // Navigate back to the chat list so the mobile sidebar Settings button is visible (`diff P1-5`),
      // then open Settings in short landscape and verify pinned Close stays visible and tappable.
      await mobilePage.getByRole('button', { name: 'Back to the chats' }).tap();
      const dialog = await openSettings(mobilePage);
      const closeBtn = dialog.getByTestId('settings-close');
      await expect(closeBtn).toBeVisible();
      await closeBtn.tap();
      await expect(dialog).not.toHaveAttribute('open', '');

      await guard.assertClean();
    } finally {
      await mobileCtx.close();
      await peerCtx.close();
    }
  });
});
