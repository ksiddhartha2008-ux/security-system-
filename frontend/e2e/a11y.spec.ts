import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const ROUTES: { path: string }[] = [
  { path: '/overview' },
  { path: '/trishield' },
  { path: '/monitoring' },
  { path: '/assets' },
  { path: '/data-protection' },
  { path: '/websites' },
  { path: '/incidents' },
  { path: '/investigations' },
  { path: '/threat-intel' },
  { path: '/detections' },
  { path: '/phishing' },
  { path: '/vulnerabilities' },
  { path: '/network' },
  { path: '/forensics' },
  { path: '/automation' },
  { path: '/reports' },
  { path: '/simulations' },
  { path: '/settings' },
];
/**
 * Entrance animations fade rows in. Scanning mid fade blends the text into the
 * surface and reports a contrast failure for colours that pass once settled:
 * axe sampled #447a60 on #e6eee8 (4.22:1), which is the theme pair #2F6B4F on
 * #E3EDE6 (5.25:1) at about 88 percent opacity. Wait for finite animations to
 * finish before the scan; infinite ambient motion is ignored.
 */
async function settle(page: import('@playwright/test').Page) {
  await page.evaluate(async () => {
    const deadline = Date.now() + 5000;
    let quiet = 0;
    while (Date.now() < deadline) {
      const running = document.getAnimations().filter((animation) => {
        const timing = animation.effect?.getComputedTiming?.();
        return animation.playState === 'running' && Boolean(timing) && timing.iterations !== Infinity;
      });
      if (!running.length) {
        quiet += 1;
        if (quiet >= 2) return;
        await new Promise((resolve) => setTimeout(resolve, 150));
        continue;
      }
      quiet = 0;
      await Promise.race([
        Promise.all(running.map((animation) => animation.finished.catch(() => undefined))),
        new Promise((resolve) => setTimeout(resolve, 300)),
      ]);
    }
  });
}

/** Serious and critical violations fail; moderate and minor are listed in the report. */
async function scan(page: import('@playwright/test').Page, label: string) {
  await settle(page);
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  const violations = results.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
  const summary = violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    nodes: v.nodes.length,
    help: v.help,
    targets: v.nodes.slice(0, 3).map((n) => n.target.join(' ')),
    data: v.nodes.slice(0, 2).map((n) => n.any?.[0]?.data ?? null),
  }));
  await test.info().attach(`axe-${label}.json`, {
    body: JSON.stringify({ label, violations: summary }, null, 2),
    contentType: 'application/json',
  });
  expect(summary, `serious or critical axe violations on ${label}`).toEqual([]);
}

test.describe('accessibility', () => {
  for (const theme of ['dark', 'light'] as const) {
    for (const route of ROUTES) {
      test(`${route.path} has no serious violations in ${theme}`, async ({ page }) => {
        await page.goto(route.path);
        await page.evaluate((value) => window.localStorage.setItem('sf-theme', value), theme);
        await page.reload();
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
        await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scan(page, `${route.path.replace('/', '') || 'root'}-${theme}`);
      });
    }
  }

  test('the TriShield setup center is accessible in both themes', async ({ page }) => {
    for (const theme of ['dark', 'light'] as const) {
      await page.goto('/trishield');
      await page.evaluate((value) => window.localStorage.setItem('sf-theme', value), theme);
      await page.reload();
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      await page.getByRole('tab', { name: 'Integrations' }).click();
      await expect(page.getByRole('heading', { name: 'Linux nftables' })).toBeVisible();
      // The tab panel fades in. Scanning mid animation blends the text with the
      // surface and produces false contrast failures, so wait for settle.
      await page.locator('.tab-panel').evaluate(async (element) => {
        await Promise.all(element.getAnimations().map((animation) => animation.finished));
      });
      await page.waitForLoadState('networkidle');
      await scan(page, `trishield-integrations-${theme}`);
    }
  });

  test('the public verification page is accessible in both themes', async ({ page }) => {
    for (const theme of ['dark', 'light'] as const) {
      await page.goto('/verify-email?token=invalid-token-value-000000000000');
      await page.evaluate((value) => window.localStorage.setItem('sf-theme', value), theme);
      await page.reload();
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      await expect(page.getByText('Link not accepted')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await scan(page, `verify-email-${theme}`);
    }
  });

  test('the account recovery pages are accessible in both themes', async ({ page }) => {
    for (const theme of ['dark', 'light'] as const) {
      for (const path of ['/forgot-password', '/reset-password?token=invalid-token-value-000000000000']) {
        await page.goto(path);
        await page.evaluate((value) => window.localStorage.setItem('sf-theme', value), theme);
        await page.reload();
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
        await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
        await page.waitForLoadState('networkidle');
        await scan(page, `${path.split('?')[0].replace('/', '')}-${theme}`);
      }
    }
  });

  test('the skip link is first and moves focus into the main region', async ({ page }) => {
    await page.goto('/overview');
    await page.waitForLoadState('networkidle');
    await page.keyboard.press('Tab');
    const skip = page.locator('[data-testid="skip-to-content"]');
    await expect(skip).toBeFocused();
    await skip.press('Enter');
    await expect(page.locator('#astryx-app-shell-main')).toBeFocused();
  });

  test('dialogs move focus inside and close with Escape', async ({ page }) => {
    await page.goto('/reports');
    await page.getByRole('button', { name: 'Generate report' }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    const focusInside = await dialog.evaluate((node) => node.contains(document.activeElement));
    expect(focusInside).toBe(true);
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
  });

  test('the public landing page has no serious violations in both themes', async ({ page }) => {
    for (const theme of ['dark', 'light'] as const) {
      await page.goto('/');
      await page.evaluate((value) => window.localStorage.setItem('sf-theme', value), theme);
      await page.reload();
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      await page.waitForLoadState('networkidle');
      await scan(page, `landing-${theme}`);
    }
  });

  test('the landing navigation opens at mobile width', async ({ page }) => {
    await page.setViewportSize({ width: 488, height: 800 });
    await page.goto('/');
    await page.getByRole('button', { name: 'Open navigation' }).click();
    await expect(page.locator('#lp-mobile-nav')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Close navigation' })).toHaveAttribute('aria-expanded', 'true');
  });

  test('the website detail tabs are accessible in both themes', async ({ page, request }) => {
    const response = await request.get('/api/v1/websites');
    const body = await response.json();
    let id = body?.data?.[0]?.id;
    if (!id) {
      const state = await request.storageState();
      const csrf = state.cookies.find((cookie) => cookie.name === 'sf_csrf')?.value;
      const created = await request.post('/api/v1/websites', {
        data: { url: `https://a11y-${Date.now()}.example.test/` },
        headers: csrf ? { 'x-csrf-token': csrf } : {},
      });
      if (created.ok()) id = (await created.json())?.data?.site?.id;
    }
    test.skip(!id, 'no website could be created for the detail scan');
    for (const theme of ['dark', 'light'] as const) {
      await page.goto(`/websites/${id}`);
      await page.evaluate((value) => window.localStorage.setItem('sf-theme', value), theme);
      await page.reload();
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      await page.waitForLoadState('networkidle');
      await scan(page, `website-detail-${theme}`);
    }
  });

  test('the active tab marker moves and arrow keys change the tab', async ({ page }) => {
    await page.goto('/settings');
    // The active marker is the selected tab's underline. Tabs.tsx still measures and
    // positions a pill element, but it is deliberately not drawn, so the underline is
    // the affordance that carries the state.
    const integrations = page.getByRole('tab', { name: 'Integrations' });
    const auditLog = page.getByRole('tab', { name: 'Audit log' });
    await integrations.click();
    await expect(integrations).toHaveAttribute('aria-selected', 'true');
    await expect(integrations).toHaveClass(/active/);
    await expect(page.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', /settings-tab-integrations/);
    await integrations.focus();
    await page.keyboard.press('ArrowRight');
    await expect(auditLog).toBeFocused();
    await expect(auditLog).toHaveAttribute('aria-selected', 'true');
    await expect(auditLog).toHaveClass(/active/);
    await expect(integrations).not.toHaveClass(/active/);
  });

  test('the theme choice survives a reload without a flash of the other theme', async ({ page }) => {
    await page.goto('/settings');
    await page.getByRole('button', { name: /account menu/i }).click();
    await page.getByRole('button', { name: 'Light' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    const stored = await page.evaluate(() => window.localStorage.getItem('sf-theme'));
    expect(stored).toBe('light');
  });

  test('system mode follows the operating system preference', async ({ page }) => {
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.goto('/overview');
    await page.getByRole('button', { name: /account menu/i }).click();
    await page.getByRole('button', { name: 'System' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await page.emulateMedia({ colorScheme: 'light' });
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  });
});
