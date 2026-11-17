import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

/**
 * Password recovery through the real UI. The token exchange itself is covered by
 * the backend suite; here the point is that the pages behave, stay neutral and
 * never leave the token in the address bar.
 */
test.describe('password recovery', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('the sign in page links to the recovery form and the form answers neutrally', async ({ page }) => {
    await page.goto('/login');
    const link = page.getByRole('link', { name: 'Forgot password?' });
    const switchAccount = page.getByRole('button', { name: 'Sign in with another account' });
    // Demo mode loads the seeded account picker asynchronously; wait until either
    // the picker or the credential form is on screen before choosing.
    await expect.poll(async () => (await switchAccount.isVisible()) || (await link.isVisible())).toBe(true);
    if (await switchAccount.isVisible()) await switchAccount.click();
    await expect(link).toBeVisible();
    await link.click();

    await expect(page).toHaveURL(/\/forgot-password/);
    await expect(page.getByRole('heading', { level: 2, name: 'Reset your password' })).toBeVisible();

    // Client side validation runs before any request.
    await page.locator('#forgot-email').fill('not-an-email');
    await page.getByRole('button', { name: 'Send reset link' }).click();
    await expect(page.getByRole('alert')).toContainText('Enter a valid email address');

    await page.locator('#forgot-email').fill('nobody@example.test');
    await page.getByRole('button', { name: 'Send reset link' }).click();
    await expect(page.getByRole('status')).toContainText('If an eligible account exists, password reset instructions will be sent.');
    await expect(page.getByRole('link', { name: 'Back to sign in' })).toBeVisible();
  });

  test('the reset page reads the token, drops it from the address bar and reports a rejected link', async ({ page }) => {
    await page.route('**/api/auth/password/reset', (route) => route.fulfill({
      status: 400,
      contentType: 'application/json',
      body: JSON.stringify({ error: { code: 'password_reset_expired', message: 'This reset link has expired. Request a new one.' } }),
    }));

    await page.goto('/reset-password?token=expired-token-value-000000000');
    await expect(page.getByRole('heading', { level: 2, name: 'Choose a new password' })).toBeVisible();
    // The token is removed from the visible URL immediately.
    await expect(page).toHaveURL(/\/reset-password$/);

    await page.locator('#new-password').fill('Rebuilt#2026');
    await page.locator('#confirm-password').fill('Rebuilt#2026');
    await page.getByRole('button', { name: 'Set new password' }).click();
    await expect(page.getByRole('alert')).toContainText('This reset link has expired');
  });

  test('an unknown token is reported as invalid, separately from an expired one', async ({ page }) => {
    await page.route('**/api/auth/password/reset', (route) => route.fulfill({
      status: 400,
      contentType: 'application/json',
      body: JSON.stringify({ error: { code: 'password_reset_invalid', message: 'This reset link is not valid.' } }),
    }));

    await page.goto('/reset-password?token=unknown-token-value-0000000000');
    await page.locator('#new-password').fill('Rebuilt#2026');
    await page.locator('#confirm-password').fill('Rebuilt#2026');
    await page.getByRole('button', { name: 'Set new password' }).click();
    await expect(page.getByRole('alert')).toContainText('This reset link is not valid.');

    // A link with no token at all never offers the form.
    await page.goto('/reset-password');
    await expect(page.getByText('This password reset link is not valid.')).toBeVisible();
    await expect(page.locator('#new-password')).toHaveCount(0);
  });

  test('a mismatched confirmation is rejected before the request leaves the browser', async ({ page }) => {
    let requests = 0;
    await page.route('**/api/auth/password/reset', (route) => { requests += 1; return route.fulfill({ status: 200, body: '{"data":{"reset":true}}', contentType: 'application/json' }); });

    await page.goto('/reset-password?token=some-token-value-00000000000');
    await page.locator('#new-password').fill('Rebuilt#2026');
    await page.locator('#confirm-password').fill('Different#2026');
    await page.getByRole('button', { name: 'Set new password' }).click();
    await expect(page.getByRole('alert')).toContainText('The two passwords do not match');
    expect(requests, 'no request is sent when the two fields differ').toBe(0);

    await page.locator('#new-password').fill('short');
    await page.locator('#confirm-password').fill('short');
    await page.getByRole('button', { name: 'Set new password' }).click();
    await expect(page.getByRole('alert')).toContainText('Use at least 10 characters');
    expect(requests).toBe(0);
  });

  test('a successful reset confirms, offers sign in and stays accessible', async ({ page }) => {
    await page.route('**/api/auth/password/reset', (route) => route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify({ data: { reset: true } }),
    }));

    await page.goto('/reset-password?token=accepted-token-value-0000000000');
    await page.locator('#new-password').fill('Rebuilt#2026');
    await page.locator('#confirm-password').fill('Rebuilt#2026');
    await page.getByRole('button', { name: 'Set new password' }).click();

    await expect(page.getByRole('heading', { level: 2, name: 'Password changed' })).toBeVisible();
    await expect(page.getByText('Every existing session was signed out.')).toBeVisible();

    const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    const serious = results.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
    expect(serious.map((v) => `${v.id}: ${v.help}`)).toEqual([]);

    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page).toHaveURL(/\/login/);
  });

  test('the recovery pages fit a phone viewport without horizontal overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    for (const path of ['/forgot-password', '/reset-password?token=phone-token-value-000000000000']) {
      await page.goto(path);
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `horizontal overflow on ${path}`).toBeLessThanOrEqual(1);
    }
  });
});
