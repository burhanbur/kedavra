import { expect, test } from '@playwright/test'

const e2eUser = process.env.E2E_IDENTIFIER
const e2ePass = process.env.E2E_PASSWORD
const e2eTarget = process.env.E2E_LAB_URL ?? 'http://127.0.0.1:8090/judol-keyword'

test.describe('Kedavra full scan & remediation flow against lab/', () => {
  test.skip(!e2eUser || !e2ePass, 'E2E_IDENTIFIER and E2E_PASSWORD are required for live full-stack E2E')

  test('login -> create lab asset -> run safe scan -> inspect judol & header findings -> dashboard & rules', async ({
    page,
  }) => {
    const pageErrors: string[] = []
    page.on('pageerror', (err) => pageErrors.push(err.message))

    // 1. Login
    await page.goto('/login')
    await page.getByLabel(/username or email/i).fill(e2eUser!)
    await page.getByLabel(/password/i).fill(e2ePass!)
    await page.getByRole('button', { name: /sign in/i }).click()
    await expect(page).toHaveURL(/\/dashboard/, { timeout: 15_000 })

    // 2. Register lab asset
    await page.getByRole('link', { name: /tambah website/i }).click()
    await expect(page).toHaveURL(/\/assets\/new/)
    await page.locator('#asset-name').fill('Lab Anti-Judol E2E')
    await page.locator('#asset-url').fill(e2eTarget)
    await page.locator('#asset-environment').selectOption('lab')
    await page.locator('#asset-stack').selectOption('laravel')
    await page.locator('#asset-proxy').selectOption('nginx')
    await page.locator('form button[type="submit"]').click()

    await expect(page).toHaveURL(/\/assets\/[0-9a-f-]+/, { timeout: 15_000 })
    await expect(
      page.getByRole('heading', { name: 'Lab Anti-Judol E2E' }),
    ).toBeVisible()

    // 3. Trigger safe scan and wait for live polling to complete
    await page.getByRole('tab', { name: /scan keamanan/i }).click()
    await page.locator('#scan-profile-select').selectOption('safe')
    await page.getByRole('button', { name: /mulai scan/i }).click()

    await expect(page.getByText('Selesai', { exact: true }).first()).toBeVisible({
      timeout: 30_000,
    })
    await expect(page.getByText('Deteksi Konten Judol & Spam')).toBeVisible()

    // 4. Open findings tab and inspect plain-Indonesian playbook for JUDOL_CONTENT_DETECTED
    await page.getByRole('tab', { name: /temuan/i }).click()
    await page
      .getByRole('link', {
        name: /indikasi sisipan konten judol atau spam pada halaman/i,
      })
      .first()
      .click()

    await expect(page).toHaveURL(/\/findings\/[0-9a-f-]+/, { timeout: 15_000 })
    await expect(page.getByRole('heading', { name: 'Apa yang salah?' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Kenapa bahaya?' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Cara benerinnya?' })).toBeVisible()
    await expect(page.getByText('Automated')).toBeVisible()
    await expect(page.getByText(/Panduan Laravel/i)).toBeVisible()
    await expect(page.getByText(/Panduan Proxy \(Nginx\)/i)).toBeVisible()
    await expect(page.getByText(/content_text_hash/)).toBeVisible()

    // 5. Verify dashboard & keyword rules pages
    await page.getByRole('link', { name: 'Dashboard' }).click()
    await expect(page).toHaveURL(/\/dashboard/)
    await expect(page.getByText('Lab Anti-Judol E2E')).toBeVisible()
    await expect(page.getByText(/Perlu Cek/)).toBeVisible()

    await page.getByRole('link', { name: 'Temuan', exact: true }).click()
    await expect(page).toHaveURL(/\/findings/)
    const owaspReq = page.waitForRequest((req) => { try { const u = new URL(req.url()); return u.pathname.endsWith('/api/v1/findings') && u.searchParams.get('owasp_category') === 'A08:2025' } catch { return false } })
    await page.getByLabel('Filter OWASP').selectOption('A08:2025')
    await owaspReq
    await expect(page.getByRole('link', { name: /indikasi sisipan konten judol atau spam pada halaman/i }).first()).toBeVisible()

    await page.getByRole('link', { name: 'Kamus Judol' }).click()
    await expect(page).toHaveURL(/\/rules\/keywords/)
    await expect(page.getByText('slot gacor')).toBeVisible()

    expect(pageErrors).toEqual([])
  })
})
