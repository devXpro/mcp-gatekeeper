import { render } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { loadQR, QR } from './qr'

vi.mock('./qrcode', () => {
  throw new Error('Failed to fetch dynamically imported module')
})

it('a QR code whose file does not load takes nothing down with it: its place stays empty', async () => {
  await expect(loadQR()).resolves.toBeUndefined()
  const { container } = render(<QR value="https://hub.example.org/join#t=x" size={200} label="QR" />)
  expect(container.querySelector('.fh-skeleton')).not.toBeNull()
})
