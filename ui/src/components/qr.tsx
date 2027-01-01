import { useEffect, useState } from 'react'
import type { QRCodeView } from './qrcode'
import { Skeleton } from './ui/feedback'

// The QR library is its own chunk. loadQR brings it along with the link it is for, so a sheet opens with its code drawn.

let View: typeof QRCodeView | undefined

export const loadQR = () =>
  import('./qrcode').then((m) => {
    View = m.QRCodeView
  })

export function QR(props: { value: string; size: number; label: string }) {
  const [here, setHere] = useState(!!View)
  useEffect(() => {
    if (!here) void loadQR().then(() => setHere(true))
  }, [here])
  return here && View ? <View {...props} /> : <Skeleton className="size-[216px] rounded-lg" />
}
