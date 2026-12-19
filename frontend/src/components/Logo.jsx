import { useId } from 'react'

// PrismX Shield mark: teal shield with a radar whose sweep rotates (paused for reduced motion).
export function ShieldMark({ size = 28, className = '', spin = true }) {
  const id = 'psg' + useId().replace(/:/g, '')
  return (
    <svg className={('shield-mark ' + className).trim()} viewBox="0 0 48 56" width={size} height={Math.round(size * 56 / 48)} aria-hidden="true">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" style={{ stopColor: 'var(--a-logo1, #34c3bd)' }} />
          <stop offset="1" style={{ stopColor: 'var(--a-logo2, #0f6b6c)' }} />
        </linearGradient>
      </defs>
      <path d="M24 2 44 9v17c0 13.5-8.6 23-20 28C12.6 49 4 39.5 4 26V9L24 2Z" fill={`url(#${id})`} />
      <circle cx="24" cy="28" r="13" fill="none" stroke="#fff" strokeOpacity=".35" strokeWidth="2" />
      <circle cx="24" cy="28" r="7" fill="none" stroke="#fff" strokeOpacity=".35" strokeWidth="2" />
      <g className={spin ? 'radar-sweep' : undefined}>
        <path d="M24 28 L24 15 A13 13 0 0 1 35.3 21.5 Z" fill="#fff" fillOpacity=".35" />
        <path d="M24 28 35.3 21.5" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" />
      </g>
      <circle cx="24" cy="28" r="2.6" fill="#fff" />
      <circle className="radar-blip" cx="30" cy="33" r="2.2" fill="#ff8a7a" />
    </svg>
  )
}

export function BrandName() {
  return <span className="brand-name">PrismX <b>Shield</b></span>
}
