// Animated radar used for "running" states: rings, a rotating sweep with a fading trail, blips that
// light up as the sweep passes, and an outward ping. Colours follow the selected accent; all motion
// stops for prefers-reduced-motion.
export default function LiveRadar({ size = 24, className = '', idle = false }) {
  return (
    <span className={`live-radar${idle ? ' idle' : ''} ${className}`.trim()} style={{ width: size, height: size }} aria-hidden="true">
      <span className="lr-ping" />
      <span className="lr-disc">
        <span className="lr-sweep" />
        <span className="lr-ring r1" />
        <span className="lr-ring r2" />
        <span className="lr-cross" />
        <span className="lr-blip b1" />
        <span className="lr-blip b2" />
        <span className="lr-core" />
      </span>
    </span>
  )
}
