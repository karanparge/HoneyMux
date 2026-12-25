import React from 'react';

export function HoneyMuxMark({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="hmMarkBg" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#14B8A6" stopOpacity="0.24" />
          <stop offset="100%" stopColor="#0F172A" stopOpacity="0.9" />
        </linearGradient>
        <linearGradient id="hmMarkStroke" x1="4" y1="2" x2="32" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#5EEAD4" />
          <stop offset="60%" stopColor="#14B8A6" />
          <stop offset="100%" stopColor="#0E7490" />
        </linearGradient>
      </defs>
      <path
        d="M18 2.5L31.5 10.25V25.75L18 33.5L4.5 25.75V10.25L18 2.5Z"
        fill="url(#hmMarkBg)"
        stroke="url(#hmMarkStroke)"
        strokeWidth="1.5"
      />
      <path
        d="M18 9.2L25.6 13.6V22.4L18 26.8L10.4 22.4V13.6L18 9.2Z"
        fill="#14B8A6"
        fillOpacity="0.16"
        stroke="#2DD4BF"
        strokeWidth="1.25"
      />
      <path
        d="M18 14L21.5 16V20L18 22L14.5 20V16L18 14Z"
        fill="#5EEAD4"
      />
    </svg>
  );
}

export function MetricRing({
  value,
  max = 100,
  color = '#2DD4BF',
  size = 44,
}: {
  value: number;
  max?: number;
  color?: string;
  size?: number;
}) {
  const stroke = 3.5;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(1, max > 0 ? value / max : 0));
  const offset = c * (1 - pct);

  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90 shrink-0" aria-hidden="true">
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke="rgba(148, 163, 184, 0.14)"
        strokeWidth={stroke}
      />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={color}
        strokeWidth={stroke}
        strokeLinecap="round"
        strokeDasharray={c}
        strokeDashoffset={offset}
        style={{ transition: 'stroke-dashoffset 450ms cubic-bezier(0.16, 1, 0.3, 1)' }}
      />
    </svg>
  );
}

export function MiniSparkline({
  values,
  color = '#38BDF8',
  width = 88,
  height = 30,
}: {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
}) {
  const safeVals = values.length >= 2 ? values : [0, ...values, 1];
  const max = Math.max(1, ...safeVals);
  const pad = 2;
  const stepX = (width - pad * 2) / (safeVals.length - 1);
  const coords = safeVals.map((v, i) => ({
    x: pad + i * stepX,
    y: height - pad - (v / max) * (height - pad * 2),
  }));
  const line = coords
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');
  const area = `${line} L ${coords[coords.length - 1].x.toFixed(1)} ${height} L ${coords[0].x.toFixed(1)} ${height} Z`;
  const gradId = `spark-${color.replace('#', '')}`;

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0 overflow-visible" aria-hidden="true">
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.32" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gradId})`} />
      <path
        d={line}
        fill="none"
        stroke={color}
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
