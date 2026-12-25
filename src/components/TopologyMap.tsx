import React, { useState } from 'react';
import type { ContextSnapshot, DecisionRecord } from '../types/deception.ts';

interface TopologyMapProps {
  context: ContextSnapshot;
  decisions: DecisionRecord[];
  onSelectDecoy?: (decoyId: string) => void;
}

const DECOY_COORDS: Record<string, { y: number; short: string; tierLabel: string }> = {
  opencanary_low: { y: 28, short: 'OpenCanary', tierLabel: 'Low tier' },
  cowrie_ssh: { y: 100, short: 'Cowrie SSH', tierLabel: 'Medium tier' },
  vuln_web_api: { y: 172, short: 'Vuln Web API', tierLabel: 'Medium tier' },
  isolated_kvm_vm: { y: 244, short: 'Isolated KVM VM', tierLabel: 'High tier' },
};

export function TopologyMap({ context, decisions, onSelectDecoy }: TopologyMapProps) {
  const [hoveredDecoy, setHoveredDecoy] = useState<string | null>(null);
  const counts = new Map<string, number>();
  for (const d of decisions) {
    counts.set(d.selected_decoy, (counts.get(d.selected_decoy) || 0) + 1);
  }
  const latestDecoy = decisions[0]?.selected_decoy || 'opencanary_low';
  const totalDecisions = Math.max(1, decisions.length);

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox="0 0 840 318"
        className="w-full min-w-[660px] h-[288px]"
        role="img"
        aria-label="Live attack-to-decoy routing topology"
      >
        <defs>
          <radialGradient id="hmPlaneAura" cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor="#14B8A6" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#14B8A6" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="hmHubFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#132234" />
            <stop offset="100%" stopColor="#0C1422" />
          </linearGradient>
          <linearGradient id="hmControlFill" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#0F2A2C" />
            <stop offset="100%" stopColor="#0B1623" />
          </linearGradient>
          <linearGradient id="hmEdgeActive" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#2DD4BF" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#14B8A6" stopOpacity="0.65" />
          </linearGradient>
          <linearGradient id="hmIngressEdge" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.85" />
            <stop offset="100%" stopColor="#2DD4BF" stopOpacity="0.95" />
          </linearGradient>
        </defs>

        {/* Ambient glow behind Adaptive Control Plane */}
        <ellipse cx="362" cy="159" rx="145" ry="98" fill="url(#hmPlaneAura)" />

        {/* Subtle alignment grid dots */}
        <g opacity="0.25">
          {[195, 225, 495, 525].map((gx) =>
            [52, 106, 159, 212, 266].map((gy) => (
              <circle key={`${gx}-${gy}`} cx={gx} cy={gy} r="1" fill="#64748B" />
            )),
          )}
        </g>

        {/* Left Node: Threat Ingress */}
        <rect
          x="14"
          y="108"
          width="162"
          height="102"
          rx="12"
          fill="url(#hmHubFill)"
          stroke="rgba(56, 189, 248, 0.28)"
          strokeWidth="1.2"
        />
        <text x="32" y="136" fill="#7DD3FC" fontSize="10.5" fontWeight="600" fontFamily="Public Sans, sans-serif">
          Ingress Layer
        </text>
        <text x="32" y="159" fill="#F8FAFC" fontSize="13.5" fontWeight="700" fontFamily="Plus Jakarta Sans, sans-serif">
          Probes &amp; Baits
        </text>
        <text x="32" y="180" fill="#94A3B8" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
          /trap/* · /api/ingest
        </text>
        <text x="32" y="196" fill="#64748B" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
          HMAC pseudonymized
        </text>

        {/* Animated Ingress Connector */}
        <path
          d="M 176 159 C 216 159, 220 159, 256 159"
          fill="none"
          stroke="url(#hmIngressEdge)"
          strokeWidth="2"
          strokeOpacity="0.45"
        />
        <path
          d="M 176 159 C 216 159, 220 159, 256 159"
          fill="none"
          stroke="#5EEAD4"
          strokeWidth="2"
          className="hm-flow-line"
        />
        <polygon points="251,154 261,159 251,164" fill="#5EEAD4" />

        {/* Center Node: ML Profiler + Consistency Gate */}
        <rect
          x="261"
          y="96"
          width="210"
          height="126"
          rx="14"
          fill="url(#hmControlFill)"
          stroke="#14B8A6"
          strokeOpacity="0.72"
          strokeWidth="1.4"
        />
        <text x="281" y="125" fill="#5EEAD4" fontSize="10.5" fontWeight="600" fontFamily="Public Sans, sans-serif">
          Adaptive Control Plane
        </text>
        <text x="281" y="149" fill="#F8FAFC" fontSize="15" fontWeight="700" fontFamily="Plus Jakarta Sans, sans-serif">
          ML Profiler &amp; Policy
        </text>
        <line x1="281" y1="163" x2="451" y2="163" stroke="rgba(148,163,184,0.14)" />
        <text x="281" y="182" fill="#CBD5E1" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
          Zone: {context.network_zone} · v{context.context_version}
        </text>
        <text x="281" y="201" fill="#94A3B8" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
          CPU {Math.round(context.host_cpu_utilization * 100)}% · Gate 5.6:{' '}
          <tspan fill={context.high_interaction_approved ? '#34D399' : '#FBBF24'}>
            {context.high_interaction_approved ? 'open' : 'locked'}
          </tspan>
        </text>

        {/* Right Nodes: Sandboxed Decoys */}
        {context.decoys.map((decoy) => {
          const meta = DECOY_COORDS[decoy.id] || {
            y: 150,
            short: decoy.name,
            tierLabel: decoy.tier,
          };
          const hitCount = counts.get(decoy.id) || 0;
          const sharePct = Math.round((hitCount / totalDecisions) * 100);
          const isSelected = decoy.id === latestDecoy;
          const isHovered = decoy.id === hoveredDecoy;
          const isBlocked =
            !decoy.allowlisted ||
            !decoy.healthy ||
            (decoy.tier === 'high' && !context.high_interaction_approved);
          const stroke = isBlocked
            ? isHovered
              ? '#F43F5E'
              : 'rgba(244, 63, 94, 0.45)'
            : isSelected || isHovered
              ? '#2DD4BF'
              : hitCount > 0
                ? 'rgba(148, 163, 184, 0.24)'
                : 'rgba(148, 163, 184, 0.14)';
          const baseWidth = isSelected ? 2.4 : Math.max(1.2, (hitCount / totalDecisions) * 4);
          const cy = meta.y + 27;
          const pathD = `M 471 159 C 522 159, 522 ${cy}, 564 ${cy}`;

          return (
            <g
              key={decoy.id}
              onClick={() => onSelectDecoy?.(decoy.id)}
              onMouseEnter={() => setHoveredDecoy(decoy.id)}
              onMouseLeave={() => setHoveredDecoy(null)}
              className="cursor-pointer"
            >
              <path
                d={pathD}
                fill="none"
                stroke={
                  isBlocked
                    ? 'rgba(244, 63, 94, 0.38)'
                    : isSelected
                      ? 'url(#hmEdgeActive)'
                      : 'rgba(148, 163, 184, 0.28)'
                }
                strokeWidth={baseWidth}
                strokeDasharray={isBlocked ? '4 5' : undefined}
              />
              {isSelected && !isBlocked && (
                <path
                  d={pathD}
                  fill="none"
                  stroke="#99F6E4"
                  strokeWidth="2"
                  className="hm-flow-line"
                />
              )}

              <rect
                x="564"
                y={meta.y}
                width="260"
                height="54"
                rx="11"
                fill={
                  isSelected
                    ? '#0F2528'
                    : isHovered
                      ? '#131D2E'
                      : '#0E1523'
                }
                stroke={stroke}
                strokeWidth={isSelected || isHovered ? 1.5 : 1}
              />
              <text
                x="582"
                y={meta.y + 22}
                fill="#F8FAFC"
                fontSize="12.5"
                fontWeight="700"
                fontFamily="Plus Jakarta Sans, sans-serif"
              >
                {meta.short}
              </text>
              <text
                x="582"
                y={meta.y + 40}
                fill={isBlocked ? '#FDA4AF' : '#94A3B8'}
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                {isBlocked
                  ? !decoy.healthy
                    ? 'unhealthy · gated'
                    : decoy.tier === 'high'
                      ? 'scope gate 5.6'
                      : 'allowlist deny'
                  : `${meta.tierLabel} · ${decoy.egress_isolated ? 'isolated' : 'drift'}`}
              </text>
              <text
                x="808"
                y={meta.y + 24}
                textAnchor="end"
                fill={isSelected ? '#5EEAD4' : '#E2E8F0'}
                fontSize="13.5"
                fontWeight="700"
                fontFamily="JetBrains Mono, monospace"
              >
                {hitCount}
              </text>
              <text
                x="808"
                y={meta.y + 40}
                textAnchor="end"
                fill="#64748B"
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {decisions.length > 0 ? `${sharePct}%` : '—'}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
