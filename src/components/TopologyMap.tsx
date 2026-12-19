import React from 'react';
import type { ContextSnapshot, DecisionRecord } from '../types/deception.ts';

interface TopologyMapProps {
  context: ContextSnapshot;
  decisions: DecisionRecord[];
  onSelectDecoy?: (decoyId: string) => void;
}

const DECOY_COORDS: Record<string, { y: number; short: string; tierLabel: string }> = {
  opencanary_low: { y: 42, short: 'OpenCanary', tierLabel: 'Low interaction' },
  cowrie_ssh: { y: 112, short: 'Cowrie SSH', tierLabel: 'Medium interaction' },
  vuln_web_api: { y: 182, short: 'Vuln Web API', tierLabel: 'Medium interaction' },
  isolated_kvm_vm: { y: 252, short: 'Isolated KVM VM', tierLabel: 'High interaction' },
};

export function TopologyMap({ context, decisions, onSelectDecoy }: TopologyMapProps) {
  const counts = new Map<string, number>();
  for (const d of decisions) {
    counts.set(d.selected_decoy, (counts.get(d.selected_decoy) || 0) + 1);
  }
  const latestDecoy = decisions[0]?.selected_decoy || 'opencanary_low';
  const totalDecisions = Math.max(1, decisions.length);

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox="0 0 820 300"
        className="w-full min-w-[640px] h-[270px]"
        role="img"
        aria-label="Live attack-to-decoy routing topology"
      >
        {/* Left Node: Threat Sources */}
        <rect x="16" y="102" width="150" height="92" rx="8" fill="#111827" stroke="#1E293B" />
        <text x="32" y="130" fill="#94A3B8" fontSize="11" fontFamily="Public Sans, sans-serif">
          Ingress Layer
        </text>
        <text x="32" y="152" fill="#F1F5F9" fontSize="13" fontWeight="600" fontFamily="Manrope, sans-serif">
          Probes &amp; Webhooks
        </text>
        <text x="32" y="174" fill="#2DD4BF" fontSize="11" fontFamily="JetBrains Mono, monospace">
          /trap/* · /api/ingest
        </text>

        {/* Center Node: Profiler + Consistency Gate */}
        <rect x="260" y="90" width="210" height="116" rx="8" fill="#111827" stroke="#14B8A6" strokeWidth="1.2" />
        <text x="278" y="118" fill="#2DD4BF" fontSize="11" fontFamily="Public Sans, sans-serif">
          Adaptive Control Plane
        </text>
        <text x="278" y="142" fill="#F1F5F9" fontSize="14" fontWeight="600" fontFamily="Manrope, sans-serif">
          ML Profiler &amp; Selector
        </text>
        <text x="278" y="164" fill="#94A3B8" fontSize="11" fontFamily="JetBrains Mono, monospace">
          Zone: {context.network_zone} · v{context.context_version}
        </text>
        <text x="278" y="186" fill="#94A3B8" fontSize="11" fontFamily="JetBrains Mono, monospace">
          CPU: {Math.round(context.host_cpu_utilization * 100)}% · Gate 5.6:{' '}
          {context.high_interaction_approved ? 'open' : 'locked'}
        </text>

        {/* Ingress connector */}
        <path
          d="M 166 148 C 210 148, 215 148, 260 148"
          fill="none"
          stroke="#14B8A6"
          strokeWidth="1.75"
        />
        <polygon points="256,143 265,148 256,153" fill="#14B8A6" />

        {/* Right Nodes: Decoys */}
        {context.decoys.map((decoy) => {
          const meta = DECOY_COORDS[decoy.id] || { y: 150, short: decoy.name, tierLabel: decoy.tier };
          const hitCount = counts.get(decoy.id) || 0;
          const isSelected = decoy.id === latestDecoy;
          const isBlocked =
            !decoy.allowlisted ||
            !decoy.healthy ||
            (decoy.tier === 'high' && !context.high_interaction_approved);
          const stroke = isBlocked
            ? '#EF4444'
            : isSelected
              ? '#14B8A6'
              : hitCount > 0
                ? '#334155'
                : '#1E293B';
          const pathWidth = isSelected ? 2.2 : Math.max(1, (hitCount / totalDecisions) * 3.5);
          const cy = meta.y + 24;

          return (
            <g
              key={decoy.id}
              onClick={() => onSelectDecoy?.(decoy.id)}
              className="cursor-pointer"
            >
              <path
                d={`M 470 148 C 520 148, 520 ${cy}, 574 ${cy}`}
                fill="none"
                stroke={isBlocked ? '#7F1D1D' : isSelected ? '#14B8A6' : '#334155'}
                strokeWidth={pathWidth}
                strokeDasharray={isBlocked ? '4 4' : undefined}
              />
              <rect
                x="574"
                y={meta.y}
                width="230"
                height="48"
                rx="8"
                fill={isSelected ? '#0F2526' : '#111827'}
                stroke={stroke}
                strokeWidth={isSelected ? 1.5 : 1}
              />
              <text
                x="590"
                y={meta.y + 20}
                fill="#F1F5F9"
                fontSize="12.5"
                fontWeight="600"
                fontFamily="Manrope, sans-serif"
              >
                {meta.short}
              </text>
              <text
                x="590"
                y={meta.y + 36}
                fill={isBlocked ? '#F87171' : '#94A3B8'}
                fontSize="10.5"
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
                x="788"
                y={meta.y + 28}
                textAnchor="end"
                fill={isSelected ? '#2DD4BF' : '#CBD5E1'}
                fontSize="12"
                fontWeight="600"
                fontFamily="JetBrains Mono, monospace"
              >
                {hitCount}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
