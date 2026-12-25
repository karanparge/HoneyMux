import React, { useState } from 'react';
import { ArrowRight, Lock, Database, Activity } from 'lucide-react';
import { signInWithGoogle } from '../lib/firebase';
import { HoneyMuxMark } from './BrandAndVisuals';

const TOPOLOGY_HERO_IMG = '/src/assets/images/soc_deception_topology_1797705339948.jpg';

export function SignInScreen({ onError }: { onError?: (msg: string) => void }) {
  const [signingIn, setSigningIn] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const handleSignIn = async () => {
    setSigningIn(true);
    setLocalError(null);
    try {
      await signInWithGoogle();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Sign-in could not be completed.';
      setLocalError(msg);
      onError?.(msg);
    } finally {
      setSigningIn(false);
    }
  };

  return (
    <div className="min-h-screen hm-app-bg text-[#F1F5F9] grid lg:grid-cols-12">
      <div className="lg:col-span-5 flex flex-col justify-between p-8 sm:p-12 lg:p-14 border-b lg:border-b-0 lg:border-r border-slate-400/10">
        <div className="flex items-center gap-3">
          <HoneyMuxMark className="w-9 h-9" />
          <div className="leading-tight">
            <div className="font-display text-lg font-bold tracking-tight text-[#F8FAFC] whitespace-nowrap">
              HoneyMux
            </div>
            <div className="text-[11px] text-[#64748B]">Adaptive Cyber Deception</div>
          </div>
        </div>

        <div className="my-12 lg:my-0 max-w-md space-y-6">
          <p className="text-xs font-medium text-[#5EEAD4]">
            Detect · Understand · Deceive · Investigate
          </p>
          <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-[-0.025em] leading-[1.12] text-[#F8FAFC]">
            Self-auditing honeypot orchestration and attack investigation
          </h1>
          <p className="text-sm text-[#94A3B8] leading-relaxed">
            Monitor live canary traps, correlate incidents into explainable Attack Stories,
            deploy controlled Digital Bait assets, and step through redacted session replays
            backed by a tamper-evident PostgreSQL audit ledger.
          </p>

          <div className="space-y-3 pt-2">
            <button
              type="button"
              onClick={() => void handleSignIn()}
              disabled={signingIn}
              className="hm-btn-primary w-full sm:w-auto px-6 py-3 rounded-lg font-bold text-sm inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2DD4BF]"
            >
              <span>{signingIn ? 'Verifying identity…' : 'Verify Operator Identity'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <p className="text-xs text-[#64748B]">
              Restricted access: authorized operator accounts only. Unlisted accounts are denied automatically.
            </p>
            {localError && (
              <p className="text-xs text-[#FDA4AF]">{localError}</p>
            )}
          </div>
        </div>

        <div className="grid grid-cols-3 gap-4 pt-6 border-t border-slate-400/10 text-xs">
          <div className="space-y-1.5">
            <Database className="w-4 h-4 text-[#2DD4BF]" />
            <div className="font-medium text-[#F1F5F9]">PostgreSQL</div>
            <div className="text-[#64748B]">Chained ledger</div>
          </div>
          <div className="space-y-1.5">
            <Lock className="w-4 h-4 text-[#2DD4BF]" />
            <div className="font-medium text-[#F1F5F9]">Allowlist RBAC</div>
            <div className="text-[#64748B]">Default-deny</div>
          </div>
          <div className="space-y-1.5">
            <Activity className="w-4 h-4 text-[#2DD4BF]" />
            <div className="font-medium text-[#F1F5F9]">Live Baits</div>
            <div className="text-[#64748B]">HTTP canaries</div>
          </div>
        </div>
      </div>

      <div className="lg:col-span-7 relative min-h-[340px] lg:min-h-screen bg-[#070B13] overflow-hidden">
        <img
          src={TOPOLOGY_HERO_IMG}
          alt="Isometric cyber deception labyrinth protecting a core server vault"
          referrerPolicy="no-referrer"
          className="absolute inset-0 w-full h-full object-cover opacity-90"
        />
        <div className="absolute inset-0 bg-gradient-to-t from-[#06090F] via-[#06090F]/35 to-[#06090F]/10" />
        <div className="absolute inset-0 bg-gradient-to-r from-[#06090F]/60 via-transparent to-transparent" />
        <div className="absolute bottom-8 left-8 right-8 max-w-xl hm-surface backdrop-blur-md rounded-xl p-5 space-y-2">
          <p className="font-mono text-xs text-[#5EEAD4] tabular-nums">
            S(h | b, c) = w1·B(h, b) + w2·C(h, c) + w3·T(h) − w4·K(h)
          </p>
          <p className="text-xs sm:text-sm text-[#CBD5E1] leading-relaxed">
            Explainable multi-factor decoy selection gated by allowlist verification, live health
            checks, egress isolation, and Scope Gate 5.6 containment.
          </p>
        </div>
      </div>
    </div>
  );
}
