import React, { useState } from 'react';
import { Shield, ArrowRight, Lock, Database, Activity } from 'lucide-react';
import { signInWithGoogle } from '../lib/firebase';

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
    <div className="min-h-screen bg-[#080C14] text-[#F1F5F9] grid lg:grid-cols-12">
      <div className="lg:col-span-5 flex flex-col justify-between p-8 sm:p-12 lg:p-14 border-b lg:border-b-0 lg:border-r border-[#1E293B]">
        <div className="flex items-center gap-2.5">
          <Shield className="w-5 h-5 text-[#14B8A6]" />
          <span className="font-display text-lg font-bold tracking-tight text-[#F1F5F9] whitespace-nowrap">
            HoneyMux
          </span>
        </div>

        <div className="my-12 lg:my-0 max-w-md space-y-6">
          <p className="text-xs font-medium text-[#94A3B8]">
            Context-Aware Adaptive Cyber Deception · Dissertation Stage II Platform
          </p>
          <h1 className="font-display text-3xl sm:text-4xl font-semibold tracking-tight leading-tight text-[#F1F5F9]">
            Self-auditing honeypot orchestration and behavioral intelligence
          </h1>
          <p className="text-sm text-[#94A3B8] leading-relaxed">
            Monitor live canary probes, verify decoy consistency across service fingerprints,
            train leakage-free behavioral classifiers, and audit every routing decision in a
            tamper-evident PostgreSQL ledger.
          </p>

          <div className="space-y-3 pt-2">
            <button
              type="button"
              onClick={() => void handleSignIn()}
              disabled={signingIn}
              className="w-full sm:w-auto px-6 py-3 rounded-lg bg-[#14B8A6] hover:bg-[#0D9488] text-[#042F2E] font-semibold text-sm inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2DD4BF]"
            >
              <span>{signingIn ? 'Verifying identity...' : 'Verify Operator Identity'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <p className="text-xs text-[#64748B]">
              Restricted access: authorized operator accounts only. Unlisted accounts are denied automatically.
            </p>
            {localError && (
              <p className="text-xs text-[#F87171]">{localError}</p>
            )}
          </div>
        </div>

        <div className="grid grid-cols-3 gap-4 pt-6 border-t border-[#1E293B] text-xs">
          <div className="space-y-1">
            <Database className="w-4 h-4 text-[#14B8A6]" />
            <div className="font-medium text-[#E2E8F0]">PostgreSQL</div>
            <div className="text-[#64748B]">Transactional ledger</div>
          </div>
          <div className="space-y-1">
            <Lock className="w-4 h-4 text-[#14B8A6]" />
            <div className="font-medium text-[#E2E8F0]">Allowlist + RBAC</div>
            <div className="text-[#64748B]">Default-deny access</div>
          </div>
          <div className="space-y-1">
            <Activity className="w-4 h-4 text-[#14B8A6]" />
            <div className="font-medium text-[#E2E8F0]">Live Traps</div>
            <div className="text-[#64748B]">Real HTTP canaries</div>
          </div>
        </div>
      </div>

      <div className="lg:col-span-7 relative min-h-[320px] lg:min-h-screen bg-[#0B111C] overflow-hidden">
        <img
          src={TOPOLOGY_HERO_IMG}
          alt="Isometric cyber deception labyrinth protecting a core server vault"
          referrerPolicy="no-referrer"
          className="absolute inset-0 w-full h-full object-cover opacity-90"
        />
        <div className="absolute inset-0 bg-gradient-to-t from-[#080C14] via-[#080C14]/30 to-transparent" />
        <div className="absolute bottom-8 left-8 right-8 max-w-lg space-y-2">
          <p className="font-mono text-xs text-[#2DD4BF] tabular-nums">
            S(h | b, c) = w1·B(h, b) + w2·C(h, c) + w3·T(h) − w4·K(h)
          </p>
          <p className="text-sm text-[#CBD5E1]">
            Explainable multi-factor decoy selection gated by allowlist verification, live health
            checks, egress isolation, and Scope Gate 5.6 containment.
          </p>
        </div>
      </div>
    </div>
  );
}
