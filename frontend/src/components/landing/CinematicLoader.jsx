import React, { useEffect, useRef, useState } from 'react';
import gsap from 'gsap';

const STAGE_LABELS = {
  fonts_loading: 'LOADING TYPOGRAPHY SUBSYSTEM',
  renderer_init: 'INITIALIZING WEBGL CONTEXT',
  geometry_build: 'COMPILING 60K MORPH PARTICLE BUFFERS',
  shaders_compiled: 'LINKING GLSL MORPH SHADERS',
  webgl_fallback: 'ACTIVATING VECTOR TOPOLOGY FALLBACK',
  ready: 'SAKSHYA EVIDENCE FIELD CALIBRATED',
};

/**
 * Full-screen cinematic loader synced to real initialization milestones
 * (document.fonts.ready, Three.js context, BufferGeometry generation, GLSL compile)
 * with a hard safety timeout so landing content is never trapped hidden.
 */
export function CinematicLoader({
  progressTarget = 0,
  stage = 'fonts_loading',
  isDark = true,
  prefersReducedMotion = false,
  onComplete,
}) {
  const overlayRef = useRef(null);
  const titleCharsRef = useRef([]);
  const pctWrapRef = useRef(null);
  const barFillRef = useRef(null);
  const tweenObjRef = useRef({ val: 0 });
  const exitStartedRef = useRef(false);
  const [displayPct, setDisplayPct] = useState(prefersReducedMotion ? 100 : 0);

  // Immediately bypass loader animation under prefers-reduced-motion
  useEffect(() => {
    if (!prefersReducedMotion) return undefined;
    const t = setTimeout(() => {
      onComplete?.();
    }, 60);
    return () => clearTimeout(t);
  }, [prefersReducedMotion, onComplete]);

  // Hard failsafe timer (guarantees overlay always clears even if external font/WebGL hangs)
  useEffect(() => {
    if (prefersReducedMotion) return undefined;
    const failsafe = setTimeout(() => {
      if (!exitStartedRef.current) {
        exitStartedRef.current = true;
        const overlay = overlayRef.current;
        if (overlay) {
          gsap.to(overlay, {
            opacity: 0,
            duration: 0.4,
            ease: 'power2.out',
            onComplete: () => onComplete?.(),
          });
        } else {
          onComplete?.();
        }
      }
    }, 2800);
    return () => clearTimeout(failsafe);
  }, [prefersReducedMotion, onComplete]);

  // Smoothly animate percentage counter toward actual milestone progress
  useEffect(() => {
    if (prefersReducedMotion) return undefined;
    const target = Math.max(0, Math.min(100, progressTarget));

    const tween = gsap.to(tweenObjRef.current, {
      val: target,
      duration: target >= 100 ? 0.48 : 0.35,
      ease: 'power2.out',
      onUpdate: () => {
        const current = Math.round(tweenObjRef.current.val);
        setDisplayPct(current);
        if (barFillRef.current) {
          barFillRef.current.style.transform = `scaleX(${current / 100})`;
        }
      },
      onComplete: () => {
        if (target >= 100 && !exitStartedRef.current) {
          exitStartedRef.current = true;
          const chars = titleCharsRef.current.filter(Boolean);
          const overlay = overlayRef.current;
          const pctEl = pctWrapRef.current;

          const tl = gsap.timeline({
            delay: 0.14,
            onComplete: () => onComplete?.(),
          });

          if (chars.length) {
            tl.to(chars, {
              yPercent: 115,
              opacity: 0,
              duration: 0.45,
              stagger: 0.028,
              ease: 'power3.in',
            });
          }
          if (pctEl) {
            tl.to(
              pctEl,
              {
                yPercent: 100,
                opacity: 0,
                duration: 0.36,
                ease: 'power3.in',
              },
              '<0.08'
            );
          }
          if (overlay) {
            tl.to(
              overlay,
              {
                opacity: 0,
                duration: 0.52,
                ease: 'power2.inOut',
              },
              '-=0.14'
            );
          }
        }
      },
    });

    return () => {
      tween?.kill();
    };
  }, [progressTarget, prefersReducedMotion, onComplete]);

  if (prefersReducedMotion) return null;

  const formatted = String(displayPct).padStart(2, '0');
  const word = 'SAKSHYA';

  return (
    <div
      ref={overlayRef}
      role="status"
      aria-live="polite"
      aria-label={`Loading SAKSHYA ${formatted} percent`}
      className="fixed inset-0 z-50 flex flex-col justify-between px-6 py-8 sm:px-12 sm:py-12 select-none"
      style={{
        backgroundColor: isDark ? '#0B0D12' : '#F6F8FC',
        color: isDark ? '#F3F5FA' : '#0D131F',
      }}
    >
      {/* Top calibration metadata */}
      <div className="flex items-center justify-between gap-3 text-[11px] font-mono tracking-[0.22em] opacity-75">
        <span>SAKSHYA (साक्ष्य) // EVIDENCE KERNEL</span>
        <span style={{ color: 'var(--fs-cyan)' }}>{STAGE_LABELS[stage] || STAGE_LABELS.fonts_loading}</span>
      </div>

      {/* Central kinetic brand & percentage */}
      <div className="flex flex-col items-start sm:items-center justify-center gap-6 my-auto">
        <div className="flex flex-col items-start sm:items-center gap-2">
          <div className="overflow-hidden py-1">
            <div className="font-display font-bold tracking-[-0.04em] text-4xl sm:text-6xl md:text-7xl flex items-baseline">
              {word.split('').map((ch, i) => (
                <span
                  key={i}
                  ref={(el) => {
                    titleCharsRef.current[i] = el;
                  }}
                  className="inline-block will-change-transform"
                  style={{
                    color: i >= 4 ? 'var(--fs-cyan)' : 'inherit',
                  }}
                >
                  {ch}
                </span>
              ))}
            </div>
          </div>
          <span
            className="text-xs sm:text-sm tracking-[0.28em] font-semibold opacity-80"
            style={{ color: 'var(--fs-cyan)' }}
          >
            साक्ष्य • CRYPTOGRAPHIC VIDEO INTEGRITY
          </span>
        </div>

        <div className="w-full max-w-xs sm:max-w-md space-y-3">
          <div
            className="h-[2px] w-full overflow-hidden rounded-full"
            style={{
              backgroundColor: isDark ? 'rgba(243,245,250,0.12)' : 'rgba(13,19,31,0.12)',
            }}
          >
            <div
              ref={barFillRef}
              className="h-full w-full origin-left will-change-transform"
              style={{
                backgroundImage: 'linear-gradient(90deg, var(--fs-blue), var(--fs-cyan))',
                transform: 'scaleX(0)',
              }}
            />
          </div>

          <div className="overflow-hidden flex items-baseline justify-between font-mono">
            <span className="text-[11px] tracking-[0.2em] opacity-60">INITIALIZATION</span>
            <div
              ref={pctWrapRef}
              className="text-3xl sm:text-4xl font-bold tabular-nums tracking-tight will-change-transform"
            >
              {formatted}%
            </div>
          </div>
        </div>
      </div>

      {/* Bottom integrity note */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono tracking-[0.18em] opacity-60">
        <span>EVERY FRAME HAS A STORY. EVERY STORY DESERVES PROOF.</span>
        <span>PROVE WHAT YOU CAPTURE</span>
      </div>
    </div>
  );
}

export default CinematicLoader;
