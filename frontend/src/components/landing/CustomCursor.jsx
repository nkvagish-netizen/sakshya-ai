import React, { useEffect, useRef, useState } from 'react';
import gsap from 'gsap';

const SIZE_MAP = {
  default: 16,
  sm: 28,
  md: 42,
  lg: 58,
  xl: 72,
  cta: 54,
};

/**
 * 16px Difference-Blended Interactive Desktop Cursor
 * Automatically disabled on touch devices and prefers-reduced-motion.
 */
export function CustomCursor({ prefersReducedMotion = false }) {
  const dotRef = useRef(null);
  const labelRef = useRef(null);
  const [enabled, setEnabled] = useState(false);

  useEffect(() => {
    if (prefersReducedMotion || typeof window === 'undefined' || !window.matchMedia) {
      setEnabled(false);
      return undefined;
    }

    const mqFine = window.matchMedia('(hover: hover) and (pointer: fine)');
    const updateEnabled = () => setEnabled(Boolean(mqFine.matches));
    updateEnabled();
    mqFine.addEventListener?.('change', updateEnabled);
    return () => mqFine.removeEventListener?.('change', updateEnabled);
  }, [prefersReducedMotion]);

  useEffect(() => {
    if (!enabled) return undefined;
    const dot = dotRef.current;
    const labelEl = labelRef.current;
    if (!dot) return undefined;

    gsap.set(dot, { xPercent: -50, yPercent: -50, opacity: 0, width: 16, height: 16 });
    const xTo = gsap.quickTo(dot, 'x', { duration: 0.16, ease: 'power3.out' });
    const yTo = gsap.quickTo(dot, 'y', { duration: 0.16, ease: 'power3.out' });

    let currentSize = 16;

    const applyTargetStyle = (target) => {
      const cursorEl = target?.closest?.('[data-cursor], button, a');
      let nextKey = 'default';
      let nextLabel = '';

      if (cursorEl) {
        const attrSize = cursorEl.getAttribute('data-cursor');
        const attrLabel = cursorEl.getAttribute('data-cursor-label');
        if (attrSize && SIZE_MAP[attrSize]) {
          nextKey = attrSize;
        } else if (cursorEl.tagName === 'BUTTON' || cursorEl.tagName === 'A') {
          nextKey = 'md';
        }
        if (attrLabel) {
          nextLabel = attrLabel;
        }
      }

      const nextSize = SIZE_MAP[nextKey] || 16;
      if (nextSize !== currentSize) {
        currentSize = nextSize;
        gsap.to(dot, {
          width: nextSize,
          height: nextSize,
          duration: 0.24,
          ease: 'power3.out',
          overwrite: 'auto',
        });
      }

      if (labelEl) {
        if (nextLabel) {
          labelEl.textContent = nextLabel;
          labelEl.style.opacity = '1';
        } else {
          labelEl.textContent = '';
          labelEl.style.opacity = '0';
        }
      }
    };

    const handleMove = (e) => {
      if (e.pointerType === 'touch') {
        gsap.to(dot, { opacity: 0, duration: 0.12 });
        return;
      }
      gsap.to(dot, { opacity: 1, duration: 0.18, overwrite: 'auto' });
      xTo(e.clientX);
      yTo(e.clientY);
      applyTargetStyle(e.target);
    };

    const handleLeave = () => {
      gsap.to(dot, { opacity: 0, duration: 0.2, overwrite: 'auto' });
    };

    const handleTouchStart = () => {
      setEnabled(false);
    };

    window.addEventListener('pointermove', handleMove, { passive: true });
    document.addEventListener('mouseleave', handleLeave, { passive: true });
    window.addEventListener('touchstart', handleTouchStart, { passive: true, once: true });

    return () => {
      window.removeEventListener('pointermove', handleMove);
      document.removeEventListener('mouseleave', handleLeave);
      window.removeEventListener('touchstart', handleTouchStart);
      gsap.killTweensOf(dot);
    };
  }, [enabled]);

  if (!enabled || prefersReducedMotion) return null;

  return (
    <div
      ref={dotRef}
      aria-hidden="true"
      className="fixed top-0 left-0 z-[70] pointer-events-none rounded-full flex items-center justify-center will-change-transform"
      style={{
        width: 16,
        height: 16,
        backgroundColor: '#FFFFFF',
        mixBlendMode: 'difference',
      }}
    >
      <span
        ref={labelRef}
        className="text-[9px] font-mono font-bold tracking-[0.14em] uppercase text-[#0B0D12] opacity-0 transition-opacity duration-150 select-none"
      />
    </div>
  );
}

export default CustomCursor;
