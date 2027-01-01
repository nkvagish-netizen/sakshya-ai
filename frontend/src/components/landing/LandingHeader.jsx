import React, { useEffect, useRef, useState } from 'react';
import gsap from 'gsap';
import { ArrowRight, Menu, X } from 'lucide-react';
import { ThemeToggle } from '../ThemeToggle';

const NAV_LINKS = [
  { label: 'Platform', href: '#home' },
  { label: 'Technology', href: '#technology' },
  { label: 'Security', href: '#security' },
  { label: 'Explore', href: '#capabilities' },
];

const WORKSPACE_SHORTCUTS = [
  { id: 'overview', label: 'Command Centre Overview', meta: 'System Status & Telemetry' },
  { id: 'live', label: 'Live Monitor', meta: 'Real-Time Camera & Sealing' },
  { id: 'multidevice', label: 'Multi-Device Wall', meta: 'QR Pairing & WebRTC' },
  { id: 'upload', label: 'Video Analysis', meta: 'Reference Baseline Verification' },
  { id: 'chain', label: '3D Hash Chain Explorer', meta: 'FS1-LINK Cryptographic Tree' },
  { id: 'attack-lab', label: 'Attack Simulation Lab', meta: '7 Isolated Attack Scenarios' },
  { id: 'replay', label: 'Forensic Replay', meta: 'Synchronized Timeline Scrubbing' },
];

/**
 * Custom Typographic Logo: SAKSHYA wordmark with selective Sanskrit emblem (साक्ष्य) + cryptographic reticle.
 */
function SakshyaBrandMark({ isDark }) {
  return (
    <a
      href="#home"
      onClick={(e) => {
        e.preventDefault();
        document.getElementById('home')?.scrollIntoView({ behavior: 'smooth' });
      }}
      data-cursor="sm"
      className="inline-flex items-center gap-3 group focus-visible:outline-none rounded-lg py-1"
      aria-label="SAKSHYA home"
    >
      <svg
        width="30"
        height="30"
        viewBox="0 0 36 36"
        className="shrink-0 transition-transform duration-500 group-hover:rotate-90"
        aria-hidden="true"
      >
        <circle
          cx="18"
          cy="18"
          r="15.5"
          fill="none"
          stroke={isDark ? 'rgba(85,166,255,0.45)' : 'rgba(40,121,216,0.45)'}
          strokeWidth="1.2"
          strokeDasharray="3.5 3.5"
        />
        <circle
          cx="18"
          cy="18"
          r="10"
          fill="none"
          stroke="var(--fs-cyan)"
          strokeWidth="1.6"
        />
        <circle cx="18" cy="18" r="2.8" fill="var(--fs-blue)" />
      </svg>

      <div className="flex items-center gap-2 leading-none">
        <span className="font-display font-bold tracking-[0.14em] text-sm sm:text-base">
          <span style={{ color: isDark ? '#F3F5FA' : '#0D131F' }}>SAKS</span>
          <span style={{ color: 'var(--fs-cyan)' }}>HYA</span>
        </span>
        <span
          className="text-[10px] sm:text-[11px] font-semibold tracking-wide px-1.5 py-0.5 rounded border inline-block"
          style={{
            backgroundColor: 'var(--fs-accent-soft)',
            borderColor: 'var(--fs-glass-border)',
            color: 'var(--fs-cyan)',
          }}
        >
          साक्ष्य
        </span>
      </div>
    </a>
  );
}

/**
 * Fixed transparent-to-frosted editorial header + GSAP animated drawer / mobile navigation overlay.
 */
export function LandingHeader({
  headerRef,
  isDark = true,
  prefersReducedMotion = false,
  onLaunchDashboard,
}) {
  const [menuOpen, setMenuOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);
  const [activeHref, setActiveHref] = useState('#home');
  const drawerRef = useRef(null);
  const menuBtnRef = useRef(null);
  const drawerItemsRef = useRef([]);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 36);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return undefined;
    const ids = ['home', 'technology', 'security', 'capabilities'];
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        if (visible[0]?.target?.id) {
          setActiveHref(`#${visible[0].target.id}`);
        }
      },
      { threshold: [0.25, 0.55] }
    );
    ids.forEach((id) => {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const onKeyDown = (e) => {
      if (e.key === 'Escape' && menuOpen) {
        setMenuOpen(false);
        menuBtnRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);

  // Smooth GSAP reveal animation for full-screen / command drawer menu
  useEffect(() => {
    const drawer = drawerRef.current;
    if (!drawer) return undefined;

    const items = drawerItemsRef.current.filter(Boolean);
    if (menuOpen) {
      if (prefersReducedMotion) {
        gsap.set(drawer, { display: 'flex', opacity: 1, yPercent: 0 });
        gsap.set(items, { opacity: 1, y: 0 });
      } else {
        const tl = gsap.timeline();
        tl.set(drawer, { display: 'flex' })
          .fromTo(
            drawer,
            { opacity: 0, yPercent: -4 },
            { opacity: 1, yPercent: 0, duration: 0.34, ease: 'power3.out' }
          )
          .fromTo(
            items,
            { y: 24, opacity: 0 },
            { y: 0, opacity: 1, duration: 0.42, stagger: 0.04, ease: 'power3.out' },
            '-=0.16'
          );
      }
    } else if (prefersReducedMotion) {
      gsap.set(drawer, { display: 'none', opacity: 0 });
    } else {
      gsap.to(drawer, {
        opacity: 0,
        yPercent: -3,
        duration: 0.24,
        ease: 'power2.in',
        onComplete: () => gsap.set(drawer, { display: 'none' }),
      });
    }
    return undefined;
  }, [menuOpen, prefersReducedMotion]);

  const scrollToSection = (href) => {
    setMenuOpen(false);
    const id = href.replace(/^#/, '');
    const targetEl = document.getElementById(id);
    if (targetEl) {
      targetEl.scrollIntoView({ behavior: prefersReducedMotion ? 'auto' : 'smooth' });
    }
  };

  return (
    <>
      <a href="#main-landing-content" className="fs-skip-link">
        Skip to main content
      </a>
      <header
        ref={headerRef}
        className="fixed top-0 left-0 right-0 z-40 transition-colors duration-300 will-change-transform"
        style={{
          backgroundColor: scrolled
            ? isDark
              ? 'rgba(11, 13, 18, 0.78)'
              : 'rgba(246, 248, 252, 0.85)'
            : 'transparent',
          backdropFilter: scrolled ? 'blur(14px)' : 'none',
          WebkitBackdropFilter: scrolled ? 'blur(14px)' : 'none',
          borderBottom: scrolled ? '1px solid var(--fs-border)' : '1px solid transparent',
        }}
      >
        <div className="max-w-[1480px] mx-auto px-4 sm:px-8 h-16 sm:h-20 flex items-center justify-between gap-4">
          <SakshyaBrandMark isDark={isDark} />

          {/* Desktop Right Navigation */}
          <div className="flex items-center gap-3 sm:gap-6">
            <nav aria-label="Landing Navigation" className="hidden lg:flex items-center gap-7 text-xs font-mono tracking-[0.14em] uppercase">
              {NAV_LINKS.map((item) => {
                const isActive = activeHref === item.href;
                return (
                  <a
                    key={item.href}
                    href={item.href}
                    data-cursor="sm"
                    aria-current={isActive ? 'location' : undefined}
                    onClick={(e) => {
                      e.preventDefault();
                      scrollToSection(item.href);
                    }}
                    className="transition-colors duration-200 hover:text-[var(--fs-cyan)] relative py-1"
                    style={{
                      color: isActive
                        ? 'var(--fs-cyan)'
                        : isDark
                        ? 'rgba(243,245,250,0.78)'
                        : '#334155',
                      fontWeight: isActive ? 700 : 500,
                    }}
                  >
                    {item.label}
                  </a>
                );
              })}
            </nav>

            <div className="hidden sm:block">
              <ThemeToggle compact />
            </div>

            <button
              type="button"
              data-cursor="cta"
              data-cursor-label="OPEN"
              onClick={() => onLaunchDashboard('overview')}
              className="hidden sm:inline-flex items-center gap-2 px-4 py-2 rounded-full font-mono text-xs font-semibold tracking-wider uppercase border transition-all duration-300 hover:border-[var(--fs-cyan)] hover:text-[var(--fs-cyan)] fs-touch-target"
              style={{
                backgroundColor: isDark ? 'rgba(25, 30, 41, 0.55)' : 'rgba(255, 255, 255, 0.8)',
                borderColor: 'var(--fs-border-strong)',
                color: 'var(--fs-text)',
              }}
            >
              <span>Open Command Centre</span>
              <ArrowRight className="w-3.5 h-3.5" style={{ color: 'var(--fs-cyan)' }} />
            </button>

            <button
              ref={menuBtnRef}
              type="button"
              data-cursor="sm"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              aria-controls="fs-landing-drawer"
              aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              className="inline-flex items-center justify-center w-10 h-10 rounded-full border transition-colors hover:border-[var(--fs-cyan)]"
              style={{
                backgroundColor: isDark ? 'rgba(18, 21, 29, 0.72)' : 'rgba(255,255,255,0.86)',
                borderColor: 'var(--fs-border-strong)',
                color: 'var(--fs-text)',
              }}
            >
              {menuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>
      </header>

      {/* Fullscreen GSAP Navigation Drawer (Mobile + Desktop Command Drawer) */}
      <div
        id="fs-landing-drawer"
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-label="SAKSHYA Site Navigation"
        style={{
          display: 'none',
          backgroundColor: isDark ? 'rgba(11, 13, 18, 0.96)' : 'rgba(246, 248, 252, 0.97)',
          backdropFilter: 'blur(20px)',
          WebkitBackdropFilter: 'blur(20px)',
        }}
        className="fixed inset-0 z-50 flex-col justify-between px-6 py-8 sm:px-12 sm:py-10 overflow-y-auto"
      >
        <div className="max-w-[1480px] mx-auto w-full flex items-center justify-between">
          <SakshyaBrandMark isDark={isDark} />
          <div className="flex items-center gap-3">
            <ThemeToggle compact />
            <button
              type="button"
              onClick={() => setMenuOpen(false)}
              aria-label="Close menu"
              className="w-10 h-10 rounded-full border flex items-center justify-center"
              style={{ borderColor: 'var(--fs-border-strong)', color: 'var(--fs-text)' }}
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        <div className="max-w-[1480px] mx-auto w-full grid grid-cols-1 lg:grid-cols-12 gap-10 py-8 my-auto">
          <div className="lg:col-span-6 space-y-3">
            <div className="text-[11px] font-mono uppercase tracking-[0.22em] fs-text-subtle mb-4">
              Sections
            </div>
            {NAV_LINKS.map((item, idx) => (
              <a
                key={item.href}
                ref={(el) => {
                  drawerItemsRef.current[idx] = el;
                }}
                href={item.href}
                data-cursor="lg"
                onClick={(e) => {
                  e.preventDefault();
                  scrollToSection(item.href);
                }}
                className="group flex items-baseline justify-between border-b pb-3 pt-1 font-display font-bold text-3xl sm:text-5xl tracking-tight transition-colors hover:text-[var(--fs-cyan)]"
                style={{ borderColor: 'var(--fs-border)' }}
              >
                <span>{item.label}</span>
                <span className="text-xs font-mono opacity-50 group-hover:opacity-100">
                  0{idx + 1}
                </span>
              </a>
            ))}
          </div>

          <div className="lg:col-span-6 flex flex-col justify-between gap-6">
            <div>
              <div className="text-[11px] font-mono uppercase tracking-[0.22em] fs-text-subtle mb-4">
                Workspace Modules
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {WORKSPACE_SHORTCUTS.map((mod, idx) => (
                  <button
                    key={mod.id}
                    ref={(el) => {
                      drawerItemsRef.current[NAV_LINKS.length + idx] = el;
                    }}
                    type="button"
                    data-cursor="md"
                    onClick={() => {
                      setMenuOpen(false);
                      onLaunchDashboard(mod.id);
                    }}
                    className="p-3.5 rounded-xl border text-left transition-all hover:border-[var(--fs-cyan)] group"
                    style={{
                      backgroundColor: 'var(--fs-surface)',
                      borderColor: 'var(--fs-border)',
                    }}
                  >
                    <div className="flex items-center justify-between font-display font-semibold text-sm">
                      <span>{mod.label}</span>
                      <ArrowRight
                        className="w-3.5 h-3.5 opacity-60 group-hover:translate-x-0.5 transition-transform"
                        style={{ color: 'var(--fs-cyan)' }}
                      />
                    </div>
                    <div className="text-[11px] font-mono fs-text-muted mt-0.5">{mod.meta}</div>
                  </button>
                ))}
              </div>
            </div>

            <button
              type="button"
              data-cursor="cta"
              onClick={() => {
                setMenuOpen(false);
                onLaunchDashboard('overview');
              }}
              className="w-full py-4 px-6 rounded-full font-mono font-bold text-xs tracking-[0.16em] uppercase flex items-center justify-center gap-2 transition-all hover:brightness-110"
              style={{
                backgroundImage: 'linear-gradient(110deg, var(--fs-cyan), var(--fs-blue))',
                color: isDark ? '#0B0D12' : '#FFFFFF',
              }}
            >
              <span>Open SAKSHYA Command Centre</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="max-w-[1480px] mx-auto w-full flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono fs-text-subtle">
          <span>SAKSHYA (साक्ष्य) // CRYPTOGRAPHIC VIDEO INTEGRITY</span>
          <span>EVERY FRAME HAS A STORY. EVERY STORY DESERVES PROOF.</span>
        </div>
      </div>
    </>
  );
}

export default LandingHeader;
