import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import { ArrowDown, ArrowRight, ArrowUpRight, QrCode, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { ParticleCanvas } from './landing/ParticleCanvas';
import { CinematicLoader } from './landing/CinematicLoader';
import { CustomCursor } from './landing/CustomCursor';
import { LandingHeader } from './landing/LandingHeader';

gsap.registerPlugin(ScrollTrigger);

const TECH_COLUMNS = [
  {
    num: '01',
    title: 'CAPTURE',
    copy: 'Every frame leaves a cryptographic fingerprint at trusted source acquisition.',
    tab: 'multidevice',
    tag: 'WebRTC & Live Ingest',
  },
  {
    num: '02',
    title: 'HASH',
    copy: 'SHA-256 digests generated from encoded frame bytes so any modification leaves a verifiable inconsistency.',
    tab: 'explorer',
    tag: '256-Bit Digest',
  },
  {
    num: '03',
    title: 'CHAIN',
    copy: 'Every fingerprint connects to an unbroken FS1-LINK chain across time and sequence.',
    tab: 'chain',
    tag: 'Ordered Continuity',
  },
  {
    num: '04',
    title: 'VERIFY',
    copy: 'Every checkpoint strengthens the evidence record through Ed25519 signatures and independent audit.',
    tab: 'checkpoints',
    tag: 'Ed25519 + Vault Audit',
  },
];

const SECURITY_CAPABILITIES = [
  {
    code: 'CAP-01',
    title: 'FRAME-LEVEL INTEGRITY',
    detail: 'Every frame leaves a cryptographic fingerprint bound with 64-bit perceptual attribution.',
    tab: 'explorer',
  },
  {
    code: 'CAP-02',
    title: 'SIGNED CHECKPOINTS',
    detail: 'Every checkpoint strengthens the evidence record so retroactive history rewrites fail public-key validation.',
    tab: 'checkpoints',
  },
  {
    code: 'CAP-03',
    title: 'DIGITAL FORENSICS',
    detail: 'Every modification leaves a verifiable inconsistency—traceable in isolated simulations and synchronized forensic replay.',
    tab: 'replay',
  },
];

const MARQUEE_ROWS = [
  {
    id: 'row-1',
    direction: -1,
    duration: 28,
    text: 'CAPTURE • HASH • CHAIN • VERIFY • INVESTIGATE',
    outlinedEverySecond: true,
  },
  {
    id: 'row-2',
    direction: 1,
    duration: 34,
    text: 'SHA-256 • FS1-LINK • ED25519 • FORENSIC REPLAY',
    outlinedEverySecond: false,
  },
  {
    id: 'row-3',
    direction: -1,
    duration: 30,
    text: 'EVERY FRAME HAS A STORY • EVERY STORY DESERVES PROOF',
    outlinedEverySecond: true,
  },
];

const WORKSPACE_ENTRY_ROWS = [
  { id: 'overview', label: 'SAKSHYA Command Centre', sub: 'System health, persisted investigations & telemetry' },
  { id: 'upload', label: 'Video Ingestion & Verification', sub: 'Magic-byte validation, SHA-256 baseline & 8-stage pipeline' },
  { id: 'explorer', label: 'Frame Explorer & Inspector', sub: 'Per-frame hashes, chain continuity, diffs & seeking' },
  { id: 'replay', label: 'Forensic Replay', sub: 'Synchronized video scrubbing & violation markers' },
  { id: 'chain', label: '3D Hash Chain Explorer', sub: 'Interactive WebGL FS1-LINK sequence graph' },
  { id: 'checkpoints', label: 'Ed25519 Signed Checkpoints', sub: 'Asymmetric signature verification & history anchors' },
  { id: 'multidevice', label: 'Multi-Device Wall', sub: 'Phone QR pairing, WebRTC & read-only observer' },
  { id: 'attack-lab', label: 'Attack Simulation Lab', sub: 'Isolated 7-vector tamper testing & recovery' },
];

const HERO_DESCRIPTION =
  'A cryptographic video integrity and digital forensics platform that makes unauthorised modifications detectable, traceable and independently verifiable.';

function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (e) => setReduced(e.matches);
    setReduced(mq.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);

  return reduced;
}

/**
 * Derive honest SAKSHYA SYSTEM STATUS strictly from actual backend/WebSocket state.
 */
function resolveSystemStatus({ streamState, wsState, publicKeyInfo, backendStatus, verificationReport }) {
  const rawIntegrity = verificationReport?.status || streamState?.integrity_status;
  const framesCount = streamState?.frames_captured || 0;
  const hasBackendData = Boolean(
    backendStatus === 'connected' ||
      wsState === 'CONNECTED' ||
      publicKeyInfo ||
      framesCount > 0 ||
      (streamState?.status && streamState.status !== 'IDLE')
  );

  if (!hasBackendData) {
    if (wsState === 'CONNECTING') {
      return {
        label: 'CONNECTING',
        dotColor: '#55A6FF',
        textColor: 'var(--fs-blue)',
        detail: 'Synchronizing backend telemetry stream',
        hasEvidence: false,
      };
    }
    return {
      label: 'UNAVAILABLE',
      dotColor: '#FFB454',
      textColor: 'var(--fs-amber)',
      detail: 'Backend telemetry offline — UI operational',
      hasEvidence: false,
    };
  }

  if (rawIntegrity === 'COMPROMISED' || verificationReport?.is_valid === false) {
    return {
      label: 'COMPROMISED',
      dotColor: '#FF5364',
      textColor: 'var(--fs-red)',
      detail: 'Confirmed cryptographic integrity violation',
      hasEvidence: framesCount > 0,
    };
  }

  if (rawIntegrity === 'INTACT' && framesCount > 0) {
    return {
      label: 'INTEGRITY VERIFIED',
      dotColor: '#43D69B',
      textColor: 'var(--fs-green)',
      detail: `${framesCount.toLocaleString()} sealed frames intact`,
      hasEvidence: true,
    };
  }

  return {
    label: 'AWAITING CAPTURE',
    dotColor: '#39D8E8',
    textColor: 'var(--fs-cyan)',
    detail: 'Ready for trusted capture or video upload',
    hasEvidence: false,
  };
}

/**
 * Renders word-wrapped character spans cleanly so character-by-character GSAP reveals
 * never break mid-word at narrow viewport widths.
 */
function SplitCharactersParagraph({ text, className = '', style }) {
  const words = useMemo(() => text.split(' '), [text]);

  return (
    <p className={className} style={style}>
      <span className="sr-only">{text}</span>
      <span aria-hidden="true" className="inline">
        {words.map((word, wIdx) => (
          <span key={wIdx} className="inline-block whitespace-nowrap mr-[0.3em]">
            {word.split('').map((ch, cIdx) => (
              <span key={cIdx} data-hero-char className="inline-block will-change-transform">
                {ch}
              </span>
            ))}
          </span>
        ))}
      </span>
    </p>
  );
}

/**
 * Seamless infinite GSAP horizontal marquee row with smooth hover deceleration.
 */
function KineticMarqueeRow({ row, isDark, prefersReducedMotion }) {
  const trackRef = useRef(null);
  const tweenRef = useRef(null);

  useLayoutEffect(() => {
    const track = trackRef.current;
    if (!track || prefersReducedMotion) return undefined;

    const ctx = gsap.context(() => {
      const fromX = row.direction < 0 ? 0 : -50;
      const toX = row.direction < 0 ? -50 : 0;
      tweenRef.current = gsap.fromTo(
        track,
        { xPercent: fromX },
        {
          xPercent: toX,
          duration: row.duration,
          ease: 'none',
          repeat: -1,
        }
      );
    }, track);

    return () => {
      tweenRef.current?.kill();
      tweenRef.current = null;
      ctx.revert();
    };
  }, [row.direction, row.duration, prefersReducedMotion]);

  const handleMouseEnter = () => {
    if (tweenRef.current && !prefersReducedMotion) {
      gsap.to(tweenRef.current, { timeScale: 0.05, duration: 0.55, ease: 'power2.out' });
    }
  };

  const handleMouseLeave = () => {
    if (tweenRef.current && !prefersReducedMotion) {
      gsap.to(tweenRef.current, { timeScale: 1, duration: 0.65, ease: 'power2.out' });
    }
  };

  const segments = useMemo(() => row.text.split(' • '), [row.text]);

  const renderGroup = (copyKey) => (
    <div key={copyKey} className="flex items-center shrink-0 pr-8 sm:pr-12">
      {segments.map((token, idx) => {
        const useStroke = row.outlinedEverySecond ? idx % 2 === 1 : idx % 2 === 0;
        return (
          <React.Fragment key={idx}>
            <span
              className={`font-display font-bold uppercase tracking-[-0.025em] whitespace-nowrap select-none text-[clamp(2.2rem,5.4vw,5.25rem)] leading-[1.02] ${
                useStroke ? 'fs-text-stroke' : ''
              }`}
              style={!useStroke ? { color: isDark ? '#F3F5FA' : '#0D131F' } : undefined}
            >
              {token}
            </span>
            <span
              className="mx-4 sm:mx-7 text-xl sm:text-3xl font-mono"
              style={{ color: 'var(--fs-cyan)' }}
              aria-hidden="true"
            >
              •
            </span>
          </React.Fragment>
        );
      })}
    </div>
  );

  return (
    <div
      onMouseEnter={handleMouseEnter}
      onMouseLeave={handleMouseLeave}
      data-cursor="lg"
      className="relative overflow-hidden py-3 sm:py-4 border-b"
      style={{ borderColor: 'var(--fs-border)' }}
    >
      <div ref={trackRef} className="flex w-max will-change-transform">
        {renderGroup('a')}
        {renderGroup('b')}
      </div>
    </div>
  );
}

export function LandingPage({
  onLaunchDashboard,
  streamState,
  latestFrame,
  wsState,
  publicKeyInfo,
  sources = [],
  devices = [],
  checkpoints = [],
  verificationReport = null,
  backendStatus = 'checking',
  investigations = [],
  activeInvestigation = null,
}) {
  const { resolvedTheme } = useTheme();
  const isDark = resolvedTheme === 'dark';
  const prefersReducedMotion = usePrefersReducedMotion();

  const rootRef = useRef(null);
  const headerRef = useRef(null);
  const heroSectionRef = useRef(null);
  const techSectionRef = useRef(null);
  const techMarqueeRef = useRef(null);
  const securitySectionRef = useRef(null);
  const capabilitiesSectionRef = useRef(null);

  // Imperative particle controller updated cleanly by GSAP timelines (zero React re-renders per frame)
  const particleCtrlRef = useRef({
    morph12: 0,
    morph23: 0,
    offsetX: 0,
    offsetY: 0.44,
    scale: 0.96,
    rotX: 0.14,
    rotY: 0,
    rotZ: 0,
    introProgress: prefersReducedMotion ? 1 : 0,
    cameraZ: prefersReducedMotion ? 4.65 : 9.0,
    opacity: prefersReducedMotion ? 0.95 : 0.0,
  });

  // Initialization telemetry tracking real font + WebGL milestones
  const [fontsLoaded, setFontsLoaded] = useState(false);
  const [sceneInitDone, setSceneInitDone] = useState(false);
  const [webglActive, setWebglActive] = useState(true);
  const [sceneProgress, setSceneProgress] = useState(14);
  const [sceneStage, setSceneStage] = useState('fonts_loading');
  const [loaderDone, setLoaderDone] = useState(prefersReducedMotion);
  const loaderDoneRef = useRef(prefersReducedMotion);
  const [particleCountLabel, setParticleCountLabel] = useState(60000);
  const [selectedStageNum, setSelectedStageNum] = useState('01');

  useEffect(() => {
    loaderDoneRef.current = loaderDone;
  }, [loaderDone]);

  const systemStatus = useMemo(
    () =>
      resolveSystemStatus({
        streamState,
        wsState,
        publicKeyInfo,
        backendStatus,
        verificationReport,
      }),
    [streamState, wsState, publicKeyInfo, backendStatus, verificationReport]
  );

  // Wait cleanly for Google Fonts (`Space Grotesk`, `Inter`, `JetBrains Mono`) with bounded 700ms guard
  useEffect(() => {
    let cancelled = false;
    const timeoutId = setTimeout(() => {
      if (!cancelled) setFontsLoaded(true);
    }, 700);

    if (typeof document !== 'undefined' && document.fonts?.ready) {
      document.fonts.ready
        .then(() => {
          if (!cancelled) setFontsLoaded(true);
        })
        .catch(() => {
          if (!cancelled) setFontsLoaded(true);
        });
    } else {
      setFontsLoaded(true);
    }

    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
    };
  }, []);

  const handleInitStage = useCallback(({ stage, progress }) => {
    setSceneStage(stage);
    setSceneProgress((prev) => Math.max(prev, progress));
  }, []);

  const handleSceneReady = useCallback((isWebgl) => {
    setWebglActive(Boolean(isWebgl));
    setSceneInitDone(true);
  }, []);

  const computedLoaderProgress = useMemo(() => {
    if (prefersReducedMotion) return 100;
    if (fontsLoaded && sceneInitDone) return 100;
    const fontBonus = fontsLoaded ? 8 : 0;
    return Math.min(96, sceneProgress + fontBonus);
  }, [fontsLoaded, sceneInitDone, sceneProgress, prefersReducedMotion]);

  const effectiveStage = useMemo(() => {
    if (fontsLoaded && sceneInitDone) return 'ready';
    return sceneStage;
  }, [fontsLoaded, sceneInitDone, sceneStage]);

  const handleLoaderComplete = useCallback(() => {
    setLoaderDone(true);
  }, []);

  // GSAP Intro Reveal Sequence (Camera fly-in -> Header -> Word headline -> Char copy -> CTAs)
  useLayoutEffect(() => {
    if (!loaderDone) return undefined;
    const root = rootRef.current;
    if (!root) return undefined;

    if (prefersReducedMotion) {
      particleCtrlRef.current.cameraZ = 4.65;
      particleCtrlRef.current.introProgress = 1.0;
      particleCtrlRef.current.opacity = 0.95;
      return undefined;
    }

    const ctx = gsap.context(() => {
      const words = root.querySelectorAll('[data-hero-word]');
      const chars = root.querySelectorAll('[data-hero-char]');
      const heroCtas = root.querySelectorAll('[data-hero-stagger]');
      const headerEl = headerRef.current;

      const tl = gsap.timeline({ defaults: { ease: 'power3.out' } });

      // Ensure crisp starting state cleanly before reveal
      if (headerEl) gsap.set(headerEl, { y: -26, opacity: 0 });
      if (words.length) gsap.set(words, { yPercent: 112, opacity: 0 });
      if (chars.length) gsap.set(chars, { y: 10, opacity: 0 });
      if (heroCtas.length) gsap.set(heroCtas, { y: 20, opacity: 0 });

      // 1. Fly WebGL camera toward Camera Aperture + materialize particle cloud
      tl.to(particleCtrlRef.current, {
        cameraZ: 4.65,
        introProgress: 1.0,
        opacity: 0.96,
        duration: 1.45,
        ease: 'power3.out',
      });

      // 2. Slide fixed navigation header into position
      if (headerEl) {
        tl.to(
          headerEl,
          {
            y: 0,
            opacity: 1,
            duration: 0.65,
            clearProps: 'transform,opacity',
          },
          0.12
        );
      }

      // 3. Word-by-word masked hero headline reveal
      if (words.length) {
        tl.to(
          words,
          {
            yPercent: 0,
            opacity: 1,
            duration: 0.78,
            stagger: 0.085,
            clearProps: 'transform,opacity',
          },
          0.18
        );
      }

      // 4. Character-by-character subtitle reveal
      if (chars.length) {
        tl.to(
          chars,
          {
            y: 0,
            opacity: 1,
            duration: 0.34,
            stagger: { each: 0.006, from: 'start' },
            clearProps: 'transform,opacity',
          },
          0.42
        );
      }

      // 5. CTA buttons, live status & scroll indicator
      if (heroCtas.length) {
        tl.to(
          heroCtas,
          {
            y: 0,
            opacity: 1,
            duration: 0.6,
            stagger: 0.08,
            clearProps: 'transform,opacity',
          },
          0.62
        );
      }
    }, root);

    return () => ctx.revert();
  }, [loaderDone, prefersReducedMotion]);

  // GSAP ScrollTrigger Choreography: Morphs 1 -> 2 -> 3 & animates section reveals
  useLayoutEffect(() => {
    const root = rootRef.current;
    const heroEl = heroSectionRef.current;
    const techEl = techSectionRef.current;
    const secEl = securitySectionRef.current;
    const capEl = capabilitiesSectionRef.current;
    if (!root || !techEl || !secEl) return undefined;

    if (prefersReducedMotion) {
      particleCtrlRef.current.morph12 = 0;
      particleCtrlRef.current.morph23 = 0;
      particleCtrlRef.current.offsetX = 0;
      particleCtrlRef.current.offsetY = 0.44;
      particleCtrlRef.current.scale = 0.96;
      particleCtrlRef.current.opacity = 0.95;
      return undefined;
    }

    const stages = { p12: 0, p23: 0, p34: 0 };
    const lerp = (a, b, t) => a + (b - a) * t;
    const syncParticleTransforms = () => {
      const ctrl = particleCtrlRef.current;
      const { p12, p23, p34 } = stages;
      ctrl.morph12 = p12;
      ctrl.morph23 = p23;
      ctrl.offsetX = lerp(0, lerp(1.08, 0, p34), p23);
      ctrl.offsetY = lerp(0.44, lerp(0.24, lerp(-0.02, 0.0, p34), p23), p12);
      ctrl.scale = lerp(0.96, lerp(0.92, lerp(1.02, 0.88, p34), p23), p12);
      ctrl.rotX = lerp(0.14, lerp(0.04, -0.08, p23), p12);
      if (loaderDoneRef.current) {
        ctrl.opacity = lerp(0.96, 0.38, p34);
      }
    };

    const mm = gsap.matchMedia();

    mm.add('(prefers-reduced-motion: no-preference)', () => {
      const ctx = gsap.context(() => {
        // Unified conflict-free scroll triggers across Aperture -> Shield -> Fingerprint
        ScrollTrigger.create({
          trigger: techEl,
          start: 'top 92%',
          end: 'top 24%',
          scrub: 0.85,
          onUpdate: (self) => {
            stages.p12 = self.progress;
            syncParticleTransforms();
          },
        });

        ScrollTrigger.create({
          trigger: secEl,
          start: 'top 90%',
          end: 'top 22%',
          scrub: 0.9,
          onUpdate: (self) => {
            stages.p23 = self.progress;
            syncParticleTransforms();
          },
        });

        if (capEl) {
          ScrollTrigger.create({
            trigger: capEl,
            start: 'top 90%',
            end: 'top 35%',
            scrub: 0.85,
            onUpdate: (self) => {
              stages.p34 = self.progress;
              syncParticleTransforms();
            },
          });
        }

        // Scroll-linked parallax drift on the Section 2 Science of Trust marquee
        if (techMarqueeRef.current) {
          gsap.to(techMarqueeRef.current, {
            xPercent: -24,
            ease: 'none',
            scrollTrigger: {
              trigger: techEl,
              start: 'top bottom',
              end: 'bottom top',
              scrub: 0.65,
            },
          });
        }

        // Progressive stagger reveal for Technology columns (01-04)
        const techCols = root.querySelectorAll('[data-tech-col]');
        if (techCols.length) {
          gsap.from(techCols, {
            y: 36,
            opacity: 0,
            duration: 0.72,
            stagger: 0.1,
            ease: 'power3.out',
            clearProps: 'transform,opacity',
            scrollTrigger: {
              trigger: techCols[0],
              start: 'top 86%',
              once: true,
            },
          });
        }

        // Security section heading & capabilities reveal
        const secReveals = root.querySelectorAll('[data-security-reveal]');
        if (secReveals.length) {
          gsap.from(secReveals, {
            y: 30,
            opacity: 0,
            duration: 0.7,
            stagger: 0.09,
            ease: 'power3.out',
            clearProps: 'transform,opacity',
            scrollTrigger: {
              trigger: secEl,
              start: 'top 76%',
              once: true,
            },
          });
        }

        // Subtle fade on hero bottom scroll prompt
        const scrollPrompt = heroEl?.querySelector('[data-scroll-indicator]');
        if (scrollPrompt && heroEl) {
          gsap.to(scrollPrompt, {
            opacity: 0,
            y: 12,
            ease: 'none',
            scrollTrigger: {
              trigger: heroEl,
              start: 'top top',
              end: 'bottom 70%',
              scrub: true,
            },
          });
        }
      }, root);

      return () => ctx.revert();
    });

    return () => mm.revert();
  }, [prefersReducedMotion]);

  useEffect(() => {
    if (loaderDone || fontsLoaded) {
      ScrollTrigger.refresh();
    }
  }, [loaderDone, fontsLoaded]);

  const activeSourcesCount = useMemo(
    () =>
      Array.isArray(sources)
        ? sources.filter((s) => ['streaming', 'connected', 'RUNNING'].includes(s?.status)).length
        : 0,
    [sources]
  );

  const connectedDevicesCount = useMemo(
    () =>
      Array.isArray(devices)
        ? devices.filter((d) => d?.status && !['idle', 'disconnected', 'expired'].includes(d.status)).length
        : 0,
    [devices]
  );

  const hasLiveFrame = Boolean(latestFrame?.frame_hash && latestFrame?.frame_id);

  return (
    <div
      ref={rootRef}
      className="min-h-screen relative overflow-x-clip transition-colors duration-300"
      style={{
        backgroundColor: isDark ? '#0B0D12' : '#F6F8FC',
        color: isDark ? '#F3F5FA' : '#0D131F',
      }}
    >
      {/* Full-Screen Milestone-Synced Loader */}
      {!loaderDone && (
        <CinematicLoader
          progressTarget={computedLoaderProgress}
          stage={effectiveStage}
          isDark={isDark}
          prefersReducedMotion={prefersReducedMotion}
          onComplete={handleLoaderComplete}
        />
      )}

      {/* Desktop Mix-Blend-Difference Interactive Cursor */}
      <CustomCursor prefersReducedMotion={prefersReducedMotion} />

      {/* ONE Persistent Fixed 3D Particle WebGL Canvas (Aperture -> Shield -> Fingerprint) */}
      <ParticleCanvas
        controllerRef={particleCtrlRef}
        isDark={isDark}
        prefersReducedMotion={prefersReducedMotion}
        onInitStage={handleInitStage}
        onSceneReady={handleSceneReady}
        onParticleCountResolved={setParticleCountLabel}
      />

      {/* Ambient Atmospheric Vignette, Fine Dots & Screen-Space Film Grain */}
      <div
        className="fixed inset-0 z-[1] pointer-events-none fs-dotted-matrix opacity-70"
        aria-hidden="true"
      />
      <div
        className="fixed inset-0 z-[1] pointer-events-none"
        style={{ background: 'var(--fs-hero-vignette)' }}
        aria-hidden="true"
      />
      {isDark && (
        <div
          className="fixed inset-0 z-[2] pointer-events-none fs-film-grain opacity-[0.07]"
          aria-hidden="true"
        />
      )}

      {/* Fixed Header & GSAP Navigation Drawer */}
      <LandingHeader
        headerRef={headerRef}
        isDark={isDark}
        prefersReducedMotion={prefersReducedMotion}
        onLaunchDashboard={onLaunchDashboard}
      />

      <main id="main-landing-content" tabIndex={-1} className="relative z-10 focus:outline-none">
        {/* ================================================================
            SECTION ONE — HERO (#home)
           ================================================================ */}
        <section
          id="home"
          ref={heroSectionRef}
          className="relative min-h-screen flex flex-col justify-between px-4 sm:px-8 pt-24 pb-8 sm:pt-28 sm:pb-10 max-w-[1480px] mx-auto"
        >
          {/* Top Real-Time System Status Strip (Strict Honest Backend State) */}
          <div
            data-hero-stagger
            className="flex flex-wrap items-center justify-between gap-3 font-mono text-[11px] tracking-[0.14em] uppercase"
          >
            <div className="inline-flex items-center gap-2.5 px-3.5 py-2 rounded-full border backdrop-blur-md"
              style={{
                backgroundColor: isDark ? 'rgba(18, 21, 29, 0.72)' : 'rgba(255, 255, 255, 0.85)',
                borderColor: 'var(--fs-border-strong)',
              }}
            >
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  !prefersReducedMotion && systemStatus.label !== 'UNAVAILABLE' ? 'animate-pulse' : ''
                }`}
                style={{ backgroundColor: systemStatus.dotColor }}
              />
              <span className="fs-text-muted">SAKSHYA SYSTEM STATUS:</span>
              <span className="font-bold" style={{ color: systemStatus.textColor }}>
                {systemStatus.label}
              </span>
            </div>

            <div className="hidden md:flex items-center gap-5 fs-text-muted">
              <span>
                PARTICLES:{' '}
                <strong style={{ color: 'var(--fs-text)' }}>
                  {webglActive ? `${particleCountLabel.toLocaleString()} GPU` : 'VECTOR FALLBACK'}
                </strong>
              </span>
              <span>
                SOURCES:{' '}
                <strong style={{ color: 'var(--fs-cyan)' }}>
                  {systemStatus.label === 'UNAVAILABLE' ? '—' : activeSourcesCount}
                </strong>
              </span>
              <span>
                CHECKPOINTS:{' '}
                <strong style={{ color: 'var(--fs-blue)' }}>
                  {systemStatus.label === 'UNAVAILABLE'
                    ? '—'
                    : checkpoints?.length || streamState?.checkpoints_count || 0}
                </strong>
              </span>
            </div>
          </div>

          {/* Open Upper-Middle Space for the 3D Camera Aperture Particle Sculpture */}
          <div className="flex-1 min-h-[210px] sm:min-h-[260px] lg:min-h-[300px] pointer-events-none flex items-end justify-between pb-3">
            <div
              data-hero-stagger
              className="font-mono text-[10px] sm:text-[11px] tracking-[0.2em] uppercase opacity-75"
              style={{ color: 'var(--fs-cyan)' }}
            >
              SAKSHYA (साक्ष्य) // EVERY FRAME HAS A STORY. EVERY STORY DESERVES PROOF.
            </div>
            <div
              data-hero-stagger
              className="hidden sm:flex items-center gap-2 font-mono text-[10px] tracking-[0.2em] uppercase opacity-65"
            >
              <span className="w-6 h-[1px]" style={{ backgroundColor: 'var(--fs-cyan)' }} />
              <span>01 // OPTICAL INGEST APERTURE</span>
            </div>
          </div>

          {/* Bottom Editorial Hero Composition */}
          <div className="space-y-6 sm:space-y-7 max-w-6xl">
            <h1
              className="font-display font-bold uppercase tracking-[-0.035em] leading-[0.94]"
              style={{ fontSize: 'clamp(2.65rem, 6.9vw, 6.6rem)' }}
            >
              <span className="block overflow-hidden pb-1">
                <span data-hero-word className="inline-block will-change-transform mr-[0.22em]">
                  PROVE
                </span>
                <span
                  data-hero-word
                  className="inline-block will-change-transform fs-text-stroke"
                >
                  WHAT
                </span>
              </span>
              <span className="block overflow-hidden pb-1">
                <span data-hero-word className="inline-block will-change-transform mr-[0.22em]">
                  YOU
                </span>
                <span
                  data-hero-word
                  className="inline-block will-change-transform"
                  style={{ color: 'var(--fs-cyan)' }}
                >
                  CAPTURE.
                </span>
              </span>
            </h1>

            <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
              <SplitCharactersParagraph
                text={HERO_DESCRIPTION}
                className="text-sm sm:text-base lg:text-[17px] leading-relaxed max-w-xl"
                style={{ color: isDark ? '#9CA7B8' : '#4A5568' }}
              />

              <div data-hero-stagger className="flex flex-wrap items-center gap-3 shrink-0">
                <button
                  type="button"
                  data-cursor="cta"
                  data-cursor-label="SCROLL"
                  onClick={() =>
                    techSectionRef.current?.scrollIntoView({
                      behavior: prefersReducedMotion ? 'auto' : 'smooth',
                    })
                  }
                  className="px-6 py-3.5 rounded-full font-mono text-xs font-semibold uppercase tracking-[0.14em] border inline-flex items-center gap-2.5 transition-all duration-300 hover:border-[var(--fs-cyan)] hover:text-[var(--fs-cyan)] fs-touch-target"
                  style={{
                    backgroundColor: isDark ? 'rgba(18, 21, 29, 0.72)' : 'rgba(255,255,255,0.88)',
                    borderColor: 'var(--fs-border-strong)',
                    color: 'var(--fs-text)',
                  }}
                >
                  <span>Explore SAKSHYA</span>
                  <ArrowDown className="w-3.5 h-3.5" style={{ color: 'var(--fs-cyan)' }} />
                </button>

                <button
                  type="button"
                  data-cursor="cta"
                  data-cursor-label="OPEN"
                  onClick={() => onLaunchDashboard('overview')}
                  className="px-6 py-3.5 rounded-full font-mono text-xs font-bold uppercase tracking-[0.14em] inline-flex items-center gap-2.5 transition-all duration-300 hover:brightness-110 hover:-translate-y-0.5 fs-touch-target"
                  style={{
                    backgroundImage: 'linear-gradient(110deg, var(--fs-cyan), var(--fs-blue))',
                    color: isDark ? '#0B0D12' : '#FFFFFF',
                    boxShadow: 'var(--fs-glow-cyan)',
                  }}
                >
                  {systemStatus.label === 'COMPROMISED' ? (
                    <ShieldAlert className="w-4 h-4 shrink-0" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                  )}
                  <span>Open Command Centre</span>
                  <ArrowRight className="w-3.5 h-3.5 shrink-0" />
                </button>
              </div>
            </div>

            {/* Bottom Scroll Cue */}
            <div
              data-hero-stagger
              data-scroll-indicator
              className="pt-2 flex items-center justify-between text-[11px] font-mono tracking-[0.18em] uppercase fs-text-subtle"
            >
              <a
                href="#technology"
                onClick={(e) => {
                  e.preventDefault();
                  techSectionRef.current?.scrollIntoView({
                    behavior: prefersReducedMotion ? 'auto' : 'smooth',
                  });
                }}
                data-cursor="sm"
                className="inline-flex items-center gap-2 hover:text-[var(--fs-cyan)] transition-colors"
              >
                <span
                  className={`inline-block w-1.5 h-1.5 rounded-full ${
                    !prefersReducedMotion ? 'animate-bounce' : ''
                  }`}
                  style={{ backgroundColor: 'var(--fs-cyan)' }}
                />
                <span>Scroll to Morph Particle Topology</span>
              </a>
              <span className="hidden sm:inline">{systemStatus.detail}</span>
            </div>
          </div>
        </section>

        {/* ================================================================
            SECTION TWO — HOW SAKSHYA WORKS (#technology)
           ================================================================ */}
        <section
          id="technology"
          ref={techSectionRef}
          className="relative py-24 sm:py-32 lg:py-40 overflow-hidden"
        >
          {/* Massive Scroll-Driven Marquee Ribbon Behind Shield Composition */}
          <div className="mb-16 sm:mb-24 overflow-hidden select-none" aria-hidden="true">
            <div
              ref={techMarqueeRef}
              className="flex w-max items-center whitespace-nowrap will-change-transform"
            >
              {Array.from({ length: 4 }).map((_, idx) => (
                <div
                  key={idx}
                  className="font-display font-bold uppercase tracking-[-0.03em] leading-none text-[clamp(3.2rem,9.5vw,8.75rem)] flex items-center"
                >
                  <span style={{ color: isDark ? '#F3F5FA' : '#0D131F' }}>THE SCIENCE</span>
                  <span className="mx-4 sm:mx-7 fs-text-stroke">OF TRUST</span>
                  <span className="mx-4 sm:mx-7 font-mono" style={{ color: 'var(--fs-cyan)' }}>
                    —
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="max-w-[1480px] mx-auto px-4 sm:px-8 space-y-12">
            {/* Section Calibration Label */}
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="space-y-2 max-w-xl">
                <div className="text-[11px] font-mono tracking-[0.22em] uppercase" style={{ color: 'var(--fs-cyan)' }}>
                  02 // Cryptographic Verification Pipeline
                </div>
                <p className="text-sm sm:text-base fs-text-muted">
                  From raw optical ingest to Ed25519 anchored audit trails, every transformation preserves deterministic evidence ordering without altering source bytes.
                </p>
              </div>
              <button
                type="button"
                data-cursor="md"
                onClick={() => onLaunchDashboard('chain')}
                className="inline-flex items-center gap-2 font-mono text-xs uppercase tracking-[0.16em] hover:text-[var(--fs-cyan)] transition-colors fs-touch-target"
                style={{ color: 'var(--fs-text)' }}
              >
                <span>Open 3D Hash Chain</span>
                <ArrowUpRight className="w-4 h-4" style={{ color: 'var(--fs-cyan)' }} />
              </button>
            </div>

            {/* Four Minimal Hover-Inversion Content Columns */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 border-t" style={{ borderColor: 'var(--fs-border)' }}>
              {TECH_COLUMNS.map((col) => (
                <button
                  key={col.num}
                  type="button"
                  data-tech-col
                  data-cursor="xl"
                  data-cursor-label="VIEW"
                  onClick={() => onLaunchDashboard(col.tab)}
                  className="group relative overflow-hidden text-left p-6 sm:p-8 lg:p-9 min-h-[260px] sm:min-h-[300px] flex flex-col justify-between border-b md:odd:border-r lg:border-r lg:last:border-r-0 transition-colors focus-visible:outline-none"
                  style={{
                    borderColor: 'var(--fs-border)',
                    backgroundColor: isDark ? 'rgba(11, 13, 18, 0.42)' : 'rgba(255, 255, 255, 0.62)',
                  }}
                >
                  {/* Upward Light/Dark Panel Wipe on Hover & Keyboard Focus */}
                  <span
                    aria-hidden="true"
                    className={`absolute inset-0 z-0 pointer-events-none transform translate-y-full group-hover:translate-y-0 group-focus-visible:translate-y-0 transition-transform duration-500 motion-reduce:transition-none ease-[cubic-bezier(0.22,1,0.36,1)] ${
                      isDark ? 'bg-[#F3F5FA]' : 'bg-[#0B0D12]'
                    }`}
                  />

                  {/* Difference-Blended Inverted Copy */}
                  <div className="relative z-10 flex items-baseline justify-between gap-2 mix-blend-difference text-white">
                    <span className="font-mono text-xs tracking-[0.2em] opacity-80">
                      {col.num}
                    </span>
                    <ArrowUpRight className="w-4 h-4 transition-transform duration-300 group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                  </div>

                  <div className="relative z-10 space-y-4 my-6 mix-blend-difference text-white">
                    <h3 className="font-display font-bold text-2xl sm:text-3xl tracking-tight">
                      {col.num} — {col.title}
                    </h3>
                    <div className="h-[1px] w-full bg-current opacity-25" />
                    <p className="text-sm leading-relaxed opacity-85">{col.copy}</p>
                  </div>

                  <div className="relative z-10 font-mono text-[10px] tracking-[0.18em] uppercase opacity-75 mix-blend-difference text-white">
                    {col.tag}
                  </div>
                </button>
              ))}
            </div>

            {/* Interactive Architecture & Live Cryptographic Workflow Preview */}
            {(() => {
              const stageStage = TECH_COLUMNS.find((c) => c.num === selectedStageNum) || TECH_COLUMNS[0];
              const frameCount = streamState?.frames_captured || 0;
              const cpCount = checkpoints?.length || streamState?.checkpoints_count || 0;
              const stageTelemetry =
                stageStage.num === '01'
                  ? `Active Sources: ${activeSourcesCount} streaming · ${connectedDevicesCount} device(s) paired · Mode: ${streamState?.status || 'IDLE'}`
                  : stageStage.num === '02'
                  ? hasLiveFrame
                    ? `Latest Frame #${latestFrame.frame_id} SHA-256: ${latestFrame.frame_hash}`
                    : `Container & Frame SHA-256: 64-char hex digest computed server-side (${frameCount} sealed in vault)`
                  : stageStage.num === '03'
                  ? hasLiveFrame
                    ? `FS1-LINK Chain Head (#${latestFrame.frame_id}): ${latestFrame.chain_hash}`
                    : `FS1-LINK Deterministic Ordering: SHA256(frame_hash || prev_chain_hash || frame_id || timestamp)`
                  : publicKeyInfo?.public_key_fingerprint
                  ? `Ed25519 Fingerprint ${publicKeyInfo.public_key_fingerprint.slice(0, 16)}… · ${cpCount} signed checkpoint(s) · Status: ${systemStatus.label}`
                  : `Ed25519 Signed Checkpoints: Periodic 15-frame anchors independently verifiable via public key`;

              return (
                <div
                  className="rounded-2xl border p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 font-mono text-xs"
                  style={{
                    backgroundColor: isDark ? 'rgba(18, 21, 29, 0.72)' : 'rgba(255, 255, 255, 0.85)',
                    borderColor: 'var(--fs-border-strong)',
                    backdropFilter: 'blur(12px)',
                  }}
                >
                  <div className="space-y-2 min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Cryptographic Workflow Stages">
                      {TECH_COLUMNS.map((st) => {
                        const active = st.num === stageStage.num;
                        return (
                          <button
                            key={st.num}
                            type="button"
                            role="tab"
                            aria-selected={active}
                            onClick={() => setSelectedStageNum(st.num)}
                            className="px-3 py-1.5 rounded-xl border text-[11px] font-semibold transition-colors"
                            style={{
                              backgroundColor: active ? 'var(--fs-accent-soft)' : 'transparent',
                              borderColor: active ? 'var(--fs-cyan)' : 'var(--fs-border)',
                              color: active ? 'var(--fs-cyan)' : 'var(--fs-text-muted)',
                            }}
                          >
                            {st.num}. {st.title}
                          </button>
                        );
                      })}
                    </div>
                    <div className="text-[11px] fs-text-muted break-all leading-relaxed pt-1">
                      <span className="font-bold mr-1.5" style={{ color: 'var(--fs-text)' }}>
                        [{stageStage.tag}]
                      </span>
                      {stageTelemetry}
                    </div>
                  </div>

                  <button
                    type="button"
                    data-cursor="md"
                    onClick={() => onLaunchDashboard(stageStage.tab)}
                    className="fs-btn-secondary shrink-0 whitespace-nowrap"
                  >
                    <span>Inspect {stageStage.title}</span>
                    <ArrowUpRight className="w-3.5 h-3.5" style={{ color: 'var(--fs-cyan)' }} />
                  </button>
                </div>
              );
            })()}
          </div>
        </section>

        {/* ================================================================
            SECTION THREE — TRUST AND FORENSICS (#security)
           ================================================================ */}
        <section
          id="security"
          ref={securitySectionRef}
          className="relative py-24 sm:py-32 lg:py-40 overflow-hidden"
        >
          <div className="max-w-[1480px] mx-auto px-4 sm:px-8 grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-10 items-center">
            {/* Left / Central Content Column */}
            <div className="lg:col-span-7 space-y-8 sm:space-y-10">
              <div data-security-reveal className="text-[11px] font-mono tracking-[0.22em] uppercase" style={{ color: 'var(--fs-cyan)' }}>
                03 // Evidence Integrity & Forensic Proof
              </div>

              <h2
                data-security-reveal
                className="font-display font-bold uppercase tracking-[-0.03em] leading-[0.95] text-left"
                style={{ fontSize: 'clamp(2.5rem, 5.8vw, 5.2rem)' }}
              >
                <span className="block">TRUST IS</span>
                <span className="block fs-text-stroke">NOT ASSUMED.</span>
                <span className="block" style={{ color: 'var(--fs-cyan)' }}>
                  IT IS VERIFIED.
                </span>
              </h2>

              <p
                data-security-reveal
                className="text-sm sm:text-base lg:text-[17px] leading-relaxed max-w-2xl"
                style={{ color: isDark ? '#9CA7B8' : '#4A5568' }}
              >
                SAKSHYA transforms captured footage into structured cryptographic evidence—every fingerprint connects to an unbroken chain, every checkpoint strengthens the evidence record, and every modification leaves a verifiable inconsistency.
              </p>

              {/* Three Prominent Capability Rows */}
              <div
                data-security-reveal
                className="divide-y border-y"
                style={{
                  borderColor: 'var(--fs-border)',
                  backgroundColor: isDark ? 'rgba(11, 13, 18, 0.42)' : 'rgba(255, 255, 255, 0.56)',
                  backdropFilter: 'blur(8px)',
                }}
              >
                {SECURITY_CAPABILITIES.map((cap) => (
                  <button
                    key={cap.code}
                    type="button"
                    data-cursor="md"
                    onClick={() => onLaunchDashboard(cap.tab)}
                    className="w-full py-5 px-2 sm:px-3 text-left flex items-start sm:items-center justify-between gap-4 group transition-colors hover:bg-white/[0.03] focus-visible:outline-none"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-3">
                        <span className="font-mono text-[11px] tracking-[0.18em]" style={{ color: 'var(--fs-cyan)' }}>
                          {cap.code}
                        </span>
                        <h3 className="font-display font-bold text-base sm:text-lg tracking-wide group-hover:text-[var(--fs-cyan)] transition-colors">
                          {cap.title}
                        </h3>
                      </div>
                      <p className="text-xs sm:text-sm fs-text-muted max-w-xl">{cap.detail}</p>
                    </div>
                    <ArrowUpRight className="w-4 h-4 shrink-0 fs-text-subtle group-hover:text-[var(--fs-cyan)] group-hover:translate-x-0.5 transition-all" />
                  </button>
                ))}
              </div>
            </div>

            {/* Right Forensic Metadata Stage Framing the 3D Fingerprint & Scanning Beam */}
            <div data-security-reveal className="lg:col-span-5 space-y-4">
              <div
                className="relative overflow-hidden rounded-2xl border p-5 sm:p-6 font-mono text-xs space-y-4"
                style={{
                  backgroundColor: isDark ? 'rgba(18, 21, 29, 0.78)' : 'rgba(255, 255, 255, 0.86)',
                  borderColor: 'var(--fs-border-strong)',
                  backdropFilter: 'blur(12px)',
                }}
              >
                {/* Optical Scanning Line Accent Across Specimen Card */}
                {!prefersReducedMotion && (
                  <div
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-x-0 h-[2px] animate-fs-scanline"
                    style={{
                      backgroundImage: 'linear-gradient(90deg, transparent, var(--fs-cyan), transparent)',
                      boxShadow: '0 0 12px var(--fs-cyan)',
                    }}
                  />
                )}

                <div className="flex items-center justify-between gap-2 pb-3 border-b" style={{ borderColor: 'var(--fs-border)' }}>
                  <span className="uppercase tracking-[0.16em] text-[10px] fs-text-subtle">
                    Cryptographic Telemetry Inspector
                  </span>
                  <span
                    className="px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider"
                    style={{
                      backgroundColor: hasLiveFrame ? 'var(--fs-success-bg)' : 'var(--fs-info-bg)',
                      color: hasLiveFrame ? 'var(--fs-green)' : 'var(--fs-blue)',
                      border: `1px solid ${hasLiveFrame ? 'var(--fs-success-border)' : 'var(--fs-info-border)'}`,
                    }}
                  >
                    {hasLiveFrame ? 'LIVE EVIDENCE RECORD' : 'ILLUSTRATIVE SCHEMA'}
                  </span>
                </div>

                <div className="space-y-3">
                  <div>
                    <div className="text-[10px] fs-text-subtle uppercase">SHA-256 FRAME HASH</div>
                    <div className="mt-1 break-all text-[11px]" style={{ color: 'var(--fs-text)' }}>
                      {hasLiveFrame
                        ? latestFrame.frame_hash
                        : '64-hex lowercase SHA-256 digest computed from stored JPEG bytes'}
                    </div>
                  </div>

                  <div>
                    <div className="text-[10px] fs-text-subtle uppercase">FS1-LINK CHAIN HEAD</div>
                    <div className="mt-1 break-all text-[11px]" style={{ color: 'var(--fs-cyan)' }}>
                      {hasLiveFrame
                        ? latestFrame.chain_hash
                        : 'Deterministic link(frame_hash, prev_chain_hash, seq, utc_timestamp)'}
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3 pt-1">
                    <div>
                      <div className="text-[10px] fs-text-subtle uppercase">ED25519 KEY</div>
                      <div className="mt-1 text-[11px] truncate" style={{ color: 'var(--fs-blue)' }}>
                        {publicKeyInfo?.public_key_fingerprint
                          ? `${publicKeyInfo.public_key_fingerprint.slice(0, 16)}…`
                          : 'Ed25519 Public Key'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] fs-text-subtle uppercase">FRAME ID</div>
                      <div className="mt-1 text-[11px]">
                        {hasLiveFrame ? `#${latestFrame.frame_id}` : 'Awaiting capture'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] fs-text-subtle uppercase">CHAIN STATUS</div>
                      <div className="mt-1 text-[11px] font-bold" style={{ color: systemStatus.textColor }}>
                        {systemStatus.label}
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] fs-text-subtle uppercase">CHECKPOINT STATUS</div>
                      <div className="mt-1 text-[11px]">
                        {systemStatus.label === 'UNAVAILABLE'
                          ? 'Unavailable'
                          : `${checkpoints?.length || streamState?.checkpoints_count || 0} Anchored`}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Explicit Cryptographic Honesty Notice (Section 16) */}
                <div
                  className="pt-3 border-t text-[10px] leading-relaxed fs-text-muted"
                  style={{ borderColor: 'var(--fs-border)' }}
                >
                  Post-capture verification scope: SHA-256, FS1-LINK, and Ed25519 confirm integrity and continuity after trusted capture ingest; cryptographic proof never certifies the physical truth of the scene prior to capture.
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ================================================================
            PRODUCT CAPABILITIES MARQUEE ROWS (#capabilities)
           ================================================================ */}
        <section
          id="capabilities"
          ref={capabilitiesSectionRef}
          className="relative py-16 sm:py-24 border-t"
          style={{ borderColor: 'var(--fs-border)' }}
        >
          <div className="max-w-[1480px] mx-auto px-4 sm:px-8 mb-6 flex items-center justify-between text-[11px] font-mono tracking-[0.2em] uppercase fs-text-subtle">
            <span>Cryptographic Pipeline</span>
            <span>Hover Rows To Inspect</span>
          </div>

          <div className="border-t" style={{ borderColor: 'var(--fs-border)' }}>
            {MARQUEE_ROWS.map((row) => (
              <KineticMarqueeRow
                key={row.id}
                row={row}
                isDark={isDark}
                prefersReducedMotion={prefersReducedMotion}
              />
            ))}
          </div>
        </section>

        {/* ================================================================
            WORKSPACE PORTAL INDEX & MINIMAL FOOTER (#explore)
           ================================================================ */}
        <section
          id="explore"
          className="relative py-20 sm:py-28 max-w-[1480px] mx-auto px-4 sm:px-8"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
            <div className="lg:col-span-5 space-y-5">
              <div className="text-[11px] font-mono tracking-[0.22em] uppercase" style={{ color: 'var(--fs-cyan)' }}>
                04 // Operations Workspace
              </div>
              <h2 className="font-display font-bold uppercase tracking-[-0.025em] text-3xl sm:text-5xl leading-[0.98]">
                INSPECT LIVE EVIDENCE.
              </h2>
              <p className="text-sm sm:text-base fs-text-muted max-w-md">
                Enter the SAKSHYA Command Centre to manage paired camera nodes ({connectedDevicesCount} online), resume persisted investigations ({investigations.length} recorded{activeInvestigation ? ` · latest ${activeInvestigation.verification_status}` : ''}), verify signed checkpoints, or run isolated tampering simulations safely.
              </p>
              <div className="flex flex-wrap gap-3 pt-2">
                <button
                  type="button"
                  data-cursor="cta"
                  data-cursor-label="OPEN"
                  onClick={() => onLaunchDashboard('overview')}
                  className="px-6 py-3.5 rounded-full font-mono text-xs font-bold uppercase tracking-[0.14em] inline-flex items-center gap-2.5 transition-all hover:brightness-110 fs-touch-target"
                  style={{
                    backgroundImage: 'linear-gradient(110deg, var(--fs-cyan), var(--fs-blue))',
                    color: isDark ? '#0B0D12' : '#FFFFFF',
                    boxShadow: 'var(--fs-glow-cyan)',
                  }}
                >
                  <span>Open Command Centre</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  data-cursor="md"
                  onClick={() => onLaunchDashboard('multidevice')}
                  className="px-5 py-3.5 rounded-full font-mono text-xs font-semibold uppercase tracking-[0.14em] border inline-flex items-center gap-2 transition-colors hover:border-[var(--fs-cyan)] hover:text-[var(--fs-cyan)] fs-touch-target"
                  style={{
                    backgroundColor: isDark ? 'rgba(18, 21, 29, 0.72)' : 'rgba(255,255,255,0.88)',
                    borderColor: 'var(--fs-border-strong)',
                  }}
                >
                  <QrCode className="w-4 h-4" style={{ color: 'var(--fs-blue)' }} />
                  <span>Pair Mobile Camera</span>
                </button>
              </div>
            </div>

            <div
              className="lg:col-span-7 divide-y border-y"
              style={{
                borderColor: 'var(--fs-border)',
                backgroundColor: isDark ? 'rgba(11, 13, 18, 0.45)' : 'rgba(255, 255, 255, 0.65)',
                backdropFilter: 'blur(8px)',
              }}
            >
              {WORKSPACE_ENTRY_ROWS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  data-cursor="md"
                  onClick={() => onLaunchDashboard(item.id)}
                  className="w-full py-4 px-3 sm:px-4 text-left flex items-center justify-between gap-4 group transition-colors hover:bg-white/[0.03] focus-visible:outline-none"
                >
                  <div className="min-w-0">
                    <div className="font-display font-bold text-sm sm:text-base group-hover:text-[var(--fs-cyan)] transition-colors truncate">
                      {item.label}
                    </div>
                    <div className="font-mono text-[11px] fs-text-muted truncate">{item.sub}</div>
                  </div>
                  <ArrowUpRight className="w-4 h-4 shrink-0 fs-text-subtle group-hover:text-[var(--fs-cyan)] group-hover:translate-x-0.5 transition-all" />
                </button>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer
        className="relative z-10 border-t py-10 px-4 sm:px-8"
        style={{
          borderColor: 'var(--fs-border)',
          backgroundColor: isDark ? 'rgba(11, 13, 18, 0.72)' : 'rgba(241, 244, 249, 0.78)',
          backdropFilter: 'blur(10px)',
        }}
      >
        <div className="max-w-[1480px] mx-auto grid grid-cols-1 md:grid-cols-12 gap-8 pb-8 border-b fs-divider">
          <div className="md:col-span-5 space-y-2.5">
            <div className="flex items-center gap-2 font-display font-bold text-base tracking-[0.14em]">
              <span>
                SAKS<span style={{ color: 'var(--fs-cyan)' }}>HYA</span>
              </span>
              <span
                className="text-[10px] font-mono px-1.5 py-0.5 rounded border"
                style={{
                  backgroundColor: 'var(--fs-accent-soft)',
                  borderColor: 'var(--fs-glass-border)',
                  color: 'var(--fs-cyan)',
                }}
              >
                साक्ष्य
              </span>
            </div>
            <p className="text-xs fs-text-muted max-w-md leading-relaxed">
              Every Frame Has a Story. Every Story Deserves Proof. Cryptographic chain custody, server-enforced RBAC, and isolated forensic verification.
            </p>
          </div>

          <div className="md:col-span-4 space-y-2 font-mono text-xs">
            <div className="text-[10px] uppercase tracking-[0.18em] fs-text-subtle font-bold">
              Operations Console
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              {[
                { tab: 'overview', label: 'Dashboard Overview' },
                { tab: 'upload', label: 'Video Analysis' },
                { tab: 'multidevice', label: 'Multi-Device Wall' },
                { tab: 'chain', label: '3D Hash Chain' },
                { tab: 'checkpoints', label: 'Signed Checkpoints' },
                { tab: 'reports', label: 'Forensic Reports' },
              ].map((link) => (
                <button
                  key={link.tab}
                  type="button"
                  onClick={() => onLaunchDashboard(link.tab)}
                  className="text-left fs-text-muted hover:text-[var(--fs-cyan)] transition-colors py-0.5"
                >
                  {link.label} →
                </button>
              ))}
            </div>
          </div>

          <div className="md:col-span-3 space-y-2 font-mono text-[11px]">
            <div className="text-[10px] uppercase tracking-[0.18em] fs-text-subtle font-bold">
              Verification Scope
            </div>
            <p className="fs-text-muted leading-relaxed">
              SHA-256 + FS1-LINK + Ed25519 verify integrity from trusted sealing onward. System Status:{' '}
              <strong style={{ color: systemStatus.textColor }}>{systemStatus.label}</strong>
            </p>
          </div>
        </div>

        <div className="max-w-[1480px] mx-auto pt-5 flex flex-wrap items-center justify-between gap-4 font-mono text-[11px] tracking-[0.14em] uppercase fs-text-subtle">
          <span>SAKSHYA (साक्ष्य) // CRYPTOGRAPHIC VIDEO INTEGRITY PLATFORM</span>
          <span>EVERY FRAME HAS A STORY. EVERY STORY DESERVES PROOF.</span>
        </div>
      </footer>
    </div>
  );
}

export default LandingPage;
