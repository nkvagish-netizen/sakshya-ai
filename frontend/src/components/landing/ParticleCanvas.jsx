import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import {
  createMorphParticleAttributes,
  resolveAdaptiveParticleCount,
} from './particleShapes';
import {
  AMBIENT_DUST_FRAGMENT_SHADER,
  AMBIENT_DUST_VERTEX_SHADER,
  PARTICLE_FRAGMENT_SHADER,
  PARTICLE_VERTEX_SHADER,
} from './particleShaders';

function isWebGLSupported() {
  try {
    const testCanvas = document.createElement('canvas');
    return Boolean(
      window.WebGLRenderingContext &&
        (testCanvas.getContext('webgl2') ||
          testCanvas.getContext('webgl') ||
          testCanvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}

/**
 * Static SVG visual rendered gracefully if WebGL fails or context is lost.
 */
function WebGLFallbackBackdrop({ isDark }) {
  const strokePrimary = isDark ? '#39D8E8' : '#087F91';
  const strokeSecondary = isDark ? '#55A6FF' : '#2879D8';
  const ringBorder = isDark ? 'rgba(85, 166, 255, 0.18)' : 'rgba(40, 121, 216, 0.18)';

  return (
    <div
      className="fixed inset-0 z-0 pointer-events-none overflow-hidden flex items-center justify-center"
      aria-hidden="true"
    >
      <svg
        viewBox="0 0 900 900"
        className="w-[82vmin] max-w-[780px] h-auto opacity-45"
      >
        <defs>
          <radialGradient id="fsFallbackGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor={strokePrimary} stopOpacity="0.22" />
            <stop offset="55%" stopColor={strokeSecondary} stopOpacity="0.08" />
            <stop offset="100%" stopColor={strokeSecondary} stopOpacity="0" />
          </radialGradient>
        </defs>
        <circle cx="450" cy="450" r="390" fill="url(#fsFallbackGlow)" />
        <circle cx="450" cy="450" r="340" fill="none" stroke={ringBorder} strokeWidth="1.2" strokeDasharray="6 8" />
        <circle cx="450" cy="450" r="250" fill="none" stroke={strokeSecondary} strokeOpacity="0.32" strokeWidth="1.5" />
        <circle cx="450" cy="450" r="145" fill="none" stroke={strokePrimary} strokeOpacity="0.45" strokeWidth="1.5" />
        {/* Stylized aperture iris facets */}
        {Array.from({ length: 9 }).map((_, idx) => {
          const a = (idx / 9) * Math.PI * 2;
          const x1 = 450 + Math.cos(a) * 145;
          const y1 = 450 + Math.sin(a) * 145;
          const x2 = 450 + Math.cos(a + 0.58) * 250;
          const y2 = 450 + Math.sin(a + 0.58) * 250;
          return (
            <line
              key={idx}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke={strokePrimary}
              strokeOpacity="0.38"
              strokeWidth="1.4"
            />
          );
        })}
      </svg>
    </div>
  );
}

/**
 * Persistent Fixed Three.js Particle Scene
 * Renders 14,000-60,000 morphing cryptographic particles behind the landing page,
 * controlled imperatively via `controllerRef` (driven by GSAP ScrollTrigger) with zero React re-renders per frame.
 */
export function ParticleCanvas({
  controllerRef,
  isDark = true,
  prefersReducedMotion = false,
  onInitStage,
  onSceneReady,
  onParticleCountResolved,
}) {
  const containerRef = useRef(null);
  const [webglUnavailable, setWebglUnavailable] = useState(() => !isWebGLSupported());
  const isDarkRef = useRef(isDark);
  const reducedMotionRef = useRef(prefersReducedMotion);
  const onInitStageRef = useRef(onInitStage);
  const onSceneReadyRef = useRef(onSceneReady);
  const onParticleCountResolvedRef = useRef(onParticleCountResolved);
  const materialRef = useRef(null);
  const dustMaterialRef = useRef(null);

  useEffect(() => {
    onInitStageRef.current = onInitStage;
    onSceneReadyRef.current = onSceneReady;
    onParticleCountResolvedRef.current = onParticleCountResolved;
  }, [onInitStage, onSceneReady, onParticleCountResolved]);

  useEffect(() => {
    isDarkRef.current = isDark;
    const mat = materialRef.current;
    const dustMat = dustMaterialRef.current;
    if (mat) {
      mat.blending = isDark ? THREE.AdditiveBlending : THREE.NormalBlending;
      mat.uniforms.uIsDark.value = isDark ? 1.0 : 0.0;
      mat.uniforms.uColorBlue.value.set(isDark ? '#55A6FF' : '#1E64BE');
      mat.uniforms.uColorCyan.value.set(isDark ? '#39D8E8' : '#067B8C');
      mat.uniforms.uColorHighlight.value.set(isDark ? '#F3F5FA' : '#0B0D12');
      mat.needsUpdate = true;
    }
    if (dustMat) {
      dustMat.blending = isDark ? THREE.AdditiveBlending : THREE.NormalBlending;
      dustMat.uniforms.uColorBlue.value.set(isDark ? '#55A6FF' : '#2879D8');
      dustMat.uniforms.uColorCyan.value.set(isDark ? '#39D8E8' : '#087F91');
      dustMat.uniforms.uOpacity.value = isDark ? 0.34 : 0.22;
      dustMat.needsUpdate = true;
    }
  }, [isDark]);

  useEffect(() => {
    reducedMotionRef.current = prefersReducedMotion;
    if (materialRef.current) {
      materialRef.current.uniforms.uReducedMotion.value = prefersReducedMotion ? 1.0 : 0.0;
    }
    if (dustMaterialRef.current) {
      dustMaterialRef.current.uniforms.uReducedMotion.value = prefersReducedMotion ? 1.0 : 0.0;
    }
  }, [prefersReducedMotion]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || webglUnavailable) {
      onInitStageRef.current?.({ stage: 'webgl_fallback', progress: 92 });
      onSceneReadyRef.current?.(false);
      return undefined;
    }

    let renderer = null;
    let scene = null;
    let camera = null;
    let mainGeometry = null;
    let mainMaterial = null;
    let mainPoints = null;
    let dustGeometry = null;
    let dustMaterial = null;
    let dustPoints = null;
    let rafId = null;
    let resizeObserver = null;
    let isDisposed = false;
    let isContextLost = false;
    let isTabHidden = typeof document !== 'undefined' ? document.hidden : false;

    const handleVisibilityChange = () => {
      isTabHidden = document.hidden;
    };

    try {
      onInitStageRef.current?.({ stage: 'renderer_init', progress: 34 });

      renderer = new THREE.WebGLRenderer({
        antialias: false,
        alpha: true,
        powerPreference: 'high-performance',
        stencil: false,
        depth: false,
      });

      const dprCap = window.innerWidth < 768 ? 1.5 : 2.0;
      const pixelRatio = Math.min(window.devicePixelRatio || 1, dprCap);
      renderer.setPixelRatio(pixelRatio);
      renderer.setSize(window.innerWidth, window.innerHeight, false);
      renderer.setClearColor(0x000000, 0);
      renderer.domElement.style.width = '100%';
      renderer.domElement.style.height = '100%';
      renderer.domElement.style.display = 'block';
      container.innerHTML = '';
      container.appendChild(renderer.domElement);

      scene = new THREE.Scene();

      const getCameraFov = (w) => (w < 640 ? 52 : w < 1024 ? 48 : 44);
      camera = new THREE.PerspectiveCamera(
        getCameraFov(window.innerWidth),
        window.innerWidth / Math.max(1, window.innerHeight),
        0.1,
        100
      );
      camera.position.set(0, 0, controllerRef.current?.cameraZ ?? 9.0);

      // Step 2: Generate procedural 3-shape particle cloud geometry
      const particleCount = resolveAdaptiveParticleCount();
      onParticleCountResolvedRef.current?.(particleCount);
      onInitStageRef.current?.({ stage: 'geometry_build', progress: 64 });

      const attrs = createMorphParticleAttributes(particleCount);

      mainGeometry = new THREE.BufferGeometry();
      mainGeometry.setAttribute('position', new THREE.BufferAttribute(attrs.position, 3));
      mainGeometry.setAttribute('position2', new THREE.BufferAttribute(attrs.position2, 3));
      mainGeometry.setAttribute('position3', new THREE.BufferAttribute(attrs.position3, 3));
      mainGeometry.setAttribute('aRandom', new THREE.BufferAttribute(attrs.aRandom, 4));
      mainGeometry.setAttribute('aSeed', new THREE.BufferAttribute(attrs.aSeed, 1));
      mainGeometry.setAttribute('aSize', new THREE.BufferAttribute(attrs.aSize, 1));

      const darkNow = isDarkRef.current;
      mainMaterial = new THREE.ShaderMaterial({
        vertexShader: PARTICLE_VERTEX_SHADER,
        fragmentShader: PARTICLE_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
        blending: darkNow ? THREE.AdditiveBlending : THREE.NormalBlending,
        uniforms: {
          uTime: { value: 0 },
          uMorph12: { value: controllerRef.current?.morph12 ?? 0 },
          uMorph23: { value: controllerRef.current?.morph23 ?? 0 },
          uIntroProgress: { value: controllerRef.current?.introProgress ?? 0 },
          uPixelRatio: { value: pixelRatio },
          uPointScale: { value: window.innerWidth < 768 ? 1.55 : 1.75 },
          uMouseLocal: { value: new THREE.Vector3(999, 999, 999) },
          uMouseActive: { value: 0 },
          uMouseRadius: { value: window.innerWidth < 768 ? 0.65 : 0.92 },
          uReducedMotion: { value: reducedMotionRef.current ? 1.0 : 0.0 },
          uScanBeamY: { value: 0 },
          uColorBlue: { value: new THREE.Color(darkNow ? '#55A6FF' : '#1E64BE') },
          uColorCyan: { value: new THREE.Color(darkNow ? '#39D8E8' : '#067B8C') },
          uColorHighlight: { value: new THREE.Color(darkNow ? '#F3F5FA' : '#0B0D12') },
          uOpacity: { value: controllerRef.current?.opacity ?? 0.95 },
          uIsDark: { value: darkNow ? 1.0 : 0.0 },
        },
      });
      materialRef.current = mainMaterial;

      const cloudGroup = new THREE.Group();
      mainPoints = new THREE.Points(mainGeometry, mainMaterial);
      mainPoints.frustumCulled = false;
      cloudGroup.add(mainPoints);
      scene.add(cloudGroup);

      // Step 3: Subtle floating atmospheric dust motes across depth
      const dustCount = window.innerWidth < 768 ? 220 : 520;
      const dustPositions = new Float32Array(dustCount * 3);
      const dustPhase = new Float32Array(dustCount);
      const dustScale = new Float32Array(dustCount);
      for (let i = 0; i < dustCount; i += 1) {
        const s1 = Math.sin(i * 12.9898) * 43758.5453;
        const r1 = s1 - Math.floor(s1);
        const s2 = Math.sin(i * 78.233 + 1.2) * 24634.6345;
        const r2 = s2 - Math.floor(s2);
        const s3 = Math.sin(i * 39.425 + 4.7) * 19534.1823;
        const r3 = s3 - Math.floor(s3);
        dustPositions[i * 3] = (r1 - 0.5) * 10.5;
        dustPositions[i * 3 + 1] = (r2 - 0.5) * 6.5;
        dustPositions[i * 3 + 2] = -2.2 + r3 * 3.6;
        dustPhase[i] = r1;
        dustScale[i] = 0.9 + r2 * 1.6;
      }
      dustGeometry = new THREE.BufferGeometry();
      dustGeometry.setAttribute('position', new THREE.BufferAttribute(dustPositions, 3));
      dustGeometry.setAttribute('aPhase', new THREE.BufferAttribute(dustPhase, 1));
      dustGeometry.setAttribute('aScale', new THREE.BufferAttribute(dustScale, 1));

      dustMaterial = new THREE.ShaderMaterial({
        vertexShader: AMBIENT_DUST_VERTEX_SHADER,
        fragmentShader: AMBIENT_DUST_FRAGMENT_SHADER,
        transparent: true,
        depthWrite: false,
        blending: darkNow ? THREE.AdditiveBlending : THREE.NormalBlending,
        uniforms: {
          uTime: { value: 0 },
          uPixelRatio: { value: pixelRatio },
          uReducedMotion: { value: reducedMotionRef.current ? 1.0 : 0.0 },
          uIntroProgress: { value: controllerRef.current?.introProgress ?? 0 },
          uColorBlue: { value: new THREE.Color(darkNow ? '#55A6FF' : '#2879D8') },
          uColorCyan: { value: new THREE.Color(darkNow ? '#39D8E8' : '#087F91') },
          uOpacity: { value: darkNow ? 0.34 : 0.22 },
        },
      });
      dustMaterialRef.current = dustMaterial;
      dustPoints = new THREE.Points(dustGeometry, dustMaterial);
      dustPoints.frustumCulled = false;
      scene.add(dustPoints);

      onInitStageRef.current?.({ stage: 'shaders_compiled', progress: 92 });

      // Pre-warm first render pass so shader compilation happens inside loader window
      renderer.compile(scene, camera);

      // Mouse raycasting against invisible mathematical interaction plane facing camera
      const raycaster = new THREE.Raycaster();
      const pointerNdc = new THREE.Vector2(99, 99);
      const smoothedNdc = new THREE.Vector2(0, 0);
      const planeNormal = new THREE.Vector3(0, 0, 1);
      const hitPlane = new THREE.Plane(planeNormal, 0);
      const planeTargetPoint = new THREE.Vector3();
      const worldHit = new THREE.Vector3();
      const localHit = new THREE.Vector3();
      let pointerInside = false;
      let smoothedPointerActive = 0;

      const isFinePointer =
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(hover: hover) and (pointer: fine)').matches;

      const handlePointerMove = (e) => {
        if (!isFinePointer || reducedMotionRef.current) return;
        const w = window.innerWidth || 1;
        const h = window.innerHeight || 1;
        pointerNdc.x = (e.clientX / w) * 2 - 1;
        pointerNdc.y = -(e.clientY / h) * 2 + 1;
        pointerInside = true;
      };

      const handlePointerLeave = () => {
        pointerInside = false;
      };

      if (isFinePointer) {
        window.addEventListener('pointermove', handlePointerMove, { passive: true });
        document.addEventListener('mouseleave', handlePointerLeave, { passive: true });
      }

      const handleContextLost = (e) => {
        e.preventDefault();
        isContextLost = true;
        if (rafId) {
          cancelAnimationFrame(rafId);
          rafId = null;
        }
        setWebglUnavailable(true);
      };

      const handleContextRestored = () => {
        isContextLost = false;
      };

      renderer.domElement.addEventListener('webglcontextlost', handleContextLost);
      renderer.domElement.addEventListener('webglcontextrestored', handleContextRestored);
      document.addEventListener('visibilitychange', handleVisibilityChange);

      const handleResize = () => {
        if (!renderer || !camera || isDisposed) return;
        const w = Math.max(1, window.innerWidth);
        const h = Math.max(1, window.innerHeight);
        const nextDpr = Math.min(window.devicePixelRatio || 1, w < 768 ? 1.5 : 2.0);
        renderer.setPixelRatio(nextDpr);
        renderer.setSize(w, h, false);
        camera.fov = getCameraFov(w);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        mainMaterial.uniforms.uPixelRatio.value = nextDpr;
        mainMaterial.uniforms.uPointScale.value = w < 640 ? 1.38 : w < 1024 ? 1.55 : 1.75;
        mainMaterial.uniforms.uMouseRadius.value = w < 768 ? 0.65 : 0.92;
        dustMaterial.uniforms.uPixelRatio.value = nextDpr;
      };

      window.addEventListener('resize', handleResize, { passive: true });
      if (typeof ResizeObserver !== 'undefined') {
        resizeObserver = new ResizeObserver(handleResize);
        resizeObserver.observe(document.documentElement);
      }

      let elapsed = 0;
      let lastTs = performance.now();

      const tick = (now) => {
        if (isDisposed || isContextLost) return;
        rafId = requestAnimationFrame(tick);

        const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
        lastTs = now;

        if (isTabHidden) return;

        const reduced = reducedMotionRef.current;
        if (!reduced) {
          elapsed += dt;
        }

        const ctrl = controllerRef.current || {};
        const targetCamZ = typeof ctrl.cameraZ === 'number' ? ctrl.cameraZ : 4.7;

        // Smooth camera parallax toward pointer on desktop (subtle & legible)
        const targetNdcX = pointerInside && !reduced ? pointerNdc.x : 0;
        const targetNdcY = pointerInside && !reduced ? pointerNdc.y : 0;
        smoothedNdc.x += (targetNdcX - smoothedNdc.x) * 0.06;
        smoothedNdc.y += (targetNdcY - smoothedNdc.y) * 0.06;

        camera.position.x = smoothedNdc.x * 0.28;
        camera.position.y = smoothedNdc.y * 0.2;
        camera.position.z += (targetCamZ - camera.position.z) * 0.08;
        camera.lookAt(0, 0, 0);

        // Frustum-aware sizing so Aperture/Shield/Fingerprint never clip at 320px portrait or ultrawide
        const w = Math.max(1, window.innerWidth);
        const h = Math.max(1, window.innerHeight);
        const aspect = w / h;
        const halfH = camera.position.z * Math.tan((camera.fov * Math.PI) / 360);
        const halfW = halfH * aspect;
        const fitWidthScale = (halfW * 0.84) / 1.62;
        const fitHeightScale = (halfH * 0.78) / 1.62;
        const baseRespScale = Math.min(0.84, fitWidthScale, fitHeightScale);

        const desiredScale = (typeof ctrl.scale === 'number' ? ctrl.scale : 1.0) * baseRespScale;
        const desktopHorizWeight = aspect < 0.9 ? 0.0 : aspect < 1.15 ? 0.45 : 1.0;
        const targetPosX = (typeof ctrl.offsetX === 'number' ? ctrl.offsetX : 0) * desktopHorizWeight;
        const targetPosY = (typeof ctrl.offsetY === 'number' ? ctrl.offsetY : 0) * (aspect < 0.85 ? 0.65 : 0.72);

        cloudGroup.position.x += (targetPosX - cloudGroup.position.x) * 0.085;
        cloudGroup.position.y += (targetPosY - cloudGroup.position.y) * 0.085;
        cloudGroup.scale.setScalar(
          cloudGroup.scale.x + (desiredScale - cloudGroup.scale.x) * 0.085
        );

        const targetRotX = (typeof ctrl.rotX === 'number' ? ctrl.rotX : 0.14) - smoothedNdc.y * 0.12;
        const targetRotY =
          (typeof ctrl.rotY === 'number' ? ctrl.rotY : 0) +
          (reduced ? 0 : elapsed * 0.11) +
          smoothedNdc.x * 0.18;
        const targetRotZ = typeof ctrl.rotZ === 'number' ? ctrl.rotZ : 0;

        cloudGroup.rotation.x += (targetRotX - cloudGroup.rotation.x) * 0.075;
        cloudGroup.rotation.y += (targetRotY - cloudGroup.rotation.y) * 0.075;
        cloudGroup.rotation.z += (targetRotZ - cloudGroup.rotation.z) * 0.075;
        cloudGroup.updateMatrixWorld();

        // Update invisible interaction plane & raycast mouse into cloudGroup local coordinates
        const targetMouseActive = pointerInside && isFinePointer && !reduced ? 1.0 : 0.0;
        smoothedPointerActive += (targetMouseActive - smoothedPointerActive) * 0.12;

        if (smoothedPointerActive > 0.01) {
          camera.getWorldDirection(planeNormal).negate();
          planeTargetPoint.copy(cloudGroup.position);
          hitPlane.setFromNormalAndCoplanarPoint(planeNormal, planeTargetPoint);
          raycaster.setFromCamera(pointerNdc, camera);
          if (raycaster.ray.intersectPlane(hitPlane, worldHit)) {
            localHit.copy(worldHit);
            cloudGroup.worldToLocal(localHit);
            mainMaterial.uniforms.uMouseLocal.value.lerp(localHit, 0.28);
          }
        }

        mainMaterial.uniforms.uTime.value = elapsed;
        mainMaterial.uniforms.uMorph12.value = ctrl.morph12 ?? 0;
        mainMaterial.uniforms.uMorph23.value = ctrl.morph23 ?? 0;
        mainMaterial.uniforms.uIntroProgress.value = ctrl.introProgress ?? 1.0;
        mainMaterial.uniforms.uOpacity.value = ctrl.opacity ?? 0.96;
        mainMaterial.uniforms.uMouseActive.value = smoothedPointerActive;
        // Continuous scanning wave vertically traversing fingerprint ridges
        mainMaterial.uniforms.uScanBeamY.value = Math.sin(elapsed * 1.15) * 1.38;

        dustMaterial.uniforms.uTime.value = elapsed;
        dustMaterial.uniforms.uIntroProgress.value = ctrl.introProgress ?? 1.0;

        renderer.render(scene, camera);
      };

      onSceneReadyRef.current?.(true);
      rafId = requestAnimationFrame(tick);

      return () => {
        isDisposed = true;
        if (rafId) cancelAnimationFrame(rafId);
        resizeObserver?.disconnect();
        window.removeEventListener('resize', handleResize);
        document.removeEventListener('visibilitychange', handleVisibilityChange);
        if (isFinePointer) {
          window.removeEventListener('pointermove', handlePointerMove);
          document.removeEventListener('mouseleave', handlePointerLeave);
        }
        if (renderer?.domElement) {
          renderer.domElement.removeEventListener('webglcontextlost', handleContextLost);
          renderer.domElement.removeEventListener('webglcontextrestored', handleContextRestored);
          if (renderer.domElement.parentNode === container) {
            container.removeChild(renderer.domElement);
          }
        }
        mainGeometry?.dispose();
        mainMaterial?.dispose();
        dustGeometry?.dispose();
        dustMaterial?.dispose();
        renderer?.dispose();
        materialRef.current = null;
        dustMaterialRef.current = null;
      };
    } catch {
      setWebglUnavailable(true);
      onInitStageRef.current?.({ stage: 'webgl_fallback', progress: 100 });
      onSceneReadyRef.current?.(false);
      return undefined;
    }
  }, [controllerRef, webglUnavailable]);

  if (webglUnavailable) {
    return <WebGLFallbackBackdrop isDark={isDark} />;
  }

  return (
    <div
      ref={containerRef}
      className="fixed inset-0 z-0 pointer-events-none select-none overflow-hidden"
      aria-hidden="true"
    />
  );
}

export default ParticleCanvas;
