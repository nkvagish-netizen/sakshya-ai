/**
 * Custom GLSL Vertex & Fragment Shaders for FrameSeal Morphing Particle Field.
 * Handles:
 *  - Three-state morph interpolation (`position` Aperture -> `position2` Shield -> `position3` Fingerprint)
 *  - Outward spherical burst scatter + swirl during transitions
 *  - Shape-specific idle motion (aperture rotation, shield packet pulse, fingerprint scan beam)
 *  - Pointer repulsion + local size/glow bloom around the cursor raycast intersection
 *  - Soft glowing point sprites with cyan/electric-blue/white highlights
 */

export const PARTICLE_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uMorph12;
  uniform float uMorph23;
  uniform float uIntroProgress;
  uniform float uPixelRatio;
  uniform float uPointScale;
  uniform vec3 uMouseLocal;
  uniform float uMouseActive;
  uniform float uMouseRadius;
  uniform float uReducedMotion;
  uniform float uScanBeamY;

  attribute vec3 position2;
  attribute vec3 position3;
  attribute vec4 aRandom;
  attribute float aSeed;
  attribute float aSize;

  varying float vSeed;
  varying float vBurst;
  varying float vMouseGlow;
  varying float vScanHighlight;
  varying float vPulseHighlight;
  varying float vDepth;
  varying float vAlpha;

  // Smooth cubic hermite interpolation
  float easeCubic(float x) {
    return x * x * (3.0 - 2.0 * x);
  }

  mat2 rot2d(float angle) {
    float c = cos(angle);
    float s = sin(angle);
    return mat2(c, -s, s, c);
  }

  void main() {
    float m12 = easeCubic(clamp(uMorph12, 0.0, 1.0));
    float m23 = easeCubic(clamp(uMorph23, 0.0, 1.0));
    float intro = easeCubic(clamp(uIntroProgress, 0.0, 1.0));
    float activeMotion = 1.0 - step(0.5, uReducedMotion);

    // Subtle idle life specific to each shape prior to morph
    vec3 p1 = position;
    float r1 = length(p1.xy);
    // Orbiting telemetry particles (> 1.45 radius) glide smoothly around lens barrel
    if (r1 > 1.45) {
      float orbitSpeed = 0.22 + aRandom.w * 0.16;
      p1.xy = rot2d(uTime * orbitSpeed * activeMotion) * p1.xy;
      p1.z += sin(uTime * 1.1 + aRandom.w * 6.283) * 0.045 * activeMotion;
    } else {
      // Gentle diaphragm breathing shimmer
      float angle1 = uTime * 0.08 * activeMotion;
      p1.xy = rot2d(angle1) * p1.xy;
      p1.z += sin(uTime * 1.4 + r1 * 3.0) * 0.015 * activeMotion;
    }

    vec3 p2 = position2;
    // Traveling verification pulse across shield chain nodes & network conduits
    float pulseWave = sin(p2.y * 3.2 - uTime * 2.4 * activeMotion + p2.x * 1.4);
    float pulseAmt = smoothstep(0.65, 1.0, pulseWave) * (1.0 - m23) * m12;
    p2.z += pulseAmt * 0.065 * activeMotion;

    vec3 p3 = position3;
    // Ridge micro-shimmer along fingerprint lines
    p3.z += sin(uTime * 1.8 * activeMotion + aRandom.w * 12.56) * 0.012 * activeMotion;

    // 3-shape chained morph: Aperture -> Shield -> Fingerprint
    vec3 morphed12 = mix(p1, p2, m12);
    vec3 basePos = mix(morphed12, p3, m23);

    // Mid-transition outward explosion burst + rotational turbulence
    float burst12 = sin(3.14159265 * clamp(uMorph12, 0.0, 1.0));
    float burst23 = sin(3.14159265 * clamp(uMorph23, 0.0, 1.0));
    float burstTotal = max(burst12, burst23);

    vec3 scatterDir = aRandom.xyz;
    float swirlAngle = burstTotal * (1.35 + aRandom.w * 1.15);
    vec3 burstOffset = scatterDir * burstTotal * 1.95 * activeMotion;
    burstOffset.xy = rot2d(swirlAngle * activeMotion) * burstOffset.xy;

    // Initial landing cloud assembly from dispersed state -> Shape 1
    float introScatter = (1.0 - intro) * 2.8 * activeMotion;
    vec3 introOffset = aRandom.xyz * introScatter;

    // Soft multi-frequency ambient float
    vec3 ambientShimmer = vec3(
      sin(uTime * 0.75 + aRandom.w * 18.0) * 0.014,
      cos(uTime * 0.68 + aRandom.x * 12.0) * 0.014,
      sin(uTime * 0.82 + aRandom.y * 10.0) * 0.018
    ) * activeMotion;

    vec3 localPos = basePos + burstOffset + introOffset + ambientShimmer;

    // Scanning beam sweep across Shape 3 (Fingerprint)
    float distScan = abs(localPos.y - uScanBeamY);
    float scanBand = (1.0 - smoothstep(0.0, 0.22, distScan)) * smoothstep(0.25, 0.95, m23);
    localPos.z += scanBand * 0.09 * activeMotion;

    // Mouse-reactive radial repulsion + elevation + particle enlargement
    float mouseGlow = 0.0;
    if (uMouseActive > 0.001) {
      vec3 diff = localPos - uMouseLocal;
      float mDist = length(diff.xy);
      if (mDist < uMouseRadius) {
        float norm = 1.0 - (mDist / uMouseRadius);
        float force = pow(norm, 1.65) * uMouseActive;
        vec2 pushDir = mDist > 0.0005 ? normalize(diff.xy) : normalize(aRandom.xy + vec2(0.001));
        localPos.xy += pushDir * force * 0.34;
        localPos.z += force * 0.26;
        mouseGlow = force;
      }
    }

    vec4 mvPosition = modelViewMatrix * vec4(localPos, 1.0);
    gl_Position = projectionMatrix * mvPosition;

    float distZ = max(1.2, -mvPosition.z);
    float sizeFactor = aSize * uPointScale * uPixelRatio;
    sizeFactor *= (1.0 + mouseGlow * 1.45 + burstTotal * 0.28 + scanBand * 0.55 + pulseAmt * 0.35);

    gl_PointSize = clamp(sizeFactor * (5.2 / distZ), 1.25, 22.0);

    vSeed = aSeed;
    vBurst = burstTotal;
    vMouseGlow = mouseGlow;
    vScanHighlight = scanBand;
    vPulseHighlight = pulseAmt;
    vDepth = clamp((-mvPosition.z - 2.0) / 7.5, 0.0, 1.0);
    vAlpha = clamp(intro * (1.0 - burstTotal * 0.12), 0.0, 1.0);
  }
`;

export const PARTICLE_FRAGMENT_SHADER = /* glsl */ `
  uniform vec3 uColorBlue;
  uniform vec3 uColorCyan;
  uniform vec3 uColorHighlight;
  uniform float uOpacity;
  uniform float uIsDark;

  varying float vSeed;
  varying float vBurst;
  varying float vMouseGlow;
  varying float vScanHighlight;
  varying float vPulseHighlight;
  varying float vDepth;
  varying float vAlpha;

  void main() {
    vec2 uv = gl_PointCoord - vec2(0.5);
    float d = length(uv);
    if (d > 0.5) discard;

    // Crisp luminous core + soft exponential optical halo
    float core = 1.0 - smoothstep(0.0, 0.22, d);
    float halo = pow(clamp(1.0 - d * 2.0, 0.0, 1.0), 2.1);
    float shapeAlpha = core * 0.9 + halo * 0.52;

    // Palette mixing: FrameSeal Electric Blue (#55A6FF), Cyan (#39D8E8), subtle crisp white stars
    vec3 baseCol = mix(uColorBlue, uColorCyan, smoothstep(0.18, 0.84, vSeed));
    if (vSeed > 0.915) {
      baseCol = mix(baseCol, uColorHighlight, 0.82);
    }

    // Accentuate traveling pulse, fingerprint scan beam, transition burst & pointer proximity
    vec3 col = baseCol;
    col = mix(col, uColorCyan, clamp(vPulseHighlight * 0.85, 0.0, 1.0));
    col = mix(col, uColorHighlight, clamp(vScanHighlight * 0.72 + vMouseGlow * 0.68, 0.0, 1.0));
    col += uColorCyan * vBurst * 0.22;

    // Subtle atmospheric depth falloff so front structures read crisply in 3D
    float depthFade = mix(1.0, 0.58, vDepth);
    float themeGain = mix(0.88, 1.0, uIsDark);
    float finalAlpha = shapeAlpha * uOpacity * vAlpha * depthFade * themeGain;

    if (finalAlpha < 0.008) discard;
    gl_FragColor = vec4(col, finalAlpha);
  }
`;

export const AMBIENT_DUST_VERTEX_SHADER = /* glsl */ `
  uniform float uTime;
  uniform float uPixelRatio;
  uniform float uReducedMotion;
  uniform float uIntroProgress;

  attribute float aPhase;
  attribute float aScale;

  varying float vPhase;
  varying float vAlpha;

  void main() {
    float activeMotion = 1.0 - step(0.5, uReducedMotion);
    vec3 pos = position;
    pos.x += sin(uTime * 0.14 * activeMotion + aPhase * 6.283) * 0.22;
    pos.y += cos(uTime * 0.11 * activeMotion + aPhase * 9.42) * 0.18;
    pos.z += sin(uTime * 0.09 * activeMotion + aPhase * 4.1) * 0.14;

    vec4 mvPosition = modelViewMatrix * vec4(pos, 1.0);
    gl_Position = projectionMatrix * mvPosition;
    gl_PointSize = clamp(aScale * uPixelRatio * (4.2 / max(2.0, -mvPosition.z)), 1.0, 7.5);
    vPhase = aPhase;
    vAlpha = smoothstep(0.1, 1.0, uIntroProgress);
  }
`;

export const AMBIENT_DUST_FRAGMENT_SHADER = /* glsl */ `
  uniform vec3 uColorBlue;
  uniform vec3 uColorCyan;
  uniform float uTime;
  uniform float uOpacity;
  uniform float uReducedMotion;

  varying float vPhase;
  varying float vAlpha;

  void main() {
    vec2 uv = gl_PointCoord - vec2(0.5);
    float d = length(uv);
    if (d > 0.5) discard;

    float activeMotion = 1.0 - step(0.5, uReducedMotion);
    float twinkle = 0.55 + 0.45 * sin(uTime * 1.4 * activeMotion + vPhase * 25.0);
    float glow = pow(1.0 - d * 2.0, 2.2);
    vec3 col = mix(uColorBlue, uColorCyan, step(0.5, fract(vPhase * 7.3)));

    gl_FragColor = vec4(col, glow * twinkle * uOpacity * vAlpha);
  }
`;
