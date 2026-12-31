/**
 * Procedural 3D Particle Shape Generators for FrameSeal Landing Experience
 * Generates three deterministic point clouds sharing a single BufferGeometry:
 *   1) position  -> 3D Camera Aperture / Optical Capture Lens
 *   2) position2 -> 3D Cryptographic Shield / Hash-Chain Padlock Graph
 *   3) position3 -> 3D Digital Biometric Fingerprint Ridges
 */

function createSeededRng(seed = 133742) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Generates Shape 1: Detailed 3D Camera Aperture / Optical Lens
 * - Concentric stepped optical barrel rings with Z depth
 * - 9 beveled iris diaphragm blades framing a sharp central aperture opening
 * - Radial micrometer & f-stop vernier ticks
 * - Outer orbital telemetry ring (~8% orbiting particles)
 */
function fillCameraAperturePositions(target, particleCount, rng) {
  const bladeCount = 9;
  const innerRadius = 0.44;
  const outerBladeRadius = 1.18;

  for (let i = 0; i < particleCount; i += 1) {
    const idx = i * 3;
    const band = rng();
    let x = 0;
    let y = 0;
    let z = 0;

    if (band < 0.09) {
      // Orbiting telemetry Halo particles cleanly encircling the optical lens housing
      const angle = rng() * Math.PI * 2;
      const orbitBand = Math.floor(rng() * 3);
      const baseR = orbitBand === 0 ? 1.48 : orbitBand === 1 ? 1.58 : 1.67;
      const r = baseR + (rng() - 0.5) * 0.07;
      const tilt = (orbitBand - 1) * 0.2;
      x = Math.cos(angle) * r;
      y = Math.sin(angle) * r;
      z = Math.sin(angle * 2.0 + orbitBand) * tilt + (rng() - 0.5) * 0.06;
    } else if (band < 0.34) {
      // Stepped concentric 3D barrel & knurled focusing rings
      const ringChoice = Math.floor(rng() * 6);
      const radii = [0.44, 1.14, 1.24, 1.32, 1.39, 1.45];
      const zDepths = [-0.24, 0.06, 0.18, 0.32, -0.14, 0.42];
      const widths = [0.028, 0.032, 0.026, 0.045, 0.03, 0.022];

      let angle = rng() * Math.PI * 2;
      // Create optical knurling & precision lens ticks on outer barrel rings
      if (ringChoice >= 3 && rng() < 0.48) {
        const ticks = ringChoice === 4 ? 72 : 36;
        angle = (Math.floor(rng() * ticks) / ticks) * Math.PI * 2 + (rng() - 0.5) * 0.008;
      }
      const r = radii[ringChoice] + (rng() - 0.5) * widths[ringChoice];
      x = Math.cos(angle) * r;
      y = Math.sin(angle) * r;
      z = zDepths[ringChoice] + (rng() - 0.5) * 0.06;
    } else if (band < 0.80) {
      // 9 overlapping iris diaphragm blades forming crisp polygonal optical opening
      const bladeIdx = i % bladeCount;
      const stepAngle = (Math.PI * 2) / bladeCount;
      const baseTheta = bladeIdx * stepAngle;

      const u = rng(); // radial progression from inner opening to housing rim
      const v = rng(); // angular sweep across each blade leaf

      const edgeBias = rng() < 0.42 ? (rng() < 0.5 ? 0.03 : 0.96) : v;
      const r = innerRadius + Math.pow(u, 0.88) * (outerBladeRadius - innerRadius);
      // Curved spiral blade trailing edge
      const spiralTwist = (r - innerRadius) * 0.58;
      const leafSpan = stepAngle * 0.94;
      const theta = baseTheta + spiralTwist + edgeBias * leafSpan;

      x = Math.cos(theta) * r;
      y = Math.sin(theta) * r;
      // Slight shingled overlap + curved convex depth
      const overlapZ = (edgeBias - 0.5) * 0.07;
      const cupZ = -0.18 + ((r - innerRadius) / (outerBladeRadius - innerRadius)) * 0.24;
      z = cupZ + overlapZ + (rng() - 0.5) * 0.025;
    } else if (band < 0.92) {
      // Deep optical lens barrel housing cylinder striations (3D parallax cue)
      const angle = rng() * Math.PI * 2;
      const t = rng();
      const r = 1.24 + t * 0.24;
      x = Math.cos(angle) * r;
      y = Math.sin(angle) * r;
      z = -0.34 + t * 0.78 + (rng() - 0.5) * 0.04;
    } else {
      // Crisp radial sensor crosshair & focal element glints around inner optical core
      const mode = rng();
      if (mode < 0.55) {
        const spoke = Math.floor(rng() * 18);
        const angle = (spoke / 18) * Math.PI * 2;
        const r = 0.24 + rng() * 0.19;
        x = Math.cos(angle) * r;
        y = Math.sin(angle) * r;
        z = -0.32 + (rng() - 0.5) * 0.05;
      } else {
        const angle = rng() * Math.PI * 2;
        const r = 0.12 + rng() * 0.16;
        x = Math.cos(angle) * r;
        y = Math.sin(angle) * r;
        z = -0.36 + (rng() - 0.5) * 0.06;
      }
    }

    target[idx] = x;
    target[idx + 1] = y;
    target[idx + 2] = z;
  }
}

function getShieldContourPoint(u, scaleX = 1.08, scaleY = 1.32) {
  // Parameterize classic heraldic shield silhouette: top crown -> chamfered shoulders -> tapered apex
  const segment = u % 1;
  let x = 0;
  let y = 0;

  if (segment < 0.24) {
    // Top crest slightly arched
    const t = segment / 0.24;
    x = (-0.88 + t * 1.76) * scaleX;
    y = (0.96 + Math.sin(t * Math.PI) * 0.09) * scaleY;
  } else if (segment < 0.62) {
    // Right armor curve down to bottom apex
    const t = (segment - 0.24) / 0.38;
    const smoothT = t * t * (3 - 2 * t);
    x = (0.88 * Math.pow(1 - smoothT, 0.72) + Math.sin(t * Math.PI) * 0.12 * (1 - t)) * scaleX;
    y = (0.96 - t * 2.02) * scaleY;
  } else {
    // Bottom apex back up along left armor curve
    const t = (segment - 0.62) / 0.38;
    const revT = 1 - t;
    const smoothRev = revT * revT * (3 - 2 * revT);
    x = -(0.88 * Math.pow(1 - smoothRev, 0.72) + Math.sin(revT * Math.PI) * 0.12 * (1 - revT)) * scaleX;
    y = (-1.06 + t * 2.02) * scaleY;
  }

  return { x, y };
}

/**
 * Generates Shape 2: 3D Cryptographic Shield + Interconnected FS1-LINK Nodes + Central Lock
 */
function fillCryptoShieldPositions(target, particleCount, rng) {
  // Define cryptographic network nodes inside the shield perimeter
  const nodes = [
    [0.0, 0.86, 0.20],
    [-0.56, 0.66, 0.16],
    [0.56, 0.66, 0.16],
    [-0.74, 0.18, 0.12],
    [0.74, 0.18, 0.12],
    [-0.54, -0.34, 0.10],
    [0.54, -0.34, 0.10],
    [-0.28, -0.76, 0.08],
    [0.28, -0.76, 0.08],
    [0.0, -1.04, 0.06],
    [-0.36, 0.32, 0.24],
    [0.36, 0.32, 0.24],
    [-0.34, -0.14, 0.22],
    [0.34, -0.14, 0.22],
  ];

  const links = [
    [0, 1], [0, 2], [1, 3], [2, 4], [3, 5], [4, 6],
    [5, 7], [6, 8], [7, 9], [8, 9],
    [0, 10], [0, 11], [1, 10], [2, 11],
    [10, 11], [10, 12], [11, 13], [12, 13],
    [3, 12], [4, 13], [5, 12], [6, 13],
    [12, 7], [13, 8],
  ];

  for (let i = 0; i < particleCount; i += 1) {
    const idx = i * 3;
    const band = rng();
    let x = 0;
    let y = 0;
    let z = 0;

    if (band < 0.32) {
      // Multi-layered beveled 3D outer shield armor rim + inner shell contours
      const layer = Math.floor(rng() * 4);
      const scales = [
        [1.14, 1.38, 0.0],
        [1.06, 1.29, 0.12],
        [0.92, 1.13, 0.18],
        [1.02, 1.24, -0.18],
      ];
      const [sx, sy, zBase] = scales[layer];
      const pt = getShieldContourPoint(rng(), sx, sy);
      const jitter = (rng() - 0.5) * 0.032;
      x = pt.x + jitter;
      y = pt.y + jitter;
      const dome = Math.max(0, 1 - (x * x * 0.35 + y * y * 0.22)) * 0.16;
      z = zBase + dome + (rng() - 0.5) * 0.05;
    } else if (band < 0.56) {
      // Shield interior wireframe lattice matrix (volumetric shield relief)
      const pt = getShieldContourPoint(rng(), 0.94, 1.16);
      const pull = Math.pow(rng(), 0.55);
      x = pt.x * pull;
      y = pt.y * pull;
      const dome = Math.max(0, 1 - (x * x * 0.45 + y * y * 0.32)) * 0.24;
      // Add subtle hex/grid quantizing feel
      if (rng() < 0.35) {
        y = Math.round(y * 7) / 7 + (rng() - 0.5) * 0.015;
      }
      z = dome * (rng() < 0.25 ? -0.6 : 1.0) + (rng() - 0.5) * 0.04;
    } else if (band < 0.72) {
      // FS1-LINK chain connection edges between hash nodes
      const [aIdx, bIdx] = links[i % links.length];
      const a = nodes[aIdx];
      const b = nodes[bIdx];
      const t = rng();
      x = a[0] + (b[0] - a[0]) * t + (rng() - 0.5) * 0.018;
      y = a[1] + (b[1] - a[1]) * t + (rng() - 0.5) * 0.018;
      z = a[2] + (b[2] - a[2]) * t + Math.sin(t * Math.PI) * 0.08 + (rng() - 0.5) * 0.025;
    } else if (band < 0.82) {
      // Glowing interconnected chain nodes + outer orbiting verification nodes
      const n = nodes[i % nodes.length];
      const theta = rng() * Math.PI * 2;
      const phi = Math.acos(2 * rng() - 1);
      const rad = 0.025 + Math.pow(rng(), 0.5) * 0.055;
      x = n[0] + rad * Math.sin(phi) * Math.cos(theta);
      y = n[1] + rad * Math.sin(phi) * Math.sin(theta);
      z = n[2] + rad * Math.cos(phi);
    } else {
      // Central 3D Cryptographic Padlock Motif (arched shackle + body + keyhole silhouette)
      const part = rng();
      if (part < 0.36) {
        // U-shaped shackle arch
        const arc = rng();
        if (arc < 0.65) {
          const theta = rng() * Math.PI;
          const r = 0.16 + (rng() - 0.5) * 0.036;
          x = Math.cos(theta) * r;
          y = 0.16 + Math.sin(theta) * r;
          z = 0.34 + (rng() - 0.5) * 0.05;
        } else {
          const side = rng() < 0.5 ? -1 : 1;
          x = side * (0.16 + (rng() - 0.5) * 0.032);
          y = 0.06 + rng() * 0.10;
          z = 0.34 + (rng() - 0.5) * 0.05;
        }
      } else {
        // Chamfered 3D lock housing around keyhole cutout
        let px = (rng() - 0.5) * 0.46;
        let py = -0.14 + (rng() - 0.5) * 0.38;
        // Carve iconic keyhole void cleanly
        const inKeyCircle = Math.hypot(px, py + 0.11) < 0.045;
        const inKeySlot = Math.abs(px) < 0.022 && py < -0.11 && py > -0.23;
        if (inKeyCircle || inKeySlot) {
          // Shift particle to form crisp bright keyhole outline!
          const angle = rng() * Math.PI * 2;
          px = Math.cos(angle) * 0.048;
          py = -0.11 + Math.sin(angle) * 0.048;
        }
        x = px;
        y = py;
        const face = rng() < 0.35 ? -1 : 1;
        z = 0.32 + face * 0.07 + (rng() - 0.5) * 0.025;
      }
    }

    target[idx] = x;
    target[idx + 1] = y;
    target[idx + 2] = z;
  }
}

/**
 * Generates Shape 3: Detailed 3D Digital Fingerprint Built From Curved Ridge Paths
 * - Multiple clean concentric elliptical whorl ridges + arch flow transition
 * - Crisp inter-ridge valleys so pattern is immediately readable as a fingerprint
 * - Convex 3D fingertip relief depth + slight z-extrusion along ridges
 */
function fillFingerprintPositions(target, particleCount, rng) {
  const numRidges = 20;
  const maxWidth = 1.08;
  const maxHeight = 1.48;

  for (let i = 0; i < particleCount; i += 1) {
    const idx = i * 3;
    const band = rng();
    let x = 0;
    let y = 0;
    let z = 0;

    if (band < 0.86) {
      // Crisp biometric ridge paths across elliptical fingertip boundary
      const ridgeIndex = i % numRidges;
      const frac = (ridgeIndex + 0.5) / numRidges; // (0..1)
      const baseRx = 0.07 + frac * maxWidth;
      const baseRy = 0.11 + frac * (maxHeight * 0.92);

      // Fingerprint ridge gaps (minutiae breaks & bifurcations!) make it unmistakable
      let theta = rng() * Math.PI * 2;
      const gapSeed = ((ridgeIndex * 73) % 100) / 100;
      const gapAngle = gapSeed * Math.PI * 2;
      const deltaAngle = Math.atan2(Math.sin(theta - gapAngle), Math.cos(theta - gapAngle));
      if (Math.abs(deltaAngle) < 0.14 && ridgeIndex > 2 && ridgeIndex % 2 === 0) {
        theta += 0.28;
      }

      // Asymmetric organic thumbprint taper (slightly narrower crown, fuller base arch)
      const crownTaper = 1.0 - Math.max(0, Math.sin(theta)) * 0.12;
      const whorlShift = Math.sin(theta * 2.0 + frac * 1.4) * 0.032;
      const jitterR = (rng() - 0.5) * 0.011;

      x = (baseRx * crownTaper + whorlShift + jitterR) * Math.cos(theta);
      y = 0.08 + (baseRy + jitterR) * Math.sin(theta);

      // Clamp bottom flat flare slightly like a real forensic impression
      if (y < -0.96) {
        const flatten = (-0.96 - y) * 0.45;
        y = -0.96 - flatten * 0.65;
        x *= 1.0 + flatten * 0.35;
      }

      // Smooth 3D convex pad dome + subtle ridge crest elevation
      const normD2 = (x * x) / (maxWidth * maxWidth) + ((y - 0.04) * (y - 0.04)) / (maxHeight * maxHeight);
      const dome = Math.max(0, 1.0 - normD2 * 0.86) * 0.44;
      const ridgeCrest = (ridgeIndex % 2 === 0 ? 0.025 : 0.01) + (rng() - 0.5) * 0.016;
      z = dome + ridgeCrest - 0.12;
    } else if (band < 0.94) {
      // Lower palm/heel transition arch ridges below core whorl
      const archIdx = i % 6;
      const yAnchor = -0.88 - archIdx * 0.105;
      const span = 0.96 - archIdx * 0.06;
      const s = (rng() * 2 - 1) * span;
      x = s + (rng() - 0.5) * 0.012;
      y = yAnchor - Math.cos((s / span) * (Math.PI * 0.48)) * 0.18 + (rng() - 0.5) * 0.012;
      z = Math.max(-0.18, 0.22 - Math.abs(x) * 0.24) + (rng() - 0.5) * 0.018;
    } else {
      // Verification reticle arc & evidence anchor points flanking fingerprint perimeter
      const arcSide = rng() < 0.5 ? -1 : 1;
      const theta = (rng() - 0.5) * 2.1 + (arcSide < 0 ? Math.PI : 0);
      const rx = 1.24;
      const ry = 1.56;
      x = rx * Math.cos(theta) + (rng() - 0.5) * 0.016;
      y = ry * Math.sin(theta) + (rng() - 0.5) * 0.016;
      z = -0.08 + (rng() - 0.5) * 0.04;
    }

    target[idx] = x;
    target[idx + 1] = y;
    target[idx + 2] = z;
  }
}

/**
 * Computes responsive adaptive particle count per device class while hitting 60k desktop target.
 */
export function resolveAdaptiveParticleCount() {
  if (typeof window === 'undefined') return 25000;
  const width = window.innerWidth || 1280;
  const cores = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency || 4 : 4;
  const isTouch =
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(pointer: coarse)').matches;

  if (width < 480) return 14000;
  if (width < 768 || isTouch) return 25000;
  if (width < 1024) return 38000;
  if (cores <= 2) return 40000;
  return 60000;
}

/**
 * Builds deterministic geometry buffers (`position`, `position2`, `position3`, `aRandom`, `aSeed`, `aSize`)
 * for the persistent Three.js particle cloud.
 */
export function createMorphParticleAttributes(particleCount = 60000) {
  const rng = createSeededRng(20261231);

  const pos1 = new Float32Array(particleCount * 3);
  const pos2 = new Float32Array(particleCount * 3);
  const pos3 = new Float32Array(particleCount * 3);
  const randomAttr = new Float32Array(particleCount * 4);
  const seedAttr = new Float32Array(particleCount);
  const sizeAttr = new Float32Array(particleCount);

  fillCameraAperturePositions(pos1, particleCount, rng);
  fillCryptoShieldPositions(pos2, particleCount, rng);
  fillFingerprintPositions(pos3, particleCount, rng);

  for (let i = 0; i < particleCount; i += 1) {
    // Random unit explosion burst direction + shimmer phase
    const theta = rng() * Math.PI * 2;
    const phi = Math.acos(2 * rng() - 1);
    const burstMag = 0.55 + rng() * 1.45;
    randomAttr[i * 4] = Math.sin(phi) * Math.cos(theta) * burstMag;
    randomAttr[i * 4 + 1] = Math.sin(phi) * Math.sin(theta) * burstMag;
    randomAttr[i * 4 + 2] = Math.cos(phi) * burstMag;
    randomAttr[i * 4 + 3] = rng(); // normalized phase / role variation

    const toneRoll = rng();
    seedAttr[i] = toneRoll;

    // Controlled particle sizes with ~8% crisp bright pinpoint accents
    sizeAttr[i] = toneRoll > 0.92 ? 1.85 + rng() * 0.95 : 0.72 + rng() * 1.15;
  }

  return {
    particleCount,
    position: pos1,
    position2: pos2,
    position3: pos3,
    aRandom: randomAttr,
    aSeed: seedAttr,
    aSize: sizeAttr,
  };
}
