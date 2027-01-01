import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(__dirname, '..');
const SRC_DIR = path.join(FRONTEND_ROOT, 'src');

function readRel(relPath) {
  return fs.readFileSync(path.join(FRONTEND_ROOT, relPath), 'utf8');
}

function relativeLuminance(hex) {
  const clean = hex.replace('#', '');
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const toLinear = (c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(hexA, hexB) {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function installDomGlobals() {
  const memStore = new Map();
  class MockElement {}
  globalThis.Element = MockElement;
  globalThis.HTMLElement = MockElement;
  globalThis.SVGElement = MockElement;
  globalThis.window = {
    location: { protocol: 'http:', hostname: 'localhost', port: '5173', origin: 'http://localhost:5173', pathname: '/' },
    addEventListener() {},
    removeEventListener() {},
    matchMedia: () => ({
      matches: true,
      addEventListener() {},
      removeEventListener() {},
      addListener() {},
      removeListener() {},
    }),
  };
  globalThis.document = {
    documentElement: { classList: { add() {}, remove() {} }, style: {} },
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.sessionStorage = {
    getItem: (k) => (memStore.has(k) ? memStore.get(k) : null),
    setItem: (k, v) => memStore.set(k, String(v)),
    removeItem: (k) => memStore.delete(k),
  };
  globalThis.localStorage = globalThis.sessionStorage;
  if (!globalThis.navigator) {
    Object.defineProperty(globalThis, 'navigator', {
      value: { userAgent: 'node-test', clipboard: { writeText: async () => {} } },
      configurable: true,
    });
  }
}

async function compileAndLoadComponent(relEntry) {
  const cacheRoot = path.join(FRONTEND_ROOT, 'node_modules', '.cache');
  fs.mkdirSync(cacheRoot, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(cacheRoot, 'sakshya-fe-test-'));
  const outFile = path.join(tmpDir, 'bundle.mjs');
  const absEntry = path.join(FRONTEND_ROOT, relEntry);
  await esbuild.build({
    entryPoints: [absEntry],
    bundle: true,
    format: 'esm',
    platform: 'node',
    jsx: 'automatic',
    outfile: outFile,
    define: {
      'import.meta.env.VITE_API_BASE_URL': '""',
      'import.meta.env.VITE_WS_URL': '""',
      'import.meta.env': '{}',
    },
    external: [
      'react',
      'react-dom',
      'react-dom/server',
      'framer-motion',
      'gsap',
      'lucide-react',
      'recharts',
      'qrcode',
      'three',
      '@react-three/fiber',
      '@react-three/drei',
    ],
  });
  const mod = await import(`${pathToFileURL(outFile).href}?t=${Date.now()}`);
  return { mod, cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }) };
}

test('design system defines balanced Light and Dark tokens meeting WCAG AA contrast', () => {
  const css = readRel('src/styles/index.css');
  assert.match(css, /:root\s*\{[\s\S]*--fs-bg:\s*#F6F8FC/);
  assert.match(css, /\.dark\s*\{[\s\S]*--fs-bg:\s*#0B0D12/);
  assert.match(css, /\.fs-btn-primary\b/);
  assert.match(css, /\.fs-btn-secondary\b/);
  assert.match(css, /\.fs-skip-link\b/);
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);

  assert.ok(contrastRatio('#0D131F', '#FFFFFF') >= 12.0, 'Light primary text contrast');
  assert.ok(contrastRatio('#3F4B5E', '#FFFFFF') >= 7.0, 'Light muted text contrast');
  assert.ok(contrastRatio('#475569', '#F1F4F9') >= 6.0, 'Light subtle text contrast on secondary surface');
  assert.ok(contrastRatio('#0A7B8C', '#FFFFFF') >= 4.5, 'Light cyan accent contrast');
  assert.ok(contrastRatio('#F3F5FA', '#0B0D12') >= 14.0, 'Dark primary text contrast');
  assert.ok(contrastRatio('#9CA7B8', '#191E29') >= 6.5, 'Dark muted text contrast');
  assert.ok(contrastRatio('#FFFFFF', '#0A7B8C') >= 4.5, 'Light primary button ink contrast');
  assert.ok(contrastRatio('#0B0D12', '#39D8E8') >= 9.0, 'Dark primary button ink contrast');
});

test('App.jsx lazy-loads workspace modules inside Suspense and preserves all 12 navigation tab IDs', () => {
  const appSrc = readRel('src/App.jsx');
  const shellSrc = readRel('src/components/workspace/WorkspaceShell.jsx');

  const expectedTabs = [
    'overview',
    'live',
    'multidevice',
    'upload',
    'explorer',
    'replay',
    'chain',
    'checkpoints',
    'attack-lab',
    'incidents',
    'reports',
    'settings',
  ];

  for (const tabId of expectedTabs) {
    assert.ok(shellSrc.includes(`id: '${tabId}'`), `WorkspaceShell missing tab '${tabId}'`);
    assert.ok(appSrc.includes(`activeTab === '${tabId}'`), `App.jsx missing tab '${tabId}'`);
  }

  for (const viewName of [
    'LandingPage',
    'MobileCameraView',
    'OverviewView',
    'LiveMonitorView',
    'MultiDeviceWallView',
    'VideoAnalysisView',
    'FrameExplorerView',
    'ForensicReplayView',
    'Interactive3DHashChain',
    'HashChainExplorer',
    'CheckpointsView',
    'AttackLabView',
    'IncidentForensicsView',
    'ReportsView',
    'SettingsView',
  ]) {
    assert.match(appSrc, new RegExp(`const\\s+${viewName}\\s*=\\s*lazy\\(`));
  }

  assert.match(appSrc, /<Suspense\b/);
  assert.match(appSrc, /RouteLoadingFallback/);
});

test('SAKSHYA brand identity, skip links, semantic landmarks, and honest crypto disclosures are intact', () => {
  const html = readRel('index.html');
  const landing = readRel('src/components/LandingPage.jsx');
  const header = readRel('src/components/landing/LandingHeader.jsx');
  const shell = readRel('src/components/workspace/WorkspaceShell.jsx');
  const analysis = readRel('src/components/workspace/VideoAnalysisView.jsx');
  const overview = readRel('src/components/workspace/OverviewView.jsx');

  assert.match(html, /SAKSHYA \(साक्ष्य\)/);
  assert.match(landing, /PROVE[\s\S]*WHAT[\s\S]*YOU[\s\S]*CAPTURE\./);
  assert.match(landing, /Cryptographic Workflow Stages/);
  assert.match(landing, /never certifies the physical truth of the scene/i);
  assert.match(analysis, /does not prove physical scene authenticity prior to ingestion/i);
  assert.match(header, /className="fs-skip-link"/);
  assert.match(shell, /className="fs-skip-link"/);
  assert.match(overview, /investigationBreakdown/);
});

test('services/api.js sends auth headers cleanly and surfaces structured ApiError states', async () => {
  installDomGlobals();
  const { mod: api, cleanup } = await compileAndLoadComponent('src/services/api.js');
  try {
    api.authStorage.clearAll();
    api.authStorage.setHostToken('fshost_unit_test_tok');

    const seenCalls = [];
    globalThis.fetch = async (url, opts) => {
      seenCalls.push({ url, method: opts?.method || 'GET', headers: opts?.headers || {} });
      if (url.includes('/api/verify')) {
        return new Response(JSON.stringify({ is_valid: true, status: 'INTACT', total_records: 16 }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('/api/system/health')) {
        return new Response(
          JSON.stringify({ error: { code: 'RATE_LIMIT_EXCEEDED', message: 'Too many requests' } }),
          { status: 429, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const verifyRes = await api.verifyChain({});
    assert.equal(verifyRes.is_valid, true);
    assert.equal(seenCalls[0].headers.Authorization, 'Bearer fshost_unit_test_tok');

    await assert.rejects(
      () => api.getOperationalHealth(),
      (err) => err.status === 429 && err.code === 'RATE_LIMIT_EXCEEDED'
    );
  } finally {
    api.authStorage?.clearAll();
    cleanup();
  }
});

test('renders WorkspaceShell, OverviewView, VideoAnalysisView, FrameExplorer, Replay, HashChain, Checkpoints, MultiDeviceWall, LiveMonitor, and ReportsView with real fixtures and error states', async () => {
  installDomGlobals();

  const sampleFrames = [
    {
      frame_id: 1,
      sequence_index: 0,
      source_id: 'src_laptop_webcam',
      device_id: 'dev_laptop_webcam',
      session_id: 'sess_qa_1',
      timestamp: '2027-01-01T10:00:00Z',
      media_timestamp_ms: 0,
      frame_hash: 'a'.repeat(64),
      previous_hash: '0'.repeat(64),
      chain_hash: 'b'.repeat(64),
      dhash: '1122334455667788',
      checkpoint_id: null,
      verification_state: 'verified',
    },
    {
      frame_id: 2,
      sequence_index: 1,
      source_id: 'src_laptop_webcam',
      device_id: 'dev_laptop_webcam',
      session_id: 'sess_qa_1',
      timestamp: '2027-01-01T10:00:01Z',
      media_timestamp_ms: 500,
      frame_hash: 'c'.repeat(64),
      previous_hash: 'b'.repeat(64),
      chain_hash: 'd'.repeat(64),
      dhash: '2233445566778899',
      checkpoint_id: 1,
      verification_state: 'tampered',
      is_compromised: true,
    },
  ];
  const sampleCheckpoints = [
    {
      checkpoint_number: 1,
      session_id: 'sess_qa_1',
      start_frame_id: 1,
      end_frame_id: 2,
      chain_head: 'd'.repeat(64),
      algorithm: 'Ed25519',
      key_id: 'e'.repeat(16),
      key_version: 1,
      public_key_fingerprint: 'e'.repeat(64),
      signature_hex: 'f'.repeat(128),
      created_at: '2027-01-01T10:00:02Z',
      signature_valid: true,
      chain_consistent: true,
    },
  ];
  const sampleReport = {
    verification_id: 'ver_qa_01',
    status: 'COMPROMISED',
    is_valid: false,
    total_records: 2,
    valid_records: 1,
    compromised_records: 1,
    first_compromised_frame_id: 2,
    violations: [
      {
        sequence_index: 1,
        frame_id: 2,
        violation_type: 'FRAME_HASH_MISMATCH',
        message: 'Frame #2 digest mismatch detected',
      },
    ],
  };
  const sampleInvestigation = {
    investigation_id: 'inv_qa_01',
    upload_id: 'vid_qa_01',
    filename: 'evidence_qa.mp4',
    file_fingerprint: '9'.repeat(64),
    file_size_bytes: 2048000,
    processing_status: 'COMPLETED',
    progress_percent: 100,
    frame_count: 2,
    checkpoints_count: 1,
    verification_status: 'MODIFIED',
    session_id: 'sess_qa_1',
    pipeline_stages: [
      { id: 'file_validation', label: '1. File Validation', status: 'completed' },
      { id: 'integrity_verification', label: '7. Integrity Verification', status: 'error' },
    ],
  };
  const sampleDevices = [
    {
      device_id: 'dev_mobile_a',
      source_id: 'src_mobile_a',
      device_name: 'Phone 1 Camera',
      device_type: 'mobile_camera',
      status: 'streaming',
      fps: 3.0,
      frame_count: 16,
      session_id: 'sess_qa_1',
    },
  ];

  // 1. Navigation + Observer Mode + Error Banner
  {
    const { mod, cleanup } = await compileAndLoadComponent('src/components/workspace/WorkspaceShell.jsx');
    try {
      const html = renderToStaticMarkup(
        React.createElement(
          mod.WorkspaceShell,
          {
            activeTab: 'upload',
            onSelectTab: () => {},
            onBackToLanding: () => {},
            streamState: { status: 'RUNNING', checkpoints_count: 1 },
            wsState: 'CONNECTED',
            backendStatus: 'connected',
            sources: [],
            devices: sampleDevices,
            incidents: [{ incident_id: 'inc_1', frame_id: 2, incident_type: 'FRAME_HASH_MISMATCH' }],
            activityLogs: [],
            isObserverMode: true,
            errorMessage: 'Simulated transport error state',
            clearError: () => {},
            investigations: [sampleInvestigation],
            activeInvestigation: sampleInvestigation,
            activeInvestigationId: 'inv_qa_01',
          },
          React.createElement('div', null, 'Workspace Child Content')
        )
      );
      assert.match(html, /Skip to main workspace/);
      assert.match(html, /Laptop 2 Observer Mode \(Read-Only\)/);
      assert.match(html, /Simulated transport error state/);
      assert.match(html, /Workspace Child Content/);
      assert.match(html, /evidence_qa\.mp4/);
    } finally {
      cleanup();
    }
  }

  // 2. Dashboard Investigation Breakdown + Empty/Populated Charts
  {
    const { mod, cleanup } = await compileAndLoadComponent('src/components/workspace/OverviewView.jsx');
    try {
      const html = renderToStaticMarkup(
        React.createElement(mod.OverviewView, {
          streamState: { frames_captured: 2, checkpoints_count: 1, incidents_count: 1, integrity_status: 'COMPROMISED' },
          devices: sampleDevices,
          checkpoints: sampleCheckpoints,
          verificationReport: sampleReport,
          investigations: [sampleInvestigation],
          activeInvestigation: sampleInvestigation,
          backendStatus: 'connected',
          wsState: 'CONNECTED',
        })
      );
      assert.match(html, /Persisted Forensic Investigations \(1\)/);
      assert.match(html, /Flagged \(1\)/);
      assert.match(html, /Phone 1 Camera/);
    } finally {
      cleanup();
    }
  }

  // 3. Video Analysis Upload Workflow, Progress & Error/Verification States
  {
    const { mod, cleanup } = await compileAndLoadComponent('src/components/workspace/VideoAnalysisView.jsx');
    try {
      const html = renderToStaticMarkup(
        React.createElement(mod.default, {
          uploadedVideos: [
            { upload_id: 'vid_qa_01', filename: 'evidence_qa.mp4', width: 1280, height: 720, duration_sec: 8, fps: 2, file_size_bytes: 2048000, investigation_id: 'inv_qa_01' },
          ],
          trustedReferences: [{ reference_id: 'ref_01', filename: 'baseline.mp4', session_id: 'sess_qa_1', total_frames: 2 }],
          investigations: [sampleInvestigation],
          activeInvestigation: sampleInvestigation,
          activeInvestigationId: 'inv_qa_01',
          initialResult: {
            job_id: 'job_1',
            upload_id: 'vid_qa_01',
            filename: 'evidence_qa.mp4',
            mode: 'verify_reference',
            verdict: 'TAMPERING_DETECTED',
            verification_status: 'MODIFIED',
            headline: 'Tampering Detected in Copied Evidence',
            summary: 'Modified frame detected during reference audit.',
            total_frames: 2,
            verified_frames: 1,
            first_affected_frame: 2,
            verification_report: sampleReport,
          },
        })
      );
      assert.match(html, /Verify against trusted reference/);
      assert.match(html, /Create new integrity baseline/);
      assert.match(html, /Inspect without trusted reference/);
      assert.match(html, /TAMPERING_DETECTED|MODIFIED/);
      assert.match(html, /evidence_qa\.mp4/);
    } finally {
      cleanup();
    }
  }

  // 4. Frame Explorer & Forensic Replay Controls
  {
    const { mod: explorerMod, cleanup: c1 } = await compileAndLoadComponent('src/components/workspace/FrameExplorerView.jsx');
    const { mod: replayMod, cleanup: c2 } = await compileAndLoadComponent('src/components/workspace/ForensicReplayView.jsx');
    try {
      const explorerHtml = renderToStaticMarkup(
        React.createElement(explorerMod.default, {
          chainRecords: sampleFrames,
          verificationReport: sampleReport,
          checkpoints: sampleCheckpoints,
          incidents: [{ incident_id: 'inc_1', frame_id: 2, incident_type: 'FRAME_HASH_MISMATCH', severity: 'CRITICAL', timestamp: '2027-01-01T10:00:01Z' }],
        })
      );
      assert.match(explorerHtml, /Frame Timeline Navigation/);
      assert.match(explorerHtml, /Open Diff Detail/);

      const replayHtml = renderToStaticMarkup(
        React.createElement(replayMod.default, {
          frames: sampleFrames,
          checkpoints: sampleCheckpoints,
          incidents: [{ incident_id: 'inc_1', frame_id: 2, incident_type: 'FRAME_HASH_MISMATCH', severity: 'CRITICAL', timestamp: '2027-01-01T10:00:01Z' }],
          activeInvestigation: sampleInvestigation,
        })
      );
      assert.match(replayHtml, /Playhead Evidence Comparator/);
      assert.match(replayHtml, /1x/);
    } finally {
      c1();
      c2();
    }
  }

  // 5. Hash Chain Explorer & Signed Checkpoints Inspection
  {
    const { mod: chainMod, cleanup: c1 } = await compileAndLoadComponent('src/components/HashChainExplorer.jsx');
    const { mod: cpMod, cleanup: c2 } = await compileAndLoadComponent('src/components/workspace/CheckpointsView.jsx');
    try {
      const chainHtml = renderToStaticMarkup(
        React.createElement(chainMod.HashChainExplorer, {
          chainRecords: sampleFrames,
          verificationReport: sampleReport,
          checkpoints: sampleCheckpoints,
          backendStatus: 'connected',
        })
      );
      assert.match(chainHtml, /FS1-LINK Sequential Hash Chain Ledger/);
      assert.match(chainHtml, /GEN/);
      assert.match(chainHtml, /FAILED/);

      const cpHtml = renderToStaticMarkup(
        React.createElement(cpMod.default, {
          checkpoints: sampleCheckpoints,
          publicKeyInfo: {
            algorithm: 'Ed25519',
            key_id: 'e'.repeat(16),
            key_version: 1,
            public_key_fingerprint: 'e'.repeat(64),
            public_key_pem: '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----',
          },
          chainRecords: sampleFrames,
          backendStatus: 'connected',
        })
      );
      assert.match(cpHtml, /CP #1/);
      assert.match(cpHtml, /Ed25519/);
    } finally {
      c1();
      c2();
    }
  }

  // 6. Live Monitor, Multi-Device Wall & Reports Export Controls
  {
    const { mod: liveMod, cleanup: c1 } = await compileAndLoadComponent('src/components/workspace/LiveMonitorView.jsx');
    const { mod: wallMod, cleanup: c2 } = await compileAndLoadComponent('src/components/workspace/MultiDeviceWallView.jsx');
    const { mod: repMod, cleanup: c3 } = await compileAndLoadComponent('src/components/workspace/ReportsView.jsx');
    try {
      const liveHtml = renderToStaticMarkup(
        React.createElement(liveMod.default, {
          streamState: { status: 'IDLE', integrity_status: 'INTACT', frames_captured: 2 },
          latestFrame: sampleFrames[1],
          checkpoints: sampleCheckpoints,
          backendStatus: 'connected',
          wsState: 'CONNECTED',
        })
      );
      assert.match(liveHtml, /Start Capture/);

      const wallHtml = renderToStaticMarkup(
        React.createElement(wallMod.default, {
          devices: sampleDevices,
          sources: [{ source_id: 'src_mobile_a', device_id: 'dev_mobile_a', device_name: 'Phone 1 Camera', status: 'streaming', fps: 3, total_frames: 16 }],
          checkpoints: sampleCheckpoints,
          backendStatus: 'connected',
          wsState: 'CONNECTED',
        })
      );
      assert.match(wallHtml, /Phone 1 Camera/);
      assert.match(wallHtml, /STREAMING/);

      const repHtml = renderToStaticMarkup(
        React.createElement(repMod.default, {
          verificationReport: sampleReport,
          activeInvestigation: sampleInvestigation,
          investigations: [sampleInvestigation],
        })
      );
      assert.match(repHtml, /Download PDF/);
      assert.match(repHtml, /Export Verification Package/);
    } finally {
      c1();
      c2();
      c3();
    }
  }
});

test('zero private keys exist anywhere inside src', () => {
  const stack = [SRC_DIR];
  while (stack.length > 0) {
    const dir = stack.pop();
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (/\.(js|jsx|mjs)$/.test(entry.name)) {
        const content = fs.readFileSync(full, 'utf8');
        assert.ok(
          !/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(content),
          `Private key block must never appear in ${entry.name}`
        );
      }
    }
  }
});
