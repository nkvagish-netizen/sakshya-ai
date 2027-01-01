import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.resolve(__dirname, '..');
const SRC_DIR = path.join(FRONTEND_ROOT, 'src');
const INDEX_CSS = path.join(SRC_DIR, 'styles', 'index.css');

function collectFiles(dir, exts) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFiles(fullPath, exts));
    } else if (exts.has(path.extname(entry.name).toLowerCase())) {
      results.push(fullPath);
    }
  }
  return results.sort();
}

const errors = [];
const warnings = [];
const files = collectFiles(SRC_DIR, new Set(['.js', '.jsx', '.mjs']));

if (files.length === 0) {
  errors.push('No source files found under frontend/src.');
}

const FORBIDDEN_SECRET_PATTERNS = [
  { name: 'PEM Private Key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: 'Hardcoded Host/Observer Token', re: /['"`](?:fshost|fsobs|rec|obsinv)_[A-Za-z0-9_-]{8,}['"`]/ },
  { name: 'dangerouslySetInnerHTML', re: /\bdangerouslySetInnerHTML\b/ },
  { name: 'Dynamic eval/Function', re: /\b(?:eval\s*\(|new\s+Function\s*\()/ },
];

for (const filePath of files) {
  const rel = path.relative(FRONTEND_ROOT, filePath).replace(/\\/g, '/');
  const code = fs.readFileSync(filePath, 'utf8');
  const ext = path.extname(filePath).toLowerCase();
  const loader = ext === '.jsx' ? 'jsx' : 'js';

  // 1. Strict JSX / ESM syntax & parse verification via esbuild
  try {
    esbuild.transformSync(code, {
      loader,
      jsx: 'automatic',
      sourcefile: filePath,
      target: 'es2022',
    });
  } catch (err) {
    errors.push(`[SYNTAX] ${rel}: ${err.message}`);
  }

  // 2. Security & forbidden pattern checks
  for (const rule of FORBIDDEN_SECRET_PATTERNS) {
    if (rule.re.test(code)) {
      errors.push(`[SECURITY] ${rel}: Forbidden pattern "${rule.name}" detected.`);
    }
  }

  // 3. Light/dark contrast regression guard on gradient CTAs
  if (
    code.includes('linear-gradient(110deg, var(--fs-cyan), var(--fs-blue))') &&
    /color:\s*['"]#0B0D12['"]/.test(code)
  ) {
    errors.push(
      `[CONTRAST] ${rel}: Primary cyan/blue gradient CTA hardcodes dark ink (#0B0D12) without Light-theme #FFFFFF override.`
    );
  }
}

// 4. Design system token integrity verification
if (!fs.existsSync(INDEX_CSS)) {
  errors.push('Missing src/styles/index.css.');
} else {
  const css = fs.readFileSync(INDEX_CSS, 'utf8');
  const requiredTokens = [
    '--fs-bg:',
    '--fs-surface:',
    '--fs-surface-2:',
    '--fs-text:',
    '--fs-text-muted:',
    '--fs-text-subtle:',
    '--fs-blue:',
    '--fs-cyan:',
    '--fs-amber:',
    '--fs-red:',
    '--fs-green:',
    '--fs-border:',
    '--fs-focus-ring:',
  ];
  for (const tok of requiredTokens) {
    if (!css.includes(tok)) {
      errors.push(`[TOKENS] src/styles/index.css missing required token ${tok}`);
    }
  }
  if (!css.includes('.dark {')) {
    errors.push('[TOKENS] src/styles/index.css missing .dark theme block.');
  }
  if (!css.includes('prefers-reduced-motion: reduce')) {
    errors.push('[A11Y] src/styles/index.css missing prefers-reduced-motion media query.');
  }
  if (!css.includes('.fs-skip-link')) {
    errors.push('[A11Y] src/styles/index.css missing .fs-skip-link accessibility class.');
  }
}

if (warnings.length > 0) {
  for (const w of warnings) console.warn(w);
}

if (errors.length > 0) {
  console.error(`Frontend lint failed with ${errors.length} error(s):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`Frontend lint passed (${files.length} source files + design tokens verified, 0 errors).`);
