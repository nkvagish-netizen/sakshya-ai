import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  Check,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  Download,
  FileCheck,
  FileCheck2,
  FileText,
  FolderSearch,
  History,
  Key,
  Link2,
  Lock,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import * as api from '../../services/api';
import { VerificationPanel } from '../VerificationPanel';
import {
  DashboardPanel,
  EmptyState,
  ForensicHashField,
  SectionHeader,
  StatusIndicator,
} from '../ui/DashboardPrimitives';

const FRAMES_PER_PAGE = 12;

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ReportsView({
  verificationReport,
  activeInvestigation = null,
  investigations = [],
  onSelectInvestigation = null,
  onVerify,
  onNavigate = null,
  isLoading,
  readOnly = false,
}) {
  const [scopeMode, setScopeMode] = useState(activeInvestigation ? 'investigation' : 'global');
  const [previewReport, setPreviewReport] = useState(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [historyData, setHistoryData] = useState({ reports: [], audit_events: [] });
  const [historyTab, setHistoryTab] = useState('reports'); // 'reports' | 'custody'

  const [exportingPdf, setExportingPdf] = useState(false);
  const [exportingJson, setExportingJson] = useState(false);
  const [exportingPackage, setExportingPackage] = useState(false);
  const [includeOriginalMedia, setIncludeOriginalMedia] = useState(false);
  const [exportError, setExportError] = useState(null);
  const [copiedInvId, setCopiedInvId] = useState(false);

  const [framePage, setFramePage] = useState(1);
  const [verifyPkgBusy, setVerifyPkgBusy] = useState(false);
  const [verifyPkgResult, setVerifyPkgResult] = useState(null);
  const pkgInputRef = useRef(null);

  useEffect(() => {
    if (activeInvestigation && scopeMode !== 'global') {
      setScopeMode('investigation');
    }
  }, [activeInvestigation?.investigation_id]); // eslint-disable-line react-hooks/exhaustive-deps

  const targetInv = scopeMode === 'investigation' ? activeInvestigation : null;

  const refreshPreviewAndHistory = useCallback(async () => {
    setLoadingPreview(true);
    setExportError(null);
    try {
      const [rep, hist] = await Promise.all([
        api.exportVerificationReport({
          investigationId: targetInv?.investigation_id || null,
          sessionId: targetInv?.session_id || null,
          sourceId: targetInv?.source_id || null,
          recordAudit: false,
        }),
        api.getReportHistory({
          investigationId: targetInv?.investigation_id || null,
          sessionId: targetInv?.session_id || null,
          limit: 50,
        }),
      ]);
      setPreviewReport(rep);
      setHistoryData({
        reports: hist?.reports || [],
        audit_events: hist?.audit_events || [],
      });
      setFramePage(1);
    } catch (err) {
      setExportError(err?.message || 'Unable to load structured forensic report preview.');
    } finally {
      setLoadingPreview(false);
    }
  }, [targetInv?.investigation_id, targetInv?.session_id, targetInv?.source_id]);

  useEffect(() => {
    refreshPreviewAndHistory();
  }, [refreshPreviewAndHistory, verificationReport?.verification_id]);

  const handleDownloadPdf = async () => {
    setExportingPdf(true);
    setExportError(null);
    try {
      const { blob, filename } = await api.downloadVerificationReportPdf({
        investigationId: targetInv?.investigation_id || null,
        sessionId: targetInv?.session_id || null,
        sourceId: targetInv?.source_id || null,
      });
      triggerDownload(blob, filename);
      await refreshPreviewAndHistory();
    } catch (err) {
      setExportError(err?.message || 'Failed to generate forensic PDF report.');
    } finally {
      setExportingPdf(false);
    }
  };

  const handleExportJsonReport = async () => {
    setExportingJson(true);
    setExportError(null);
    try {
      const report = await api.exportVerificationReport({
        investigationId: targetInv?.investigation_id || null,
        sessionId: targetInv?.session_id || null,
        sourceId: targetInv?.source_id || null,
        recordAudit: true,
      });
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const prefix = targetInv?.investigation_id ? `${targetInv.investigation_id}-` : '';
      triggerDownload(blob, `sakshya-forensic-report-${prefix}${report.report_id}.json`);
      await refreshPreviewAndHistory();
    } catch (err) {
      setExportError(err?.message || 'Failed to generate JSON forensic report.');
    } finally {
      setExportingJson(false);
    }
  };

  const handleExportEvidencePackage = async () => {
    setExportingPackage(true);
    setExportError(null);
    try {
      const pkg = await api.exportEvidencePackage({
        investigationId: targetInv?.investigation_id || null,
        sessionId: targetInv?.session_id || null,
        sourceId: targetInv?.source_id || null,
        includeFrames: true,
        includeOriginalMedia,
      });
      const blob = new Blob([JSON.stringify(pkg, null, 2)], { type: 'application/json' });
      const tag = targetInv?.investigation_id || pkg?.session_id || 'vault';
      triggerDownload(blob, `sakshya-evidence-package-${tag}-${pkg?.manifest?.package_id || 'bundle'}.json`);
      await refreshPreviewAndHistory();
    } catch (err) {
      setExportError(err?.message || 'Failed to export verification evidence package.');
    } finally {
      setExportingPackage(false);
    }
  };

  const handleVerifyUploadedPackage = async (e) => {
    const file = e.target.files?.[0];
    if (!file || readOnly) return;
    setVerifyPkgBusy(true);
    setExportError(null);
    setVerifyPkgResult(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const res = await api.verifyEvidencePackage(parsed);
      setVerifyPkgResult(res);
    } catch (err) {
      setExportError(err?.message || 'Failed to parse or verify exported evidence package.');
    } finally {
      setVerifyPkgBusy(false);
      if (pkgInputRef.current) pkgInputRef.current.value = '';
    }
  };

  const handleCopyInvestigationId = async () => {
    const idToCopy = previewReport?.investigation_id || targetInv?.investigation_id;
    if (!idToCopy) return;
    try {
      await navigator.clipboard.writeText(String(idToCopy));
      setCopiedInvId(true);
      setTimeout(() => setCopiedInvId(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  const srcMeta = previewReport?.source_metadata || {};
  const mediaMeta = srcMeta.media_metadata || {};
  const evSummary = previewReport?.evidence_summary || {};
  const hcSummary = previewReport?.hash_chain_summary || {};
  const cpSummary = previewReport?.checkpoint_summary || {};
  const frameEvidence = useMemo(() => previewReport?.frame_evidence || [], [previewReport]);
  const totalFramePages = Math.max(1, Math.ceil(frameEvidence.length / FRAMES_PER_PAGE));
  const safePage = Math.min(framePage, totalFramePages);
  const pagedFrames = frameEvidence.slice(
    (safePage - 1) * FRAMES_PER_PAGE,
    safePage * FRAMES_PER_PAGE
  );

  const summaryTone =
    evSummary.tone === 'green' ? 'green' : evSummary.tone === 'red' ? 'red' : 'amber';
  const resolutionLabel =
    mediaMeta.width && mediaMeta.height ? `${mediaMeta.width} x ${mediaMeta.height}` : '--';

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="FORENSIC EVIDENCE REPORTING · SAKSHYA (साक्ष्य)"
        icon={FileCheck}
        title="Forensic Evidence Reports, PDF Export & Portable Verification Packages"
        description="Generate structured digital forensics reports directly from persisted records, download PDFs, and export independently verifiable SHA-256 + Ed25519 evidence packages."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleDownloadPdf}
              disabled={exportingPdf || loadingPreview}
              className="px-3.5 py-2 rounded-xl font-mono font-bold text-xs inline-flex items-center gap-2 text-white dark:text-[#0B0D12] disabled:opacity-45 transition hover:brightness-110 fs-touch-target"
              style={{ backgroundImage: 'linear-gradient(110deg, var(--fs-cyan), var(--fs-blue))' }}
            >
              <FileText className="w-4 h-4" />
              <span>{exportingPdf ? 'Rendering PDF...' : 'Download PDF'}</span>
            </button>
            <button
              type="button"
              onClick={handleExportJsonReport}
              disabled={exportingJson || loadingPreview}
              className="px-3.5 py-2 rounded-xl font-mono font-semibold text-xs inline-flex items-center gap-1.5 fs-surface-2 hover:border-[var(--fs-card-hover-border)] disabled:opacity-45"
            >
              <Download className="w-3.5 h-3.5" style={{ color: 'var(--fs-cyan)' }} />
              <span>{exportingJson ? 'Exporting JSON...' : 'Export JSON Report'}</span>
            </button>
            <button
              type="button"
              onClick={handleExportEvidencePackage}
              disabled={exportingPackage || loadingPreview}
              className="px-3.5 py-2 rounded-xl font-mono font-semibold text-xs inline-flex items-center gap-1.5 fs-surface-2 hover:border-[var(--fs-card-hover-border)] disabled:opacity-45"
            >
              <Archive className="w-3.5 h-3.5" style={{ color: 'var(--fs-green)' }} />
              <span>{exportingPackage ? 'Bundling...' : 'Export Verification Package'}</span>
            </button>
          </div>
        }
      />

      {/* Investigation Scope & Controls Bar */}
      <div className="fs-card p-4 flex flex-wrap items-center justify-between gap-3 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <FolderSearch className="w-4 h-4 shrink-0" style={{ color: 'var(--fs-cyan)' }} />
          {investigations.length > 0 && (
            <select
              aria-label="Select investigation for report"
              value={activeInvestigation?.investigation_id || ''}
              onChange={(e) => {
                if (e.target.value) {
                  setScopeMode('investigation');
                  onSelectInvestigation?.(e.target.value);
                }
              }}
              className="fs-input text-xs py-1.5 px-3"
            >
              <option value="">Choose investigation...</option>
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.filename} ({inv.investigation_id})
                </option>
              ))}
            </select>
          )}
          <select
            aria-label="Report export scope"
            value={scopeMode}
            onChange={(e) => setScopeMode(e.target.value)}
            className="fs-input text-xs py-1.5 px-3"
          >
            {activeInvestigation && (
              <option value="investigation">
                Scoped Investigation ({activeInvestigation.investigation_id})
              </option>
            )}
            <option value="global">Entire Sealed Vault</option>
          </select>

          {(previewReport?.investigation_id || targetInv?.investigation_id) && (
            <button
              type="button"
              onClick={handleCopyInvestigationId}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl fs-surface-2 hover:border-[var(--fs-card-hover-border)] text-xs font-semibold"
            >
              {copiedInvId ? (
                <>
                  <Check className="w-3.5 h-3.5" style={{ color: 'var(--fs-green)' }} />
                  <span style={{ color: 'var(--fs-green)' }}>Copied Investigation ID</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Investigation ID</span>
                </>
              )}
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-2 text-[11px] fs-text-muted cursor-pointer">
            <input
              type="checkbox"
              checked={includeOriginalMedia}
              onChange={(e) => setIncludeOriginalMedia(e.target.checked)}
              className="rounded border-[var(--fs-border)]"
            />
            <span>Include original media binary in package (explicit opt-in)</span>
          </label>
          <button
            type="button"
            onClick={refreshPreviewAndHistory}
            disabled={loadingPreview}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg fs-surface-2 text-[11px]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingPreview ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {exportError && <div className="fs-alert-danger p-4 font-mono text-xs">{exportError}</div>}

      {/* Evidence Summary Classification & Epistemic Boundary Banner */}
      {previewReport && (
        <div
          className={`p-5 rounded-2xl border space-y-3 ${
            summaryTone === 'green'
              ? 'fs-alert-success'
              : summaryTone === 'red'
              ? 'fs-alert-danger'
              : 'fs-alert-warning'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              {summaryTone === 'green' ? (
                <ShieldCheck className="w-6 h-6 shrink-0" />
              ) : summaryTone === 'red' ? (
                <ShieldAlert className="w-6 h-6 shrink-0" />
              ) : (
                <AlertTriangle className="w-6 h-6 shrink-0" />
              )}
              <div>
                <div className="text-[10px] font-mono uppercase tracking-wider opacity-85">
                  Evidence Summary · {previewReport.report_id} · Generated {previewReport.exported_at}
                </div>
                <h3 className="text-lg font-display font-bold">
                  {evSummary.label || previewReport.verification_status}
                </h3>
              </div>
            </div>
            <div className="flex items-center gap-2 font-mono text-xs">
              <StatusIndicator
                size="xs"
                label={evSummary.code || previewReport.verification_status}
                tone={summaryTone}
              />
              {onNavigate && targetInv && (
                <button
                  type="button"
                  onClick={() => onNavigate('upload')}
                  className="px-2.5 py-1 rounded-lg fs-surface-2 text-[11px] font-semibold"
                >
                  Open in Analysis
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs leading-relaxed pt-1">
            <div className="p-3 rounded-xl bg-black/5 dark:bg-black/25 space-y-1">
              <div className="font-mono text-[10px] uppercase font-bold opacity-85">
                What This Result Establishes
              </div>
              <p>{evSummary.establishes}</p>
            </div>
            <div className="p-3 rounded-xl bg-black/5 dark:bg-black/25 space-y-1">
              <div className="font-mono text-[10px] uppercase font-bold opacity-85">
                What This Result Does NOT Establish
              </div>
              <p>{evSummary.does_not_establish}</p>
            </div>
          </div>
        </div>
      )}

      {/* Report Metadata, Original Source vs Derived Artifacts & Methodology */}
      {previewReport && (
        <DashboardPanel
          title="Forensic Report Preview — Media Metadata & Cryptographic Architecture"
          subtitle="Derived directly from persisted database records, original vault digests, and producer public-key signatures"
          icon={Shield}
        >
          <div className="space-y-4 font-mono text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Investigation / Session ID</span>
                <span className="font-bold truncate block mt-0.5">
                  {previewReport.investigation_id || previewReport.session_id || 'Global Vault'}
                </span>
              </div>
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Original Filename &amp; Size</span>
                <span className="font-bold truncate block mt-0.5" title={srcMeta.original_filename}>
                  {srcMeta.original_filename || '--'} ({srcMeta.file_size_human || '0 B'})
                </span>
              </div>
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Media Metadata</span>
                <span className="font-bold block mt-0.5">
                  {mediaMeta.fps || '--'} FPS · {mediaMeta.duration_sec ? `${mediaMeta.duration_sec}s` : '--'} · {resolutionLabel}
                </span>
              </div>
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Sealed Frame Count</span>
                <span className="font-bold block mt-0.5">
                  {srcMeta.frame_count ?? 0} frame(s) ({cpSummary.total_checkpoints ?? 0} CP)
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <ForensicHashField
                compact
                label="Original File SHA-256 Digest (Immutable Source)"
                value={srcMeta.original_file_sha256}
                placeholder="Live stream capture (no single container file SHA-256)"
                icon={FileCheck2}
                tone="cyan"
              />
              <ForensicHashField
                compact
                label={`Latest ${hcSummary.protocol || 'FS1-LINK'} Chain Head`}
                value={hcSummary.latest_chain_head}
                icon={Link2}
                tone={hcSummary.chain_consistent ? 'green' : 'red'}
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Fingerprint Methodology</span>
                <div className="mt-1 leading-relaxed text-[11px] font-sans">
                  SHA-256 over exact encoded JPEG bytes + 64-bit grayscale dHash linked via{' '}
                  <code className="font-mono">{hcSummary.protocol || 'FS1-LINK'}</code>.
                </div>
              </div>
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Ed25519 Signature Status</span>
                <div className="mt-1 font-bold flex items-center gap-1.5">
                  <Key className="w-3.5 h-3.5" style={{ color: 'var(--fs-cyan)' }} />
                  <span>
                    {cpSummary.ed25519_signature_status} · Key {cpSummary.key_id || '--'} (v{cpSummary.key_version || 1})
                  </span>
                </div>
              </div>
              <div className="p-3 rounded-xl fs-surface-2">
                <span className="text-[10px] fs-text-subtle block uppercase">Original vs Derived Integrity</span>
                <div className="mt-1 text-[11px] font-sans">
                  Original source evidence is immutable; derived crops (
                  {previewReport.original_vs_derived?.derived_artifacts?.derived_crops_count ?? 0}) &amp; reports are isolated.
                </div>
              </div>
            </div>

            {previewReport.affected_frame_references?.length > 0 && (
              <div className="fs-alert-danger p-3.5 space-y-1.5 text-xs">
                <div className="font-bold">
                  Affected Frame References ({previewReport.affected_frame_references.length})
                </div>
                {previewReport.affected_frame_references.slice(0, 6).map((aff, i) => (
                  <div key={i} className="text-[11px]">
                    Frame #{aff.frame_id} ({aff.violation_type}): {aff.message}
                  </div>
                ))}
              </div>
            )}
          </div>
        </DashboardPanel>
      )}

      {/* Paginated Per-Frame Evidence Table */}
      <DashboardPanel
        title={`Per-Frame Cryptographic Evidence Ledger (${frameEvidence.length} Frames)`}
        subtitle="Paginated frame fingerprints, checkpoint anchors, verification statuses, and mismatch diagnostics"
        icon={FileCheck2}
        actions={
          totalFramePages > 1 && (
            <div className="flex items-center gap-1.5 font-mono text-xs">
              <button
                type="button"
                onClick={() => setFramePage((p) => Math.max(1, p - 1))}
                disabled={safePage <= 1}
                className="p-1.5 rounded-lg fs-surface-2 disabled:opacity-40"
                aria-label="Previous evidence page"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="px-2">
                Page {safePage} / {totalFramePages}
              </span>
              <button
                type="button"
                onClick={() => setFramePage((p) => Math.min(totalFramePages, p + 1))}
                disabled={safePage >= totalFramePages}
                className="p-1.5 rounded-lg fs-surface-2 disabled:opacity-40"
                aria-label="Next evidence page"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )
        }
      >
        {pagedFrames.length === 0 ? (
          <EmptyState
            compact
            icon={FileCheck}
            title="No Sealed Frame Evidence In Selected Scope"
            description="Upload/analyze a video or record live camera frames to populate per-frame evidence rows."
          />
        ) : (
          <div className="overflow-x-auto rounded-xl border fs-divider">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr
                  className="border-b fs-divider fs-text-subtle text-[10px] uppercase"
                  style={{ backgroundColor: 'var(--fs-surface-2)' }}
                >
                  <th className="py-2.5 px-3">Index / Frame</th>
                  <th className="py-2.5 px-3">Timestamp (UTC)</th>
                  <th className="py-2.5 px-3">SHA-256 Fingerprint</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Checkpoint</th>
                  <th className="py-2.5 px-3">Reason / Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y fs-divider text-[11px]">
                {pagedFrames.map((fe) => {
                  const tone =
                    fe.verification_status === 'VERIFIED'
                      ? 'green'
                      : fe.verification_status === 'MODIFIED' || fe.verification_status === 'MISSING'
                      ? 'red'
                      : 'amber';
                  return (
                    <tr key={`${fe.frame_index}-${fe.frame_id}`} className="hover:bg-[var(--fs-surface-2)]">
                      <td className="py-2 px-3 font-bold">
                        Seq {fe.frame_index} (#{fe.frame_id})
                      </td>
                      <td className="py-2 px-3 fs-text-muted whitespace-nowrap">
                        {(fe.timestamp || '').replace('T', ' ').replace('Z', '')}
                      </td>
                      <td className="py-2 px-3 max-w-[200px] truncate" style={{ color: 'var(--fs-cyan)' }} title={fe.frame_fingerprint}>
                        {fe.frame_fingerprint}
                      </td>
                      <td className="py-2 px-3">
                        <StatusIndicator label={fe.verification_status} tone={tone} size="xs" />
                      </td>
                      <td className="py-2 px-3 whitespace-nowrap">
                        {fe.checkpoint_number ? `CP #${fe.checkpoint_number}` : '--'}
                      </td>
                      <td className="py-2 px-3 fs-text-muted">{fe.reason || 'Verified intact'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </DashboardPanel>

      {/* Independent Package Verifier */}
      <DashboardPanel
        title="Verify Exported Evidence Package Independently"
        subtitle="Validate file-hash manifest, frame SHA-256 digests, FS1-LINK chain, and Ed25519 signatures on any exported bundle JSON"
        icon={Lock}
        actions={
          !readOnly && (
            <>
              <input
                ref={pkgInputRef}
                type="file"
                accept="application/json,.json"
                onChange={handleVerifyUploadedPackage}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => pkgInputRef.current?.click()}
                disabled={verifyPkgBusy}
                className="px-3.5 py-1.5 rounded-xl font-mono font-bold text-xs inline-flex items-center gap-1.5 text-white dark:text-[#0B0D12] disabled:opacity-45"
                style={{ backgroundImage: 'linear-gradient(110deg, var(--fs-cyan), var(--fs-blue))' }}
              >
                <Upload className="w-3.5 h-3.5" />
                <span>{verifyPkgBusy ? 'Verifying...' : 'Verify Bundle File'}</span>
              </button>
            </>
          )
        }
      >
        <div className="space-y-3 font-mono text-xs">
          {!verifyPkgResult ? (
            <p className="text-[11px] fs-text-muted">
              Click <strong>Export Verification Package</strong> above to save a signed{' '}
              <code>SAKSHYA-EVIDENCE-BUNDLE</code> JSON with its file-hash manifest, then verify it here or via{' '}
              <code>python -m app.security.offline_verifier &lt;bundle.json&gt;</code>.
            </p>
          ) : (
            <div className="space-y-2.5">
              <div
                className={`p-3.5 rounded-xl border ${
                  verifyPkgResult.is_valid ? 'fs-alert-success' : 'fs-alert-danger'
                }`}
              >
                <div className="font-bold">
                  Package Result: {verifyPkgResult.result_state || verifyPkgResult.status}
                </div>
                <div className="text-[11px] opacity-90 mt-0.5">{verifyPkgResult.reason}</div>
              </div>
              {verifyPkgResult.checks && (
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
                  {Object.entries(verifyPkgResult.checks).map(([k, ok]) => (
                    <div
                      key={k}
                      className="p-2 rounded-lg border fs-divider text-[10px]"
                      style={{ backgroundColor: 'var(--fs-surface-2)' }}
                    >
                      <div className="fs-text-subtle uppercase truncate">
                        {k.replace(/_valid$/, '').replace(/_/g, ' ')}
                      </div>
                      <div
                        className="font-bold mt-0.5"
                        style={{ color: ok ? 'var(--fs-green)' : 'var(--fs-red)' }}
                      >
                        {ok ? 'PASS' : 'FAIL'}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </DashboardPanel>

      {/* Persisted Report History & Chain-of-Custody Audit Log */}
      <DashboardPanel
        title="Report History & Evidence Custody Audit Log"
        subtitle="Persisted ledger of PDF/JSON reports, evidence bundle exports, ingestion, analysis, and verification events"
        icon={History}
        actions={
          <div className="flex items-center gap-1.5 font-mono text-xs">
            {[
              { id: 'reports', label: `Report History (${historyData.reports.length})` },
              { id: 'custody', label: `Custody Events (${historyData.audit_events.length})` },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setHistoryTab(t.id)}
                className="px-3 py-1 rounded-lg border text-[11px] font-semibold"
                style={{
                  backgroundColor: historyTab === t.id ? 'var(--fs-accent-soft)' : 'var(--fs-surface-2)',
                  borderColor: historyTab === t.id ? 'var(--fs-cyan)' : 'var(--fs-border)',
                  color: historyTab === t.id ? 'var(--fs-cyan)' : 'var(--fs-text-muted)',
                }}
              >
                {t.label}
              </button>
            ))}
          </div>
        }
      >
        {historyTab === 'reports' ? (
          historyData.reports.length === 0 ? (
            <EmptyState
              compact
              icon={Clock}
              title="No Generated Reports Logged Yet"
              description="Download a PDF, export a JSON report, or export a verification package above to record an immutable report history entry."
            />
          ) : (
            <div className="overflow-x-auto max-h-64 overflow-y-auto rounded-xl border fs-divider">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr
                    className="border-b fs-divider fs-text-subtle text-[10px] uppercase"
                    style={{ backgroundColor: 'var(--fs-surface-2)' }}
                  >
                    <th className="py-2.5 px-3">Report / Pkg ID</th>
                    <th className="py-2.5 px-3">Format</th>
                    <th className="py-2.5 px-3">Source File</th>
                    <th className="py-2.5 px-3">Classification</th>
                    <th className="py-2.5 px-3">SHA-256 Digest</th>
                    <th className="py-2.5 px-3">Created (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y fs-divider text-[11px]">
                  {historyData.reports.map((r) => (
                    <tr key={r.report_id} className="hover:bg-[var(--fs-surface-2)]">
                      <td className="py-2 px-3 font-bold" style={{ color: 'var(--fs-cyan)' }}>
                        {r.report_id}
                      </td>
                      <td className="py-2 px-3 uppercase">{r.format}</td>
                      <td className="py-2 px-3 max-w-[160px] truncate">{r.filename}</td>
                      <td className="py-2 px-3">{r.summary_classification}</td>
                      <td className="py-2 px-3 max-w-[150px] truncate fs-text-muted" title={r.report_sha256}>
                        {r.report_sha256}
                      </td>
                      <td className="py-2 px-3 fs-text-muted whitespace-nowrap">
                        {(r.created_at || '').replace('T', ' ').replace('Z', '')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        ) : historyData.audit_events.length === 0 ? (
          <EmptyState
            compact
            icon={Clock}
            title="No Custody Events Recorded Yet"
            description="Evidence ingestion, analysis completion, verification runs, and exports append immutable audit records here."
          />
        ) : (
          <div className="overflow-x-auto max-h-64 overflow-y-auto rounded-xl border fs-divider">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr
                  className="border-b fs-divider fs-text-subtle text-[10px] uppercase"
                  style={{ backgroundColor: 'var(--fs-surface-2)' }}
                >
                  <th className="py-2.5 px-3">Event Type</th>
                  <th className="py-2.5 px-3">Actor</th>
                  <th className="py-2.5 px-3">Summary</th>
                  <th className="py-2.5 px-3">UTC Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y fs-divider text-[11px]">
                {historyData.audit_events.map((ev) => (
                  <tr key={ev.event_id} className="hover:bg-[var(--fs-surface-2)]">
                    <td className="py-2 px-3 font-bold" style={{ color: 'var(--fs-blue)' }}>
                      {ev.event_type}
                    </td>
                    <td className="py-2 px-3">{ev.actor}</td>
                    <td className="py-2 px-3 font-sans fs-text-muted">{ev.summary}</td>
                    <td className="py-2 px-3 fs-text-muted whitespace-nowrap">
                      {(ev.created_at || '').replace('T', ' ').replace('Z', '')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </DashboardPanel>

      <VerificationPanel
        verificationReport={activeInvestigation?.verification_report || verificationReport}
        onVerify={onVerify}
        isLoading={isLoading}
      />
    </div>
  );
}

export default ReportsView;
