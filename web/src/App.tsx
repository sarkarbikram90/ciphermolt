import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  FileJson,
  GitCompare,
  Globe,
  KeyRound,
  LayoutDashboard,
  Radio,
  Search,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import type { DashboardOverview, ScanRun, Target } from './types';
import { api } from './api/client';
import { DashboardPage } from './pages/DashboardPage';
import { TargetsPage } from './pages/TargetsPage';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { CertificatesPage } from './pages/CertificatesPage';
import { DriftPage } from './pages/DriftPage';
import { CTMonitorPage } from './pages/CTMonitorPage';
import { CBOMPage } from './pages/CBOMPage';

type Tab = 'dashboard' | 'targets' | 'certificates' | 'drift' | 'ct' | 'cbom' | 'scan_detail';

export function App() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [activeScan, setActiveScan] = useState<ScanRun | null>(null);
  const [loading, setLoading] = useState(true);
  const [sseLive, setSseLive] = useState(false);

  // Instant dual-transport scan bar state
  const [instantHost, setInstantHost] = useState('');
  const [instantDepth, setInstantDepth] = useState<'standard' | 'deep'>('standard');
  const [scanningInstant, setScanningInstant] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 4000);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [ov, tgts] = await Promise.all([api.getDashboard(), api.listTargets()]);
      setOverview(ov);
      setTargets(tgts);
    } catch {
      // keep existing state on transient API outage
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Subscribe to PostgreSQL LISTEN/NOTIFY real-time SSE stream.
  useEffect(() => {
    const es = new EventSource(api.eventStreamURL());
    es.addEventListener('connected', () => setSseLive(true));
    es.addEventListener('update', () => {
      void refreshAll();
    });
    es.onerror = () => setSseLive(false);
    return () => es.close();
  }, [refreshAll]);

  const runInstantScan = async (hostOverride?: string) => {
    const host = (hostOverride || instantHost).trim();
    if (!host) return;
    setScanningInstant(true);
    try {
      const run = await api.instantScan({
        hostname: host,
        port: 443,
        enable_tcp: true,
        enable_quic: true,
        probe_depth: instantDepth,
        sample_count: 1,
        save_target: true,
      });
      setActiveScan(run);
      setTab('scan_detail');
      setInstantHost('');
      await refreshAll();
      showToast(`Scanned ${run.hostname} in ${run.duration_ms}ms — ${run.pqc_assessment.overall_posture}`);
    } catch (err) {
      showToast(`Scan failed: ${err instanceof Error ? err.message : 'unknown error'}`);
    } finally {
      setScanningInstant(false);
    }
  };

  const openScanByID = async (scanID: string) => {
    const run = await api.getScanRun(scanID);
    setActiveScan(run);
    setTab('scan_detail');
  };

  const handleAckDrift = async (id: string) => {
    await api.ackDrift(id);
    await refreshAll();
  };

  const navItems: { id: Tab; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'dashboard', label: 'Overview', icon: <LayoutDashboard className="h-4 w-4" /> },
    { id: 'targets', label: 'Endpoints', icon: <Globe className="h-4 w-4" />, badge: targets.length },
    { id: 'certificates', label: 'Certificates', icon: <KeyRound className="h-4 w-4" />, badge: overview?.total_certificates },
    { id: 'drift', label: 'Drift & Rotation', icon: <GitCompare className="h-4 w-4" />, badge: overview?.unacknowledged_drift_events },
    { id: 'ct', label: 'CT Monitor', icon: <Activity className="h-4 w-4" /> },
    { id: 'cbom', label: 'CBOM (CycloneDX)', icon: <FileJson className="h-4 w-4" /> },
  ];

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800/80 bg-slate-950/90 lg:flex">
        <div className="flex items-center gap-2.5 border-b border-slate-800/80 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-violet-600 text-white shadow-lg shadow-cyan-500/20">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">Keypath Discovery</div>
            <div className="text-[10px] font-medium uppercase tracking-widest text-cyan-400">
              TLS · QUIC · PQC · CBOM
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const active = tab === item.id || (tab === 'scan_detail' && item.id === 'targets');
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  {item.label}
                </span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-4 text-[11px] text-slate-500 space-y-1.5">
          <div className="flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${sseLive ? 'bg-emerald-400 animate-pulse' : 'bg-slate-600'}`} />
            <span className={sseLive ? 'text-emerald-300' : 'text-slate-500'}>
              {sseLive ? 'Live PG Event Stream' : 'Reconnecting SSE…'}
            </span>
          </div>
          <div className="flex items-center gap-1.5 text-slate-500">
            <Radio className="h-3.5 w-3.5 text-violet-400" />
            TCP TLS 1.3 + QUIC/HTTP/3
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        {/* Top Instant Dual-Transport Scan Bar */}
        <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 px-4 py-3 backdrop-blur-md sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runInstantScan();
              }}
              className="flex flex-1 max-w-2xl items-center gap-2"
            >
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                <input
                  type="text"
                  placeholder="Instant dual-transport scan (e.g. www.amazon.in, cloudflare.com)…"
                  value={instantHost}
                  onChange={(e) => setInstantHost(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 py-2 pl-9 pr-3 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <select
                value={instantDepth}
                onChange={(e) => setInstantDepth(e.target.value as 'standard' | 'deep')}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 text-xs text-slate-200"
              >
                <option value="standard">Standard</option>
                <option value="deep">Deep Matrix</option>
              </select>
              <button
                type="submit"
                disabled={scanningInstant || !instantHost.trim()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-cyan-500 to-teal-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:from-cyan-400 hover:to-teal-300 disabled:opacity-50"
              >
                <Zap className={`h-3.5 w-3.5 ${scanningInstant ? 'animate-pulse' : ''}`} />
                {scanningInstant ? 'Probing TCP+QUIC…' : 'Probe Now'}
              </button>
            </form>

            {/* Mobile Nav Tabs */}
            <div className="flex gap-1 lg:hidden">
              {navItems.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setTab(item.id)}
                  title={item.label}
                  className={`rounded-lg p-2 ${
                    tab === item.id ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400'
                  }`}
                >
                  {item.icon}
                </button>
              ))}
            </div>
          </div>
        </header>

        {toast && (
          <div className="mx-6 mt-4 rounded-lg border border-cyan-500/40 bg-cyan-950/60 px-4 py-2.5 text-xs text-cyan-100">
            {toast}
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">
          {tab === 'dashboard' && (
            <DashboardPage
              overview={overview}
              loading={loading}
              onAckDrift={handleAckDrift}
              onNavigate={(next) => setTab(next as Tab)}
              onQuickScan={(host) => void runInstantScan(host)}
            />
          )}
          {tab === 'targets' && (
            <TargetsPage
              targets={targets}
              onRefresh={refreshAll}
              onOpenScan={(run) => {
                setActiveScan(run);
                setTab('scan_detail');
              }}
              onOpenScanByID={openScanByID}
            />
          )}
          {tab === 'scan_detail' && activeScan && (
            <ScanDetailPage run={activeScan} onBack={() => setTab('targets')} />
          )}
          {tab === 'certificates' && <CertificatesPage />}
          {tab === 'drift' && <DriftPage onAckChange={refreshAll} />}
          {tab === 'ct' && <CTMonitorPage targets={targets} />}
          {tab === 'cbom' && <CBOMPage />}
        </main>
      </div>
    </div>
  );
}

export default App;
