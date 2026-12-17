import {
  Activity,
  Cpu,
  FileKey2,
  Globe2,
  KeyRound,
  Lock,
  Maximize2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Banner, Button, CountUp, Panel, SegScoreMeter, SegmentedArcGauge, SevBadge } from "../components/ui";
import { cx, fmtNum } from "../lib/format";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type { Conn, DefenderInfo, Severity, Status, TripwireInfo } from "../lib/types";

/** 0–100 protection score from what is actually switched on. */
function protectionScore(s: Status, def: DefenderInfo | null, trip: TripwireInfo | null) {
  const g = s.guard;
  const parts: Array<[string, number, boolean]> = [
    ["Guard running", 20, g.running],
    ["Clipboard guard", 12, g.running && g.clipboard],
    ["Process guard", 12, g.running && g.process],
    ["Network monitor", 12, g.running && g.network],
    ["Credential tripwire", 12, g.running && g.tripwire && !!trip?.status.enabled],
    ["Auto-kill", 5, g.kill],
    ["Defender real-time", 10, !!def?.status?.Rtp],
    ["Win+R blocked", 8, s.harden.run_dialog_blocked],
    ["PowerShell logging", 5, s.harden.script_logging],
    ["Starts at login", 4, !!s.harden.autostart],
  ];
  const score = parts.reduce((n, [, w, on]) => n + (on ? w : 0), 0);
  return { score, missing: parts.filter(([, , on]) => !on).map(([n]) => n) };
}

type WorkloadFilter = "all" | "priority" | "vaults";
type MapFilter = "ALL" | "SUSPICIOUS" | "DNS";

interface WorkloadRow {
  id: string;
  module: "Process" | "Vault" | "Secret" | "Network";
  entity: string;
  score: number;
  severity: Severity | null;
  statusText: string;
  go: () => void;
}

export function Overview() {
  const status = useApp((s) => s.status);
  const history = useApp((s) => s.history);
  const setPage = useApp((s) => s.setPage);
  const incidents = useApp((s) => s.incidents);
  const procScan = useApp((s) => s.procScan);
  const scanProcesses = useApp((s) => s.scanProcesses);
  const secretsScan = useApp((s) => s.secretsScan);
  const scanSecrets = useApp((s) => s.scanSecrets);
  const vaultProjects = useApp((s) => s.vaultProjects);
  const refreshVaultProjects = useApp((s) => s.refreshVaultProjects);
  const runScan = useApp((s) => s.runScan);

  const [def, setDef] = useState<DefenderInfo | null>(null);
  const [trip, setTrip] = useState<TripwireInfo | null>(null);
  const [conns, setConns] = useState<Conn[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [workloadFilter, setWorkloadFilter] = useState<WorkloadFilter>("all");
  const [mapFilter, setMapFilter] = useState<MapFilter>("ALL");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [selectedNode, setSelectedNode] = useState<number>(0);

  const loadSlow = useCallback(async () => {
    setRefreshing(true);
    const [d, t, c] = await Promise.allSettled([api.defenderStatus(), api.tripwireStatus(), api.netConnections(null, 40)]);
    if (d.status === "fulfilled") setDef(d.value);
    if (t.status === "fulfilled") setTrip(t.value);
    if (c.status === "fulfilled") setConns(c.value);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    void loadSlow();
    if (!useApp.getState().procScan) void scanProcesses();
    if (!useApp.getState().secretsScan) void scanSecrets();
    void refreshVaultProjects();
    const id = window.setInterval(() => void loadSlow(), 20_000);
    return () => window.clearInterval(id);
  }, [loadSlow, scanProcesses, scanSecrets, refreshVaultProjects]);

  // Real samples only (one every 3 s while the window is open): never invent history.
  const series = useMemo(() => {
    const pts = history.slice(-20);
    const last = pts[pts.length - 1]?.t ?? 0;
    return pts.map((h, i) => ({
      label: i === pts.length - 1 ? "Now" : `-${Math.round((last - h.t) / 1000)}s`,
      total: h.total,
      suspicious: h.suspicious,
    }));
  }, [history]);

  const activePointIdx = hoverIdx !== null && hoverIdx < series.length ? hoverIdx : Math.max(0, series.length - 3);

  const workloads = useMemo<WorkloadRow[]>(() => {
    const rows: WorkloadRow[] = [];

    for (const p of procScan?.processes ?? []) {
      if (p.risk || rows.length < 2) {
        rows.push({
          id: `proc-${p.pid}`,
          module: "Process",
          entity: `${p.name} (${p.pid})`,
          score: p.score,
          severity: p.risk,
          statusText: p.risk ? `${p.reasons[0] ?? "Needs review"}` : p.connections > 0 ? `${p.connections} sockets · Verified` : "Running",
          go: () => setPage("processes"),
        });
      }
      if (rows.length >= 3) break;
    }

    for (const v of vaultProjects.slice(0, 2)) {
      const baseScore = v.score ?? (v.mode === "strict" ? 100 : 85) - (v.has_recovery ? 0 : 15);
      rows.push({
        id: `vault-${v.name}`,
        module: "Vault",
        entity: v.name,
        score: Math.max(0, baseScore),
        severity: null,
        statusText: `${v.key_count} keys · ${v.unlocked ? "Unlocked" : "DPAPI Locked"}`,
        go: () => setPage("secrets"),
      });
    }

    for (const f of (secretsScan?.files ?? []).filter((x) => x.risk === "Critical" || x.risk === "High").slice(0, 2)) {
      const fileScore = Math.max(
        10,
        100 - (f.git_tracked ? 55 : 25) - (f.acl.state === "broad" ? 25 : 0),
      );
      rows.push({
        id: `sec-${f.path}`,
        module: "Secret",
        entity: f.path.split(/[\\/]/).slice(-2).join("\\"),
        score: fileScore,
        severity: f.risk,
        statusText: `${f.secrets.length || 1} exposed · Move to Vault`,
        go: () => setPage("secrets"),
      });
    }

    const filtered =
      workloadFilter === "priority"
        ? rows.filter((r) => r.severity !== null)
        : workloadFilter === "vaults"
          ? rows.filter((r) => r.module === "Vault" || r.module === "Secret")
          : rows;

    return filtered.slice(0, 4);
  }, [procScan, vaultProjects, secretsScan, workloadFilter, setPage]);

  const mapNodes = useMemo(() => {
    const filtered =
      mapFilter === "SUSPICIOUS"
        ? conns.filter((c) => c.severity !== null)
        : mapFilter === "DNS"
          ? conns.filter((c) => !!c.domain)
          : conns;

    const picked = [
      ...filtered.filter((c) => c.severity === "Critical" || c.severity === "High"),
      ...filtered.filter((c) => c.severity === "Medium"),
      ...filtered.filter((c) => !c.severity),
    ].slice(0, 3);

    const coords = [
      { x: 420, y: 78 },
      { x: 245, y: 162 },
      { x: 102, y: 88 },
    ];
    return picked.map((c, idx) => ({
      conn: c,
      x: coords[idx]?.x ?? 260,
      y: coords[idx]?.y ?? 110,
      tone: c.severity === "Critical" || c.severity === "High" ? "red" : c.severity === "Medium" ? "amber" : "blue",
    }));
  }, [conns, mapFilter]);

  if (!status) return <OverviewSkeleton />;

  const { score, missing } = protectionScore(status, def, trip);
  const g = status.guard;
  const isAdmin = status.harden.is_admin;
  const tripArmed = !!trip?.status.enabled;
  const tripOn = g.tripwire && tripArmed;
  const layersOn = [g.clipboard, g.process, g.network, g.tripwire].filter(Boolean).length;
  const exposedCount = secretsScan ? secretsScan.critical + secretsScan.high : 0;
  const openIncidents = incidents?.summary.open ?? 0;
  const topIncident = incidents?.incidents.find((i) => i.status === "open") ?? incidents?.incidents[0];

  const maxY = Math.max(10, ...series.map((s) => s.total));
  const ptX = (i: number) => (series.length > 1 ? 42 + (i / (series.length - 1)) * 755 : 400);
  const ptY = (val: number) => 206 - (val / maxY) * 168;
  const lineTotal = series.map((s, i) => `${ptX(i).toFixed(1)},${ptY(s.total).toFixed(1)}`).join(" ");
  const lineBase = series.map((s, i) => `${ptX(i).toFixed(1)},${ptY(s.suspicious).toFixed(1)}`).join(" ");
  const areaTotal = `M ${ptX(0).toFixed(1)} 206 L ${lineTotal.replace(/ /g, " L ")} L ${ptX(series.length - 1).toFixed(1)} 206 Z`;
  const areaBase = `M ${ptX(0).toFixed(1)} 206 L ${lineBase.replace(/ /g, " L ")} L ${ptX(series.length - 1).toFixed(1)} 206 Z`;
  const curPt = series[activePointIdx];
  const curX = ptX(activePointIdx);

  const activeNode = mapNodes[Math.min(selectedNode, Math.max(0, mapNodes.length - 1))];

  return (
    <div className="flex flex-col gap-4">
      {status.guard_error ? <Banner tone="danger" title="The guard could not start">{status.guard_error}</Banner> : null}
      {def?.threats.length ? (
        <Banner
          tone="danger"
          title={`Microsoft Defender lists ${def.threats.length} active threat${def.threats.length === 1 ? "" : "s"}`}
          action={<Button size="sm" variant="danger" onClick={() => setPage("scan")}>Review</Button>}
        >
          {def.threats.slice(0, 3).map((t) => t.Name).join(", ")}
        </Banner>
      ) : null}

      {/* Exon 2x2 Bento Grid */}
      <div className="grid grid-cols-12 gap-4">
        {/* Top-Left: System Health */}
        <Panel
          className="ink-card col-span-12 xl:col-span-5"
          title="System Health"
          actions={
            <Button
              size="sm"
              variant="subtle"
              onClick={() => {
                setPage("scan");
                void runScan();
              }}
            >
              Run Scan
            </Button>
          }
        >
          <div className="grid grid-cols-3 gap-2 pb-1 text-center">
            <div>
              <div className="tabular flex items-center justify-center gap-1.5 text-[16px] font-bold">
                <ShieldCheck className="size-3.5 text-primary" aria-hidden />
                {layersOn}/4
              </div>
              <div className="text-[11px] text-muted-foreground">Guard Layers</div>
            </div>
            <div>
              <div className="tabular flex items-center justify-center gap-1.5 text-[16px] font-bold">
                <Cpu className="size-3.5 text-info" aria-hidden />
                {fmtNum(procScan?.total ?? status.net.processes)}
              </div>
              <div className="text-[11px] text-muted-foreground">Monitored Procs</div>
            </div>
            <div>
              <div className="tabular flex items-center justify-center gap-1.5 text-[16px] font-bold">
                <Globe2 className="size-3.5 text-ok" aria-hidden />
                {fmtNum(status.net.total)}
              </div>
              <div className="text-[11px] text-muted-foreground">Open Sockets</div>
            </div>
          </div>

          <SegmentedArcGauge value={score}>
            <div className="text-center">
              <div className="tabular text-[36px] leading-none font-bold tracking-tight">
                <CountUp value={score} />%
              </div>
              <div className="mt-1 text-[11px] text-muted-foreground">
                {missing.length === 0 ? "All hardening checks active" : `${missing.length} hardening item${missing.length === 1 ? "" : "s"} pending`}
              </div>
            </div>
          </SegmentedArcGauge>

          <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-2.5 border-t border-border pt-3 text-[12px]">
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Firewall:</dt>
              <dd className="font-semibold">{g.running && g.autoblock ? "Auto-block" : g.running ? "Monitoring" : "Off"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Tripwire:</dt>
              <dd className={cx("font-semibold", tripOn ? "text-ok" : "text-muted-foreground")}>{tripOn ? "Armed" : isAdmin ? "Off" : "Admin req."}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Clipboard Guard:</dt>
              <dd className="font-semibold">{g.running && g.clipboard ? "Enabled" : "Off"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Exposed Secrets:</dt>
              <dd className={cx("font-semibold", exposedCount > 0 ? "text-sev-medium" : "text-ok")}>
                {exposedCount > 0 ? `${exposedCount} files` : "0 exposed"}
              </dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">ETW DNS:</dt>
              <dd className="font-semibold">{status.dns_live ? "Live" : "DNS Cache"}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-muted-foreground">Defender:</dt>
              <dd className="font-semibold">{def?.status?.Rtp ? "Verified" : def ? "Paused" : "Checking"}</dd>
            </div>
          </dl>
        </Panel>

        {/* Top-Right: ClickGuard Threat Telemetry */}
        <Panel
          className="col-span-12 xl:col-span-7"
          title={
            <span className="inline-flex items-center gap-2">
              <Sparkles className="size-4 text-info" aria-hidden />
              Threat Telemetry
            </span>
          }
          actions={
            <Button size="sm" variant="subtle" icon={RefreshCw} busy={refreshing} onClick={() => void loadSlow()}>
              Refresh
            </Button>
          }
        >
          <div className="flex h-full flex-col justify-between gap-3">
            <div className="relative">
              {series.length < 2 ? (
                <div className="grid h-[224px] place-items-center text-[12px] text-muted-foreground">Collecting live telemetry…</div>
              ) : (
              <svg viewBox="0 0 820 232" className="h-[224px] w-full select-none" role="img" aria-label="Live connections and suspicious flows over the last minute">
                <defs>
                  <linearGradient id="exonBlueGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--info)" stopOpacity="0.20" />
                    <stop offset="100%" stopColor="var(--info)" stopOpacity="0" />
                  </linearGradient>
                  <linearGradient id="exonRedGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--sev-critical)" stopOpacity="0.16" />
                    <stop offset="100%" stopColor="var(--sev-critical)" stopOpacity="0" />
                  </linearGradient>
                </defs>

                {[0, 0.25, 0.5, 0.75, 1].map((f, idx) => {
                  const y = 38 + f * 168;
                  const tick = Math.round(maxY * (1 - f));
                  return (
                    <g key={idx}>
                      <line x1="38" y1={y} x2="800" y2={y} stroke="currentColor" strokeOpacity="0.06" />
                      <text x="6" y={y + 3.5} fill="currentColor" opacity="0.45" fontSize="10.5" fontFamily="var(--font-mono)">
                        {tick}
                      </text>
                    </g>
                  );
                })}

                <path d={areaTotal} fill="url(#exonBlueGrad)" />
                <polyline fill="none" stroke="var(--info)" strokeWidth="2" strokeLinejoin="round" points={lineTotal} />

                <path d={areaBase} fill="url(#exonRedGrad)" />
                <polyline fill="none" stroke="var(--sev-critical)" strokeWidth="1.8" strokeDasharray="4 3" points={lineBase} />

                {series.map((s, i) => (
                  <g key={i}>
                    {(i === 0 || i === series.length - 1 || i % 3 === 0) && s.label !== series[i - 1]?.label && (
                      <text x={ptX(i)} y="224" textAnchor="middle" fill="currentColor" opacity="0.45" fontSize="10" fontFamily="var(--font-mono)">
                        {s.label}
                      </text>
                    )}
                    <rect
                      x={ptX(i) - 24}
                      y="24"
                      width="48"
                      height="188"
                      fill="transparent"
                      className="cursor-pointer"
                      onMouseEnter={() => setHoverIdx(i)}
                      onMouseLeave={() => setHoverIdx(null)}
                    />
                  </g>
                ))}

                {curPt ? (
                  <g>
                    <line x1={curX} y1="28" x2={curX} y2="206" stroke="currentColor" strokeOpacity="0.22" />
                    <circle cx={curX} cy={ptY(curPt.total)} r="4.5" fill="var(--info)" stroke="var(--card)" strokeWidth="2" />
                    <circle cx={curX} cy={ptY(curPt.suspicious)} r="4" fill="var(--sev-critical)" stroke="var(--card)" strokeWidth="2" />
                    <g transform={`translate(${curX > 540 ? curX - 208 : curX + 14}, 38)`}>
                      <rect width="194" height="84" rx="9" fill="var(--popover)" stroke="var(--border-strong)" />
                      <text x="12" y="20" fill="var(--foreground)" fontSize="11" fontWeight="600">
                        Telemetry · {curPt.label}
                      </text>
                      <rect x="12" y="33" width="8" height="8" rx="2" fill="var(--info)" />
                      <text x="26" y="40" fill="var(--muted-foreground)" fontSize="10.5">
                        Live connections
                      </text>
                      <text x="178" y="40" textAnchor="end" fill="var(--foreground)" fontSize="10.5" fontWeight="700" fontFamily="var(--font-mono)">
                        {curPt.total}
                      </text>
                      <rect x="12" y="50" width="8" height="8" rx="2" fill="var(--sev-critical)" />
                      <text x="26" y="57" fill="var(--muted-foreground)" fontSize="10.5">
                        Suspicious flows
                      </text>
                      <text
                        x="178"
                        y="57"
                        textAnchor="end"
                        fill={curPt.suspicious > 0 ? "var(--sev-critical)" : "var(--ok)"}
                        fontSize="10.5"
                        fontWeight="700"
                        fontFamily="var(--font-mono)"
                      >
                        {curPt.suspicious}
                      </text>
                      <text x="26" y="74" fill="var(--muted-foreground)" fontSize="10.5">
                        Open incidents
                      </text>
                      <text
                        x="178"
                        y="74"
                        textAnchor="end"
                        fill={openIncidents > 0 ? "var(--sev-critical)" : "var(--ok)"}
                        fontSize="10.5"
                        fontWeight="700"
                        fontFamily="var(--font-mono)"
                      >
                        {openIncidents > 0 ? `${openIncidents} open` : "None"}
                      </text>
                    </g>
                  </g>
                ) : null}
              </svg>
              )}
            </div>

            <div className="rounded-xl border border-border bg-fg/[0.025] px-4 py-3">
              <div className="flex items-center gap-1.5 text-[11.5px] font-semibold text-muted-foreground">
                <Sparkles className="size-3.5 text-info" aria-hidden />
                Sense Insight
              </div>
              <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
                {topIncident ? (
                  <>
                    Active alert <span className="font-mono font-semibold text-foreground">{topIncident.id}</span>: {topIncident.title}.{" "}
                    <button type="button" onClick={() => setPage("incidents")} className="cursor-pointer font-medium text-foreground underline decoration-foreground/40 hover:decoration-primary">
                      Inspect attack path
                    </button>{" "}
                    {exposedCount > 0 ? (
                      <>
                        and{" "}
                        <button type="button" onClick={() => setPage("secrets")} className="cursor-pointer font-medium text-foreground underline decoration-foreground/40 hover:decoration-primary">
                          protect {exposedCount} exposed secret file{exposedCount === 1 ? "" : "s"}
                        </button>
                        .
                      </>
                    ) : (
                      "for containment verification."
                    )}
                  </>
                ) : exposedCount > 0 ? (
                  <>
                    No open process incidents, but <span className="font-semibold text-foreground">{exposedCount} secret file(s)</span> remain readable on disk.{" "}
                    <button type="button" onClick={() => setPage("secrets")} className="cursor-pointer font-medium text-foreground underline decoration-foreground/40 hover:decoration-primary">
                      Move into DPAPI Vault
                    </button>
                    .
                  </>
                ) : (
                  <>
                    All real-time sensors nominal ({fmtNum(status.intel.bad_ips + status.intel.bad_domains)} intel indicators loaded). Clipboard, process, and secrets monitors are quiet.
                  </>
                )}
              </p>
            </div>
          </div>
        </Panel>

        {/* Bottom-Left: Monitored Workloads & Vaults Table with 10-bar SegScoreMeter */}
        <Panel
          className="col-span-12 xl:col-span-7"
          title="Monitored Workloads & Vaults"
          actions={
            <div className="flex items-center gap-1 rounded-lg border border-border bg-fg/[0.03] p-0.5 text-[11px]">
              {(
                [
                  ["all", "All"],
                  ["priority", "Priority"],
                  ["vaults", "Vaults"],
                ] as const
              ).map(([k, lbl]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setWorkloadFilter(k)}
                  className={cx(
                    "cursor-pointer rounded-md px-2.5 py-1 font-medium transition-colors",
                    workloadFilter === k ? "bg-fg/[0.1] text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {lbl}
                </button>
              ))}
            </div>
          }
        >
          {workloads.length === 0 ? (
            <div className="py-8 text-center text-[12.5px] text-muted-foreground">No workloads in this view. Run a process or secrets scan to inspect local surfaces.</div>
          ) : (
            <div className="min-w-0">
              <table className="w-full table-fixed border-collapse text-[12px]">
                <thead>
                  <tr className="border-b border-border text-left text-[11px] font-medium text-muted-foreground">
                    <th className="w-[104px] py-2 pr-2 font-medium">Module</th>
                    <th className="w-[155px] py-2 pr-2 font-medium">Entity</th>
                    <th className="w-[120px] py-2 pr-2 font-medium">Security Score</th>
                    <th className="w-[96px] py-2 pr-2 font-medium">Severity</th>
                    <th className="py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {workloads.map((w) => {
                    const ModIcon = w.module === "Process" ? Cpu : w.module === "Vault" ? Lock : w.module === "Secret" ? FileKey2 : Activity;
                    return (
                      <tr key={w.id} onClick={w.go} className="cursor-pointer transition-colors hover:bg-fg/[0.03]">
                        <td className="py-2.5 pr-2 whitespace-nowrap">
                          <span className="inline-flex items-center gap-2">
                            <span className="grid size-6 place-items-center rounded-md border border-border bg-fg/[0.04] text-muted-foreground">
                              <ModIcon className="size-3.5" aria-hidden />
                            </span>
                            <span className="text-muted-foreground">{w.module}</span>
                          </span>
                        </td>
                        <td className="truncate py-2.5 pr-2 font-mono text-[11.5px] font-medium" title={w.entity}>{w.entity}</td>
                        <td className="py-2.5 pr-2 whitespace-nowrap">
                          <SegScoreMeter score={w.score} />
                        </td>
                        <td className="py-2.5 pr-2 whitespace-nowrap">
                          <SevBadge severity={w.severity} />
                        </td>
                        <td className="truncate py-2.5 text-[11.5px] text-muted-foreground" title={w.statusText}>{w.statusText}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        {/* Bottom-Right: Network Activity Tactical Topology */}
        <Panel
          className="col-span-12 xl:col-span-5"
          title="Network Activity"
          actions={
            <div className="flex items-center gap-1 rounded-lg border border-border bg-fg/[0.03] p-0.5 text-[10.5px] font-semibold">
              {(["ALL", "SUSPICIOUS", "DNS"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => {
                    setMapFilter(f);
                    setSelectedNode(0);
                  }}
                  className={cx(
                    "cursor-pointer rounded px-2 py-0.5 transition-colors",
                    mapFilter === f ? "bg-fg/[0.1] text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {f}
                </button>
              ))}
            </div>
          }
        >
          <div className="relative h-[222px] overflow-hidden rounded-xl border border-border bg-fg/[0.02]">
            <svg viewBox="0 0 520 222" className="size-full" role="img" aria-label="Outbound network connections map">
              <g stroke="currentColor" strokeOpacity="0.07" strokeWidth="1" fill="none">
                <path d="M 0 56 L 520 116" />
                <path d="M 0 140 L 520 82" />
                <path d="M 70 0 L 210 222" />
                <path d="M 215 0 L 385 222" />
                <path d="M 390 0 L 295 222" />
              </g>
              <text x="18" y="24" fill="currentColor" opacity="0.35" fontSize="9.5" fontFamily="var(--font-mono)">
                {status.dns_live ? "ETW LIVE DNS TELEMETRY" : "OUTBOUND SOCKET MAP"}
              </text>

              {mapNodes.map((n, i) => {
                const c = n.tone === "red" ? "var(--sev-critical)" : n.tone === "amber" ? "var(--sev-medium)" : "var(--info)";
                const isSel = activeNode?.conn === n.conn;
                return (
                  <g key={`${n.conn.pid}-${n.conn.remote_ip}-${i}`} onClick={() => setSelectedNode(i)} className="cursor-pointer">
                    <path d={`M 160 120 Q ${(160 + n.x) / 2} ${Math.min(120, n.y) - 24} ${n.x} ${n.y}`} fill="none" stroke={c} strokeOpacity={isSel ? 0.7 : 0.3} strokeDasharray="4 4" />
                    <circle cx={n.x} cy={n.y} r={isSel ? 28 : 22} fill={c} fillOpacity="0.14" stroke={c} strokeOpacity="0.45" />
                    <circle cx={n.x} cy={n.y} r="10" fill={c} />
                  </g>
                );
              })}

              <g>
                <circle cx="160" cy="120" r="18" fill="var(--primary)" fillOpacity="0.16" stroke="var(--primary)" strokeWidth="1.5" />
                <text x="160" y="123" textAnchor="middle" fill="var(--foreground)" fontSize="9" fontWeight="700" fontFamily="var(--font-mono)">
                  PC
                </text>
              </g>
            </svg>

            {activeNode ? (
              <button
                type="button"
                onClick={() => setPage("network")}
                className="absolute bottom-3 left-3 flex max-w-[330px] cursor-pointer items-center gap-2 rounded-lg border border-border-strong bg-popover/95 px-3 py-2 text-left text-[11.5px] shadow-[var(--elev-2)] backdrop-blur-md transition-colors hover:border-primary/40"
              >
                {activeNode.tone === "red" ? (
                  <ShieldAlert className="size-3.5 shrink-0 text-sev-critical" aria-hidden />
                ) : (
                  <KeyRound className="size-3.5 shrink-0 text-info" aria-hidden />
                )}
                <span className="truncate font-mono">
                  {activeNode.conn.process}: {activeNode.conn.domain ?? activeNode.conn.remote_ip}:{activeNode.conn.remote_port}
                </span>
              </button>
            ) : null}

            <button
              type="button"
              aria-label="Open full Network monitor"
              title="Open full Network monitor"
              onClick={() => setPage("network")}
              className="absolute right-2.5 bottom-2.5 grid size-7 cursor-pointer place-items-center rounded-md border border-border bg-popover/90 text-muted-foreground hover:text-foreground"
            >
              <Maximize2 className="size-3.5" aria-hidden />
            </button>
            <p className="sr-only">
              {mapNodes.length === 0
                ? "No active outbound network endpoints in this view."
                : `${mapNodes.length} active outbound endpoints: ${mapNodes.map((n) => `${n.conn.process} to ${n.conn.domain ?? n.conn.remote_ip}:${n.conn.remote_port}`).join(", ")}`}
            </p>
          </div>
        </Panel>
      </div>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="grid grid-cols-12 gap-4" aria-busy="true" aria-label="Loading">
      <div className="skeleton col-span-12 h-[420px] xl:col-span-5" />
      <div className="skeleton col-span-12 h-[420px] xl:col-span-7" />
      <div className="skeleton col-span-12 h-[270px] xl:col-span-7" />
      <div className="skeleton col-span-12 h-[270px] xl:col-span-5" />
    </div>
  );
}
