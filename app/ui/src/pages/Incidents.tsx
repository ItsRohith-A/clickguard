import {
  AppWindow,
  CheckCircle2,
  ClipboardList,
  Clock3,
  Cpu,
  Crosshair,
  Download,
  ExternalLink,
  FolderOpen,
  Globe2,
  KeyRound,
  Layers,
  ListChecks,
  type LucideIcon,
  Pencil,
  RotateCcw,
  Search,
  Settings2,
  ShieldCheck,
  Siren,
  Workflow,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { Button, IconChip, Panel, SegScoreMeter, Segmented, SevBadge, Spinner } from "../components/ui";
import { cx, fmtAgo, fmtNum, fmtTime } from "../lib/format";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type { Incident, IncidentAsset, IncidentStatus, IncidentSummary, PathNode, Severity } from "../lib/types";

type Tab = IncidentStatus;

/** Re-render every second while something is ticking. */
function useNow(active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [active]);
  return now;
}

/** Elapsed time: `04:12`, `1:05:44`, then `1d 3h` once it passes a day. */
function fmtElapsed(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const p = (n: number) => String(n).padStart(2, "0");
  if (d) return `${d}d ${h}h`;
  return h ? `${h}:${p(m)}:${p(sec)}` : `${p(m)}:${p(sec)}`;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

const SEV_TINT: Record<Severity, string> = {
  Critical: "var(--sev-critical)",
  High: "var(--sev-high)",
  Medium: "var(--sev-medium)",
  Low: "var(--sev-low)",
};

const SOURCE_LABEL: Record<string, string> = {
  clipboard: "Clipboard",
  process: "Process",
  network: "Network",
  tripwire: "Tripwire",
  secrets: "Secrets",
  tamper: "Tamper",
  persistence: "Autostart",
  guard: "Guard",
  incident: "Response",
  clean: "Response",
};

/** Severity badge while open; a neutral status word once handled. Always a word, never colour alone. */
function StatusBadge({ i }: { i: Incident }) {
  if (i.status === "open") return <SevBadge severity={i.severity} />;
  return (
    <span className="inline-flex items-center gap-1 rounded-md bg-ok/10 px-1.5 py-0.5 text-[11px] font-semibold text-ok ring-1 ring-ok/25 ring-inset">
      <ShieldCheck className="size-3" aria-hidden />
      {i.status === "contained" ? "Contained" : "Resolved"}
    </span>
  );
}

// ------------------------------------------------------------------ queue

const THREAT = {
  critical: { word: "Critical", cls: "text-sev-critical" },
  elevated: { word: "Elevated", cls: "text-sev-high" },
  calm: { word: "Calm", cls: "text-ok" },
} as const;

function QueueSummary({ s }: { s: IncidentSummary }) {
  const total = Math.max(1, s.alerts_today);
  const seg = [
    { n: s.noise_today, label: "Closed as noise", cls: "bg-fg/25" },
    { n: Math.max(0, s.grouped_today - s.needs_you), label: `Grouped into ${plural(s.incidents_today, "incident")}`, cls: "bg-info" },
    { n: s.needs_you, label: "Waiting for you", cls: "bg-sev-critical" },
  ];
  const threat = THREAT[s.threat_level];
  return (
    <div className="border-b border-border px-5 pb-4">
      <div className="grid grid-cols-3 gap-2 text-center">
        <div>
          <div className="tabular text-[16px] font-bold">{fmtNum(s.alerts_today)}</div>
          <div className="text-[11px] text-muted-foreground">Alerts today</div>
        </div>
        <div>
          <div className={cx("tabular text-[16px] font-bold", s.needs_you ? "text-sev-critical" : "text-ok")}>{s.needs_you}</div>
          <div className="text-[11px] text-muted-foreground">Need you</div>
        </div>
        <div>
          <div className={cx("text-[16px] font-bold", threat.cls)}>{threat.word}</div>
          <div className="text-[11px] text-muted-foreground">Threat level</div>
        </div>
      </div>
      <div className="mt-3.5 flex h-1.5 gap-0.5 overflow-hidden rounded-full bg-fg/[0.06]" aria-hidden>
        {seg.map((x) => (x.n ? <span key={x.label} className={cx("h-full min-w-1 rounded-full", x.cls)} style={{ flexGrow: x.n / total }} /> : null))}
      </div>
      <ul className="mt-2.5 space-y-1">
        {seg.map((x) => (
          <li key={x.label} className="flex items-center gap-2 text-[11.5px]">
            <span className={cx("size-1.5 rounded-full", x.cls)} aria-hidden />
            <span className="flex-1 text-muted-foreground">{x.label}</span>
            <span className="tabular font-mono font-semibold">{fmtNum(x.n)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function QueueRow({ i, active, onSelect }: { i: Incident; active: boolean; onSelect: () => void }) {
  const now = useNow(i.status === "open");
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={active ? "true" : undefined}
      className={cx(
        "relative w-full cursor-pointer border-b border-border/60 px-5 py-3 text-left transition-colors duration-150",
        active ? "bg-fg/[0.06]" : "hover:bg-fg/[0.03]",
      )}
    >
      {active ? <span className="absolute inset-y-2 left-0 w-0.5 rounded-full bg-foreground/70" aria-hidden /> : null}
      <div className="flex items-center gap-2">
        <StatusBadge i={i} />
        <span className="font-mono text-[11px] text-muted-foreground">{i.id}</span>
        <span className="tabular ml-auto font-mono text-[11px] text-muted-foreground" title={`First alert ${fmtTime(i.first)}`}>
          {i.status === "open" ? fmtElapsed(now - new Date(i.first).getTime()) : fmtAgo(i.last)}
        </span>
      </div>
      <div className="mt-1.5 line-clamp-2 text-[12.5px] leading-snug font-semibold">{i.title}</div>
      <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
        {plural(i.alerts.length, "alert")} · {i.sources.map((s) => SOURCE_LABEL[s] ?? s).join(", ")}
        {i.auto_contained ? " · auto-contained" : ""}
      </div>
    </button>
  );
}

function Queue({ list, summary, tab, setTab }: { list: Incident[]; summary: IncidentSummary; tab: Tab; setTab: (t: Tab) => void }) {
  const selected = useApp((s) => s.selectedIncident);
  const select = useApp((s) => s.selectIncident);
  const counts = { open: 0, contained: 0, resolved: 0 } as Record<Tab, number>;
  for (const i of list) counts[i.status]++;
  const shown = list.filter((i) => i.status === tab);
  return (
    <Panel title="Incident queue" className="min-h-0 flex-1" bodyClassName="flex min-h-0 flex-col px-0! pb-0!">
      <QueueSummary s={summary} />
      <div className="px-5 py-3">
        <Segmented
          label="Incident status"
          value={tab}
          onChange={setTab}
          options={[
            { value: "open", label: "Open", count: counts.open },
            { value: "contained", label: "Contained", count: counts.contained },
            { value: "resolved", label: "Resolved", count: counts.resolved },
          ]}
        />
      </div>
      <div
        role="listbox"
        aria-label="Incidents"
        className="min-h-0 flex-1 overflow-y-auto border-t border-border"
        onKeyDown={(e) => {
          if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
          if (!shown.length) return;
          e.preventDefault();
          const curIdx = shown.findIndex((i) => i.id === selected);
          const nextIdx =
            e.key === "ArrowDown"
              ? Math.min(shown.length - 1, curIdx < 0 ? 0 : curIdx + 1)
              : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
          const next = shown[nextIdx];
          if (next) {
            select(next.id);
            const btns = e.currentTarget.querySelectorAll<HTMLButtonElement>("button");
            btns[nextIdx]?.focus();
          }
        }}
      >
        {shown.map((i) => (
          <QueueRow key={i.id} i={i} active={i.id === selected} onSelect={() => select(i.id)} />
        ))}
        {shown.length === 0 ? <p className="px-5 py-8 text-center text-[12px] text-muted-foreground">Nothing here.</p> : null}
      </div>
    </Panel>
  );
}

// ------------------------------------------------------------------ detail

function Stepper({ i }: { i: Incident }) {
  const steps = [
    { label: "Detected", done: true },
    { label: "Triaged", done: true },
    { label: "Contained", done: i.status !== "open" },
    { label: "Resolved", done: i.status === "resolved" },
  ];
  const current = steps.findIndex((s) => !s.done);
  return (
    <ol className="flex items-center gap-1.5" aria-label="Incident lifecycle">
      {steps.map((s, n) => (
        <li key={s.label} className="flex items-center gap-1.5">
          {n > 0 ? <span className={cx("h-px w-4", s.done ? "bg-ok/60" : "bg-border-strong")} aria-hidden /> : null}
          <span
            className={cx(
              "inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium",
              s.done ? "text-ok" : n === current ? "bg-fg/[0.08] text-foreground" : "text-muted-foreground",
            )}
            aria-current={n === current ? "step" : undefined}
          >
            {s.done ? <CheckCircle2 className="size-3" aria-hidden /> : n === current ? <span className="live-dot size-1.5 text-sev-critical" aria-hidden /> : null}
            {s.label}
          </span>
        </li>
      ))}
    </ol>
  );
}

/** Inline stat in the System Health style: icon + number, caption underneath. */
function Stat({ icon: Icon, value, label, sub, tone }: { icon: LucideIcon; value: string; label: string; sub?: string; tone?: string }) {
  return (
    <div className="min-w-0 px-4 first:pl-0">
      <div className="flex items-center gap-1.5">
        <Icon className={cx("size-3.5", tone ?? "text-muted-foreground")} aria-hidden />
        <span className={cx("tabular font-mono text-[18px] leading-none font-bold", tone)}>{value}</span>
      </div>
      <div className="mt-1 text-[11px] text-muted-foreground">{label}</div>
      {sub ? <div className="truncate text-[11px] text-muted-foreground/80" title={sub}>{sub}</div> : null}
    </div>
  );
}

function Header({ i, onContain, containing }: { i: Incident; onContain: () => void; containing: boolean }) {
  const running = i.status === "open";
  const now = useNow(running);
  const setStatus = useSetStatus();
  const start = new Date(i.first).getTime();
  const end = i.contained_at ? new Date(i.contained_at).getTime() : now;
  const canContain = running && i.recommendation?.action === "contain";
  const pathAssets = i.nodes.filter((n) => n.kind !== "remote").length;
  const compromised = i.assets.filter((a) => a.state === "compromised").length;
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const [exporting, setExporting] = useState(false);
  const [exportedPath, setExportedPath] = useState<string | null>(null);

  useEffect(() => {
    setExportedPath(null);
  }, [i.id]);

  const exportReport = async (format: "md" | "json") => {
    setExporting(true);
    try {
      const res = await api.incidentExport(i.id, format);
      setExportedPath(res.path);
      toast({ kind: "ok", title: `Exported ${i.id} report (${format.toUpperCase()})`, body: res.path });
    } catch (err) {
      fail("Could not export incident report", err);
    } finally {
      setExporting(false);
    }
  };

  return (
    <section className="glass col-span-12 flex flex-col gap-4 p-5">
      <div className="flex flex-wrap items-center gap-2.5">
        <StatusBadge i={i} />
        <span className="font-mono text-[11.5px] text-muted-foreground">{i.id}</span>
        <span className="ml-auto">
          <Stepper i={i} />
        </span>
      </div>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 flex-1">
          <h1 className="text-[20px] leading-tight font-bold tracking-tight text-balance">{i.title}</h1>
          <p className="mt-1 max-w-3xl text-[12.5px] text-muted-foreground">{i.summary}</p>
          <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-muted-foreground">
            <span>
              Opened <span className="font-mono text-foreground">{fmtTime(i.first)}</span>
            </span>
            {i.techniques.length ? (
              <>
                <span aria-hidden>·</span>
                <span className="flex flex-wrap items-center gap-1">
                  MITRE
                  {i.techniques.map((t) => (
                    <span key={t.id} title={t.name} className="rounded border border-border bg-fg/[0.04] px-1 font-mono text-[10.5px] text-foreground">
                      {t.id}
                    </span>
                  ))}
                </span>
              </>
            ) : null}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap gap-2">
          {canContain ? (
            <Button variant="danger" icon={Crosshair} busy={containing} onClick={onContain}>
              Contain
            </Button>
          ) : null}
          {i.status === "resolved" ? (
            <Button icon={RotateCcw} onClick={() => void setStatus(i, "open")}>
              Reopen
            </Button>
          ) : (
            <Button variant={i.status === "contained" ? "primary" : "subtle"} icon={CheckCircle2} onClick={() => void setStatus(i, "resolved")}>
              Mark resolved
            </Button>
          )}
          <Button variant="outline" icon={Download} busy={exporting} onClick={() => void exportReport("md")}>
            Export
          </Button>
          <Button variant="outline" busy={exporting} onClick={() => void exportReport("json")}>
            JSON
          </Button>
          {exportedPath ? (
            <Button size="sm" variant="ghost" icon={FolderOpen} onClick={() => api.revealPath(exportedPath).catch(() => {})}>
              Show in folder
            </Button>
          ) : null}
        </div>
      </div>
      <div className="grid grid-cols-2 divide-x divide-border border-t border-border pt-4 lg:grid-cols-4">
        <Stat icon={Siren} value={String(i.alerts.length)} label="Alerts grouped" sub={i.sources.map((s) => SOURCE_LABEL[s] ?? s).join(" · ")} />
        <Stat icon={Cpu} value={String(pathAssets)} label="Assets in path" sub={`${compromised} compromised`} tone={compromised ? "text-sev-critical" : undefined} />
        <Stat icon={Layers} value={String(i.techniques.length)} label="Techniques" sub={i.techniques[0]?.name} />
        <Stat
          icon={Clock3}
          value={fmtElapsed(end - start)}
          label={running ? "Open for" : "Time to contain"}
          sub={i.contained_at ? `Contained ${fmtTime(i.contained_at)}` : "since first alert"}
          tone={running ? "text-sev-critical" : "text-ok"}
        />
      </div>
    </section>
  );
}

const NODE_ICON: Record<PathNode["kind"], LucideIcon> = {
  remote: Globe2,
  process: Cpu,
  parent: AppWindow,
  target: KeyRound,
  clipboard: ClipboardList,
  setting: Settings2,
};

/**
 * Attack path as a map (like the Dashboard network map): columns left to right
 * (entry → program → servers and touched data). Edges are SVG in a 0–1000 × 0–H space;
 * nodes are HTML placed at the same percentages.
 */
function AttackPath({ i }: { i: Incident }) {
  const colOf = (n: PathNode) => (n.col >= 3 ? 2 : n.col);
  const cols = [...new Set(i.nodes.map(colOf))].sort((a, b) => a - b);
  const tallest = Math.max(1, ...cols.map((c) => i.nodes.filter((n) => colOf(n) === c).length));
  const H = Math.max(260, tallest * 96 + 40);
  const pos = new Map<string, { x: number; y: number }>();
  cols.forEach((c, ci) => {
    const inCol = i.nodes.filter((n) => colOf(n) === c);
    // Keep the outer columns far enough in that 144 px labels never run off the edge.
    const x = cols.length === 1 ? 500 : 140 + (ci * 660) / (cols.length - 1);
    inCol.forEach((n, ni) => pos.set(n.id, { x, y: ((ni + 1) * H) / (inCol.length + 1) }));
  });
  const contained = i.status !== "open";

  if (i.nodes.length === 0) {
    return <p className="py-10 text-center text-[12px] text-muted-foreground">No program or server is tied to this incident, so there is no path to draw.</p>;
  }

  return (
    <div className="relative w-full overflow-hidden rounded-xl border border-border bg-fg/[0.02]" style={{ height: H }}>
      {/* Faint map lines, as on the Dashboard network map. */}
      <svg viewBox={`0 0 1000 ${H}`} preserveAspectRatio="none" className="pointer-events-none absolute inset-0 size-full" aria-hidden>
        <g stroke="currentColor" strokeOpacity="0.06" fill="none" vectorEffect="non-scaling-stroke">
          <path d={`M0 ${H * 0.25} L1000 ${H * 0.55}`} />
          <path d={`M0 ${H * 0.7} L1000 ${H * 0.35}`} />
          <path d={`M180 0 L380 ${H}`} />
          <path d={`M640 0 L520 ${H}`} />
        </g>
      </svg>
      <svg viewBox={`0 0 1000 ${H}`} preserveAspectRatio="none" className="absolute inset-0 size-full" aria-hidden>
        {i.edges.map((e) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          const mx = (a.x + b.x) / 2;
          return (
            <path
              key={e.from + e.to}
              d={`M${a.x} ${a.y} C${mx} ${a.y}, ${mx} ${b.y}, ${b.x} ${b.y}`}
              fill="none"
              vectorEffect="non-scaling-stroke"
              stroke={contained ? "var(--muted-foreground)" : "var(--sev-critical)"}
              strokeOpacity={contained ? 0.35 : 0.6}
              strokeWidth={1.4}
              strokeDasharray="4 4"
              className={contained ? "" : "edge-flow"}
            />
          );
        })}
      </svg>
      {i.edges.map((e) => {
        const a = pos.get(e.from);
        const b = pos.get(e.to);
        if (!a || !b) return null;
        return (
          <span
            key={`l-${e.from}${e.to}`}
            className={cx(
              "absolute -translate-x-1/2 -translate-y-1/2 rounded-md border bg-popover px-1.5 py-0.5 font-mono text-[10px] whitespace-nowrap",
              contained ? "border-border text-muted-foreground line-through" : "border-sev-critical/30 text-sev-critical",
            )}
            style={{ left: `${(a.x + b.x) / 20}%`, top: `${((a.y + b.y) / 2 / H) * 100}%` }}
          >
            {e.label}
          </span>
        );
      })}
      {i.nodes.map((n) => {
        const p = pos.get(n.id)!;
        const Icon = NODE_ICON[n.kind];
        const tint = n.state === "attacker" ? "var(--sev-critical)" : n.state === "contained" ? "var(--ok)" : "var(--info)";
        return (
          <div
            key={n.id}
            className="absolute flex w-36 -translate-x-1/2 -translate-y-1/2 flex-col items-center text-center"
            style={{ left: `${p.x / 10}%`, top: `${(p.y / H) * 100}%` }}
          >
            <span
              className="grid size-10 place-items-center rounded-full"
              style={{
                color: tint,
                background: `color-mix(in oklab, ${tint} 14%, var(--card))`,
                boxShadow: `0 0 0 1px color-mix(in oklab, ${tint} 50%, transparent)`,
              }}
            >
              <Icon className="size-4" aria-hidden />
            </span>
            <span className="selectable mt-1.5 max-w-full truncate text-[11.5px] font-semibold" title={n.label}>
              {n.label}
            </span>
            <span className="max-w-full truncate font-mono text-[10px] text-muted-foreground">{n.sub}</span>
          </div>
        );
      })}
      <div className="absolute right-3 bottom-2.5 flex gap-3 rounded-md bg-popover/90 px-2 py-1 text-[10.5px] text-muted-foreground">
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-sev-critical" aria-hidden />Attacker</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-info" aria-hidden />Your data</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-ok" aria-hidden />Contained</span>
      </div>
      <p className="sr-only">
        Attack path from {i.nodes.map((n) => `${n.label} (${n.sub})`).join(", ")}. Links:{" "}
        {i.edges.map((e) => `${e.from} ${e.label} ${e.to}`).join("; ")}.
      </p>
    </div>
  );
}

function Response({ i, onContain, containing }: { i: Incident; onContain: () => void; containing: boolean }) {
  const setStatus = useSetStatus();
  const rec = i.recommendation;
  const steps = [...i.alerts, ...i.responses].sort((a, b) => (a.time < b.time ? -1 : 1));
  return (
    <Panel
      className="col-span-12 2xl:col-span-5"
      title="Automated triage"
      icon={Workflow}
      actions={<span className="tabular rounded-md border border-border bg-fg/[0.04] px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground">{i.confidence}% confidence</span>}
      bodyClassName="flex min-h-0 flex-col"
    >
      <p className="-mt-1 mb-3 text-[11.5px] text-muted-foreground">
        {i.status === "open" ? (rec?.action === "contain" ? "Waiting for your approval" : "Needs a look") : i.status === "contained" ? "Contained: confirm and resolve" : "Closed"}
      </p>
      <ol className="relative max-h-[300px] space-y-3 overflow-y-auto border-l border-border pl-4">
        {steps.map((a, n) => (
          <li key={n} className="relative">
            <span
              className="absolute top-1.5 -left-[20.5px] size-2 rounded-full ring-4 ring-card"
              style={{ background: a.kind === "response" || a.source === "incident" ? "var(--ok)" : SEV_TINT[a.severity] }}
              aria-hidden
            />
            <div className="flex items-center gap-2">
              <span className="tabular font-mono text-[10.5px] text-muted-foreground">{fmtTime(a.time)}</span>
              <span className="rounded border border-border px-1 text-[10px] text-muted-foreground">{SOURCE_LABEL[a.source] ?? a.source}</span>
              <span className="sr-only">{a.severity}</span>
            </div>
            <div className="selectable mt-0.5 text-[12px] leading-snug">{a.summary}</div>
            {a.action ? <div className="mt-0.5 font-mono text-[10.5px] text-ok">→ {a.action}</div> : null}
          </li>
        ))}
      </ol>

      {rec ? (
        <div className={cx("mt-4 rounded-xl border px-4 py-3", rec.action === "contain" ? "border-sev-critical/35 bg-sev-critical/[0.05]" : "border-border bg-fg/[0.025]")}>
          <div className={cx("text-[11px] font-semibold", rec.action === "contain" ? "text-sev-critical" : "text-muted-foreground")}>
            {rec.action === "contain" ? "Needs approval" : rec.action === "resolve" ? "Ready to close" : "Suggested next step"}
          </div>
          <div className="mt-0.5 text-[13px] font-semibold">{rec.title}</div>
          <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">{rec.detail}</p>
          {rec.steps.length ? (
            <ul className="mt-2 space-y-1">
              {rec.steps.map((s) => (
                <li key={s} className="flex gap-2 text-[12px]">
                  <span className="mt-1.5 size-1 shrink-0 rounded-full bg-fg/50" aria-hidden />
                  {s}
                </li>
              ))}
            </ul>
          ) : null}
          <div className="mt-3 flex flex-wrap gap-2">
            {rec.action === "contain" && i.status === "open" ? (
              <Button size="sm" variant="danger" icon={Crosshair} busy={containing} onClick={onContain}>
                Approve & contain
              </Button>
            ) : null}
            {rec.action === "review" ? (
              <Button size="sm" variant="primary" icon={Search} onClick={() => useApp.getState().setPage("scan")}>
                Open Scan & Clean
              </Button>
            ) : null}
            {rec.action === "resolve" && i.status !== "resolved" ? (
              <Button size="sm" variant="primary" icon={CheckCircle2} onClick={() => void setStatus(i, "resolved")}>
                Mark resolved
              </Button>
            ) : null}
          </div>
        </div>
      ) : null}
    </Panel>
  );
}

const ASSET_ICON: Record<IncidentAsset["kind"], LucideIcon> = {
  process: Cpu,
  credential: KeyRound,
  secret: KeyRound,
  setting: Settings2,
  endpoint: Globe2,
};
const ASSET_KIND: Record<IncidentAsset["kind"], string> = {
  process: "Process",
  credential: "Credential",
  secret: "Secret",
  setting: "Setting",
  endpoint: "Server",
};
const ASSET_STATE: Record<IncidentAsset["state"], { label: string; cls: string }> = {
  compromised: { label: "Compromised", cls: "text-sev-critical bg-sev-critical/12 ring-sev-critical/30" },
  targeted: { label: "Targeted", cls: "text-sev-high bg-sev-high/12 ring-sev-high/30" },
  contained: { label: "Contained", cls: "text-ok bg-ok/10 ring-ok/25" },
  safe: { label: "Safe", cls: "text-ok bg-ok/10 ring-ok/25" },
};

function Affected({ i, canContain, containing, onContain }: { i: Incident; canContain: boolean; containing: boolean; onContain: () => void }) {
  const investigate = useApp((s) => s.investigate);
  return (
    <Panel className="col-span-12" title="Affected" actions={<span className="text-[11.5px] text-muted-foreground">{plural(i.assets.length, "item")}</span>}>
      <table className="w-full table-fixed border-collapse text-[12px]">
        <thead>
          <tr className="border-b border-border text-left text-[11px] text-muted-foreground">
            <th className="w-[130px] py-2 pr-2 font-medium">Type</th>
            <th className="w-[22%] py-2 pr-2 font-medium">Entity</th>
            <th className="w-[130px] py-2 pr-2 font-medium">Risk</th>
            <th className="w-[118px] py-2 pr-2 font-medium">State</th>
            <th className="py-2 pr-2 font-medium">Notes</th>
            <th className="w-[190px] py-2 font-medium">
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {i.assets.map((a) => {
            const st = ASSET_STATE[a.state];
            return (
              <tr key={a.kind + a.name} className="align-middle">
                <td className="py-2.5 pr-2">
                  <span className="inline-flex items-center gap-2 text-muted-foreground">
                    <IconChip icon={ASSET_ICON[a.kind]} className="size-6" />
                    {ASSET_KIND[a.kind]}
                  </span>
                </td>
                <td className="py-2.5 pr-2">
                  <div className="selectable truncate font-mono text-[11.5px] font-medium" title={a.path ?? a.name}>{a.name}</div>
                  <div className="truncate font-mono text-[10.5px] text-muted-foreground" title={a.path ?? a.sub}>
                    {a.pid ? `PID ${a.pid} · ` : ""}
                    {a.sub}
                  </div>
                </td>
                <td className="py-2.5 pr-2">
                  {/* SegScoreMeter shows trust; risk is its inverse. */}
                  <SegScoreMeter score={100 - a.risk} />
                </td>
                <td className="py-2.5 pr-2">
                  <span className={cx("inline-flex rounded-md px-1.5 py-0.5 text-[11px] font-semibold ring-1 ring-inset", st.cls)}>{st.label}</span>
                </td>
                <td className="py-2.5 pr-2">
                  <div className="truncate text-[11.5px] text-muted-foreground" title={a.note}>{a.note}</div>
                  {a.tags.length ? <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground/80">{a.tags.join(" · ")}</div> : null}
                </td>
                <td className="py-2.5 text-right">
                  {a.kind === "process" ? (
                    <span className="inline-flex gap-1.5">
                      {canContain ? (
                        <Button size="sm" variant="danger" icon={Crosshair} busy={containing} onClick={onContain}>
                          Contain
                        </Button>
                      ) : null}
                      <Button size="sm" variant="subtle" icon={Search} onClick={() => investigate(a.name)}>
                        Investigate
                      </Button>
                    </span>
                  ) : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </Panel>
  );
}

function Rotation({ i }: { i: Incident }) {
  const keys = i.rotation_keys ?? [];
  const vaultProjects = useApp((s) => s.vaultProjects);
  const setPage = useApp((s) => s.setPage);
  const setEditVaultTarget = useApp((s) => s.setEditVaultTarget);
  const fail = useApp((s) => s.fail);
  if (!keys.length) return null;

  const findMatchingVaultId = () => {
    const hay = `${i.summary} ${i.assets.map((a) => `${a.name} ${a.path ?? ""}`).join(" ")}`.toLowerCase();
    const m = vaultProjects.find(
      (v) => hay.includes(v.name.toLowerCase()) || hay.includes(v.root.toLowerCase()),
    );
    return (m ?? vaultProjects[0])?.project_id ?? "";
  };

  return (
    <Panel
      className="col-span-12"
      title="Rotation checklist"
      icon={ListChecks}
      actions={<span className="text-[11.5px] text-muted-foreground">{keys.filter((r) => r.rotated).length} of {keys.length} rotated</span>}
    >
      <p className="-mt-1 mb-3 text-[11.5px] text-muted-foreground">Treat these keys as exposed and rotate them from a clean session, checking each off as you go.</p>
      <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        {keys.map((r) => (
          <li key={r.key} className="flex flex-col gap-2 rounded-lg border border-border bg-fg/[0.02] px-3 py-2.5 text-[12px]">
            <label className="flex cursor-pointer items-center gap-2.5">
              <input
                type="checkbox"
                className="size-4 accent-[var(--primary)]"
                checked={r.rotated}
                onChange={(e) => {
                  const next = e.target.checked;
                  void api
                    .incidentSetRotated(i.id, r.key, next)
                    .then(() => useApp.getState().refreshIncidents())
                    .catch((err) => fail("Could not update rotation checklist", err));
                }}
              />
              <span className={cx("min-w-0 flex-1 truncate font-mono font-medium", r.rotated && "text-muted-foreground line-through")}>{r.key}</span>
              {r.source ? (
                <span className="shrink-0 rounded border border-border bg-fg/[0.04] px-1.5 py-px font-mono text-[10px] text-muted-foreground">
                  {r.source}
                </span>
              ) : null}
            </label>
            {!r.rotated ? (
              <div className="flex flex-wrap items-center gap-1.5 pl-6">
                {r.console_url ? (
                  <Button
                    size="sm"
                    variant="outline"
                    icon={ExternalLink}
                    onClick={() => api.openExternalUrl(r.console_url!).catch((err) => fail("Could not open console", err))}
                  >
                    Rotate at {r.provider ?? "provider"}
                  </Button>
                ) : null}
                {vaultProjects.length > 0 ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={Pencil}
                    onClick={() => {
                      const pid = findMatchingVaultId();
                      if (pid) {
                        setEditVaultTarget({ projectId: pid, key: r.key });
                        setPage("secrets");
                      }
                    }}
                  >
                    Update value
                  </Button>
                ) : null}
              </div>
            ) : null}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function useSetStatus() {
  const refresh = useApp((s) => s.refreshIncidents);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  return async (i: Incident, status: IncidentStatus) => {
    try {
      await api.incidentSetStatus(i.id, status);
      toast({ kind: "ok", title: `${i.id} marked ${status}` });
      await refresh();
    } catch (e) {
      fail("Could not update the incident", e);
    }
  };
}

function useContain(i: Incident | undefined) {
  const [busy, setBusy] = useState(false);
  const confirm = useApp((s) => s.confirm);
  const refresh = useApp((s) => s.refreshIncidents);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const run = async () => {
    if (!i) return;
    const ok = await confirm({
      title: `Contain ${i.id}?`,
      body: (
        <ul className="list-disc space-y-1 pl-5">
          {(i.recommendation?.steps.length ? i.recommendation.steps : ["Stop the program and block it from the internet"]).map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ul>
      ),
      confirm: "Contain now",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      const steps = await api.incidentContain(i.id);
      const failed = steps.filter((s) => !s.ok);
      toast({
        kind: failed.length ? "warn" : "ok",
        title: failed.length ? `${i.id}: ${steps.length - failed.length} of ${steps.length} steps done` : `${i.id} contained`,
        body: failed.length ? failed.map((s) => `${s.name}: ${s.detail}`).join("\n") : steps.map((s) => s.name).join(" · "),
        admin: failed.some((s) => /access|denied|administrator/i.test(s.detail)),
      });
      await refresh();
    } catch (e) {
      fail("Containment failed", e);
    } finally {
      setBusy(false);
    }
  };
  return { busy, run };
}

function Detail({ i }: { i: Incident }) {
  const { busy, run } = useContain(i);
  const canContain = i.status === "open" && i.recommendation?.action === "contain";
  return (
    <div className="grid grid-cols-12 gap-4">
      <Header i={i} onContain={() => void run()} containing={busy} />
      <Panel
        className="col-span-12 2xl:col-span-7"
        title="Attack path"
        icon={Layers}
        actions={<span className="text-[11.5px] text-muted-foreground">{plural(i.nodes.length, "node")}</span>}
      >
        <AttackPath i={i} />
      </Panel>
      <Response i={i} onContain={() => void run()} containing={busy} />
      <Rotation i={i} />
      {i.assets.length ? <Affected i={i} canContain={canContain} containing={busy} onContain={() => void run()} /> : null}
    </div>
  );
}

function AllQuiet({ s }: { s: IncidentSummary }) {
  const since = s.last_critical ? fmtAgo(s.last_critical) : "never";
  return (
    <section className="glass flex h-full min-h-[420px] flex-col items-center justify-center p-8 text-center">
      <span className="grid size-12 place-items-center rounded-full border border-ok/40 bg-ok/10 text-ok">
        <ShieldCheck className="size-5" aria-hidden />
      </span>
      <h1 className="mt-4 text-[20px] font-bold tracking-tight">All quiet. Nothing needs you.</h1>
      <p className="mt-1 max-w-md text-[12.5px] text-muted-foreground">
        ClickGuard is watching the clipboard, processes, network and your password stores. Anything that needs a decision shows up here.
      </p>
      <div className="mt-6 grid grid-cols-3 divide-x divide-border border-t border-border pt-4">
        {[
          { v: fmtNum(s.alerts_today), l: "Alerts today" },
          { v: since, l: "Since last critical" },
          { v: `${s.auto_closed_pct}%`, l: "Handled without you" },
        ].map((x) => (
          <div key={x.l} className="px-6">
            <div className="tabular font-mono text-[18px] font-bold">{x.v}</div>
            <div className="mt-1 text-[11px] text-muted-foreground">{x.l}</div>
          </div>
        ))}
      </div>
    </section>
  );
}

export function Incidents() {
  const data = useApp((s) => s.incidents);
  const refresh = useApp((s) => s.refreshIncidents);
  const selectedId = useApp((s) => s.selectedIncident);
  const [tab, setTab] = useState<Tab>("open");

  useEffect(() => {
    void refresh();
    const id = window.setInterval(() => void refresh(), 10_000);
    return () => window.clearInterval(id);
  }, [refresh]);

  const list = useMemo(() => data?.incidents ?? [], [data]);
  const selected = list.find((i) => i.id === selectedId) ?? list[0];

  // Follow the selection into its tab (after containing, after a bell click).
  useEffect(() => {
    if (selected) setTab(selected.status);
  }, [selected?.id, selected?.status]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!data) {
    return (
      <div className="grid h-full place-items-center">
        <Spinner className="size-6 text-primary" />
      </div>
    );
  }

  const quiet = list.every((i) => i.status !== "open");

  return (
    <div className="grid h-full min-h-0 grid-cols-[300px_minmax(0,1fr)] gap-4 min-[1500px]:grid-cols-[340px_minmax(0,1fr)]">
      <aside className="flex min-h-0 flex-col" aria-label="Incident queue">
        <Queue list={list} summary={data.summary} tab={tab} setTab={setTab} />
      </aside>
      <section className="min-h-0 overflow-y-auto pr-1 pb-2" aria-label="Incident">
        {!selected || (quiet && tab === "open" && selected.status !== "open") ? <AllQuiet s={data.summary} /> : <Detail i={selected} />}
      </section>
    </div>
  );
}
