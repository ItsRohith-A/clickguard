import {
  AppWindow,
  CheckCircle2,
  ClipboardList,
  Clock3,
  Cpu,
  Crosshair,
  Globe2,
  KeyRound,
  Layers,
  type LucideIcon,
  RotateCcw,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Sparkles,
  Workflow,
} from "lucide-react";
import { type CSSProperties, type ReactNode, useEffect, useMemo, useState } from "react";

import { Button, Panel, Spinner } from "../components/ui";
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

function fmtClock(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const p = (n: number) => String(n).padStart(2, "0");
  return h ? `${h}:${p(m)}:${p(sec)}` : `${p(m)}:${p(sec)}`;
}

const SEV_TINT: Record<Severity, string> = {
  Critical: "var(--sev-critical)",
  High: "var(--sev-high)",
  Medium: "var(--sev-medium)",
  Low: "var(--sev-low)",
};

function statusTint(i: Incident): string {
  return i.status === "open" ? SEV_TINT[i.severity] : "var(--ok)";
}

/** Severity chip in the SOC style: mono uppercase word, never colour alone. */
function Chip({ incident }: { incident: Incident }) {
  const tint = statusTint(incident);
  const word = incident.status === "open" ? incident.severity : incident.status === "contained" ? "Contained" : "Resolved";
  return (
    <span
      className="tag inline-flex items-center gap-1.5 rounded-md px-1.5 py-0.5 ring-1 ring-inset"
      style={{ color: tint, background: `color-mix(in oklab, ${tint} 12%, transparent)`, boxShadow: `inset 0 0 0 1px color-mix(in oklab, ${tint} 30%, transparent)` }}
    >
      {incident.status === "open" ? <ShieldAlert className="size-3" aria-hidden /> : <ShieldCheck className="size-3" aria-hidden />}
      {word}
    </span>
  );
}

// ------------------------------------------------------------------ queue

function AlertsToday({ s }: { s: IncidentSummary }) {
  const total = Math.max(1, s.alerts_today);
  const seg = [
    { n: s.noise_today, label: "Closed as noise", cls: "bg-fg/25" },
    { n: Math.max(0, s.grouped_today - s.needs_you), label: `Grouped into ${s.incidents_today} incident${s.incidents_today === 1 ? "" : "s"}`, cls: "bg-primary" },
    { n: s.needs_you, label: "Waiting for you", cls: "bg-sev-critical" },
  ];
  return (
    <div className="glass p-4">
      <div className="eyebrow">Alerts today</div>
      <div className="mt-1.5 flex items-baseline gap-2">
        <span className="tabular text-[28px] leading-none font-extrabold tracking-tight">{fmtNum(s.alerts_today)}</span>
        <span className="text-[12.5px] text-muted-foreground">
          in, <span className={s.needs_you ? "font-semibold text-sev-critical" : "font-semibold text-ok"}>{s.needs_you} need{s.needs_you === 1 ? "s" : ""} you</span>
        </span>
      </div>
      <div className="mt-3 flex h-1.5 gap-0.5 overflow-hidden rounded-full bg-fg/[0.06]" aria-hidden>
        {seg.map((x) => (x.n ? <span key={x.label} className={cx("h-full min-w-1 rounded-full", x.cls)} style={{ flexGrow: x.n / total }} /> : null))}
      </div>
      <ul className="mt-3 space-y-1.5">
        {seg.map((x) => (
          <li key={x.label} className="flex items-center gap-2 text-[12px]">
            <span className={cx("size-2 rounded-full", x.cls)} aria-hidden />
            <span className="flex-1 text-muted-foreground">{x.label}</span>
            <span className="tabular font-mono font-semibold">{fmtNum(x.n)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function QueueCard({ i, active, onSelect }: { i: Incident; active: boolean; onSelect: () => void }) {
  const tint = statusTint(i);
  const now = useNow(i.status === "open");
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={active ? "true" : undefined}
      className={cx(
        "glass relative w-full cursor-pointer p-3.5 text-left transition-[border-color,background-color] duration-150",
        active ? "" : "hover:bg-fg/[0.03]",
      )}
      style={active ? { borderColor: `color-mix(in oklab, ${tint} 55%, transparent)`, boxShadow: `0 0 0 1px color-mix(in oklab, ${tint} 35%, transparent), 0 0 24px -6px color-mix(in oklab, ${tint} 40%, transparent)` } : undefined}
    >
      <div className="flex items-center gap-2">
        <Chip incident={i} />
        <span className="font-mono text-[11px] text-muted-foreground">{i.id}</span>
        <span className="tabular ml-auto font-mono text-[11px] text-muted-foreground">
          {i.status === "open" ? fmtClock(now - new Date(i.first).getTime()) : fmtAgo(i.last)}
        </span>
      </div>
      <div className="mt-2 line-clamp-2 text-[13.5px] leading-snug font-semibold">{i.title}</div>
      <div className="mt-1 truncate text-[11.5px] text-muted-foreground">
        {i.alerts.length} alert{i.alerts.length === 1 ? "" : "s"} · {i.sources.join(", ")}
        {i.auto_contained ? " · auto-contained" : ""}
      </div>
    </button>
  );
}

function Queue({ list, tab, setTab }: { list: Incident[]; tab: Tab; setTab: (t: Tab) => void }) {
  const selected = useApp((s) => s.selectedIncident);
  const select = useApp((s) => s.selectIncident);
  const counts = { open: 0, contained: 0, resolved: 0 } as Record<Tab, number>;
  for (const i of list) counts[i.status]++;
  const shown = list.filter((i) => i.status === tab);
  const TABS: Array<{ id: Tab; label: string }> = [
    { id: "open", label: "Open" },
    { id: "contained", label: "Contained" },
    { id: "resolved", label: "Resolved" },
  ];
  return (
    <div className="flex min-h-0 flex-col gap-3">
      <div role="tablist" aria-label="Incident queue" className="flex gap-1 border-b border-border">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={cx(
              "-mb-px flex cursor-pointer items-center gap-1.5 border-b-2 px-2.5 pb-2 text-[12.5px] font-semibold transition-colors",
              tab === t.id ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            {t.label}
            <span className={cx("tabular rounded-md px-1.5 font-mono text-[10.5px]", tab === t.id ? "bg-primary/15 text-primary" : "bg-fg/[0.06]")}>{counts[t.id]}</span>
          </button>
        ))}
      </div>
      <div className="-mr-2 min-h-0 flex-1 space-y-2.5 overflow-y-auto pr-2 pb-2">
        {shown.map((i) => (
          <QueueCard key={i.id} i={i} active={i.id === selected} onSelect={() => select(i.id)} />
        ))}
        {shown.length === 0 ? <p className="px-1 py-6 text-center text-[12.5px] text-muted-foreground">Nothing here.</p> : null}
      </div>
    </div>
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
    <ol className="flex items-center gap-2" aria-label="Incident lifecycle">
      {steps.map((s, n) => (
        <li key={s.label} className="flex items-center gap-2">
          {n > 0 ? <span className={cx("h-px w-6", s.done ? "bg-ok/60" : "bg-border-strong")} aria-hidden /> : null}
          <span
            className={cx(
              "flex items-center gap-1.5 text-[12px] font-medium",
              s.done ? "text-ok" : n === current ? "text-foreground" : "text-muted-foreground",
            )}
            aria-current={n === current ? "step" : undefined}
          >
            <span
              className={cx(
                "grid size-4 place-items-center rounded-full ring-1",
                s.done ? "bg-ok/15 ring-ok/50" : n === current ? "ring-sev-critical/70" : "ring-border-strong",
              )}
              aria-hidden
            >
              {s.done ? <CheckCircle2 className="size-3" /> : n === current ? <span className="live-dot size-1.5 text-sev-critical" /> : null}
            </span>
            {s.label}
          </span>
        </li>
      ))}
    </ol>
  );
}

function Kpi({ label, value, sub, tone, children }: { label: string; value: string; sub?: string; tone?: "danger" | "ok"; children?: ReactNode }) {
  return (
    <div className="glass relative overflow-hidden p-4">
      <div className="eyebrow">{label}</div>
      <div className={cx("tabular mt-1.5 font-mono text-[26px] leading-none font-bold tracking-tight", tone === "danger" ? "text-sev-critical" : tone === "ok" ? "text-ok" : "")}>{value}</div>
      {sub ? <div className="mt-1.5 text-[11.5px] text-muted-foreground">{sub}</div> : null}
      {children}
    </div>
  );
}

/** Heartbeat squiggle under a running timer. */
function Squiggle({ tone, running }: { tone: string; running: boolean }) {
  return (
    <svg viewBox="0 0 120 24" className="absolute top-[52px] right-3 h-5 w-20" aria-hidden>
      <path
        d="M0 12 H30 L36 4 L44 20 L50 8 L56 14 H72 L78 6 L84 18 L90 12 H120"
        fill="none"
        stroke={tone}
        strokeWidth="1.6"
        strokeLinejoin="round"
        className={running ? "edge-flow" : ""}
        opacity={0.8}
      />
    </svg>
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
 * Attack path: columns left to right (entry → program → servers → what it touched).
 * Edges are SVG in a 0–1000 × 0–H space; nodes are HTML placed at the same percentages.
 */
function AttackPath({ i }: { i: Incident }) {
  // Servers and touched data share the right column (servers on top) so every edge gets its own lane.
  const colOf = (n: PathNode) => (n.col >= 3 ? 2 : n.col);
  const cols = [...new Set(i.nodes.map(colOf))].sort((a, b) => a - b);
  const tallest = Math.max(...cols.map((c) => i.nodes.filter((n) => colOf(n) === c).length));
  const H = Math.max(280, tallest * 104 + 40);
  const pos = new Map<string, { x: number; y: number }>();
  cols.forEach((c, ci) => {
    const inCol = i.nodes.filter((n) => colOf(n) === c);
    const x = cols.length === 1 ? 500 : 120 + (ci * 760) / (cols.length - 1);
    inCol.forEach((n, ni) => pos.set(n.id, { x, y: ((ni + 1) * H) / (inCol.length + 1) }));
  });
  const contained = i.status !== "open";

  if (i.nodes.length === 0) {
    return <p className="py-10 text-center text-[12.5px] text-muted-foreground">No program or server is tied to this incident, so there is no path to draw.</p>;
  }

  return (
    <div className="relative w-full overflow-hidden rounded-xl" style={{ height: H }}>
      {/* Concentric rings behind the graph, centred on the attacking program. */}
      <div className="pointer-events-none absolute inset-0" aria-hidden>
        {[160, 280, 400, 520].map((r) => (
          <span
            key={r}
            className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 rounded-full border border-fg/[0.05]"
            style={{ width: r * 1.6, height: r }}
          />
        ))}
      </div>
      <svg viewBox={`0 0 1000 ${H}`} preserveAspectRatio="none" className="absolute inset-0 size-full" aria-hidden>
        {i.edges.map((e) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          const mx = (a.x + b.x) / 2;
          const d = `M${a.x} ${a.y} C${mx} ${a.y}, ${mx} ${b.y}, ${b.x} ${b.y}`;
          return (
            <path
              key={e.from + e.to}
              d={d}
              fill="none"
              vectorEffect="non-scaling-stroke"
              stroke={contained ? "var(--muted-foreground)" : "var(--sev-critical)"}
              strokeOpacity={contained ? 0.35 : 0.75}
              strokeWidth={1.6}
              className={contained ? "" : "edge-flow"}
              strokeDasharray={contained ? "3 5" : undefined}
            />
          );
        })}
      </svg>
      {/* Edge labels (and a cross when contained). */}
      {i.edges.map((e) => {
        const a = pos.get(e.from);
        const b = pos.get(e.to);
        if (!a || !b) return null;
        return (
          <span
            key={`l-${e.from}${e.to}`}
            className={cx(
              "absolute -translate-x-1/2 -translate-y-1/2 rounded-md border px-1.5 py-0.5 font-mono text-[10px] whitespace-nowrap",
              contained ? "border-border bg-card text-muted-foreground line-through" : "border-sev-critical/30 bg-card text-sev-critical",
            )}
            style={{ left: `${(a.x * 0.42 + b.x * 0.58) / 10}%`, top: `${((a.y * 0.3 + b.y * 0.7) / H) * 100}%` }}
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
              className="grid size-11 place-items-center rounded-full bg-card"
              style={{ color: tint, boxShadow: `0 0 0 1.5px color-mix(in oklab, ${tint} 70%, transparent), 0 0 22px -2px color-mix(in oklab, ${tint} 45%, transparent)` } as CSSProperties}
            >
              <Icon className="size-[18px]" aria-hidden />
            </span>
            <span className="selectable mt-1.5 max-w-full truncate text-[12px] font-semibold" title={n.label}>
              {n.label}
            </span>
            <span className="max-w-full truncate font-mono text-[10px] text-muted-foreground">{n.sub}</span>
          </div>
        );
      })}
      <div className="absolute right-3 bottom-2 flex gap-3 text-[10.5px] text-muted-foreground">
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-sev-critical" aria-hidden />Attacker</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-info" aria-hidden />Your data</span>
        <span className="flex items-center gap-1.5"><span className="size-2 rounded-full bg-ok" aria-hidden />Contained</span>
      </div>
    </div>
  );
}

const ASSET_ICON: Record<IncidentAsset["kind"], LucideIcon> = {
  process: Cpu,
  credential: KeyRound,
  secret: KeyRound,
  setting: Settings2,
  endpoint: Globe2,
};
const ASSET_STATE: Record<IncidentAsset["state"], { label: string; tint: string }> = {
  compromised: { label: "Compromised", tint: "var(--sev-critical)" },
  targeted: { label: "Targeted", tint: "var(--sev-high)" },
  contained: { label: "Contained", tint: "var(--ok)" },
  safe: { label: "Safe", tint: "var(--ok)" },
};

function AssetCard({ a, onContain, containing, canContain }: { a: IncidentAsset; onContain: () => void; containing: boolean; canContain: boolean }) {
  const investigate = useApp((s) => s.investigate);
  const st = ASSET_STATE[a.state];
  const Icon = ASSET_ICON[a.kind];
  return (
    <div className="glass flex flex-col p-4">
      <div className="flex items-center justify-between gap-3">
        <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-fg/[0.05] ring-1 ring-fg/10" style={{ color: st.tint }}>
          <Icon className="size-4" aria-hidden />
        </span>
        <span className="tag flex items-center gap-1.5" style={{ color: st.tint }}>
          <span className="size-1.5 rounded-full" style={{ background: st.tint }} aria-hidden />
          {st.label}
        </span>
      </div>
      <div className="mt-2.5 min-w-0">
        <div className="selectable truncate text-[14px] font-semibold" title={a.path ?? a.name}>{a.name}</div>
        <div className="truncate font-mono text-[11px] text-muted-foreground" title={a.path ?? a.sub}>{a.pid ? `PID ${a.pid} · ` : ""}{a.sub}</div>
      </div>
      <div className="mt-3 flex items-center gap-2.5">
        <span className="eyebrow">Risk</span>
        <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-fg/[0.07]">
          <span className="block h-full rounded-full transition-[width] duration-500" style={{ width: `${a.risk}%`, background: st.tint }} />
        </span>
        <span className="tabular font-mono text-[12px] font-semibold">{a.risk}</span>
      </div>
      {a.tags.length ? (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {a.tags.map((t) => (
            <span key={t} className="rounded-md bg-fg/[0.05] px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground ring-1 ring-fg/[0.06]">{t}</span>
          ))}
        </div>
      ) : null}
      <p className="mt-3 text-[12px] leading-relaxed text-muted-foreground">{a.note}</p>
      {a.kind === "process" ? (
        <div className="mt-auto flex gap-2 pt-3">
          {canContain ? (
            <Button size="sm" variant="danger" icon={Crosshair} busy={containing} onClick={onContain}>
              Contain
            </Button>
          ) : null}
          <Button size="sm" variant="outline" icon={Search} onClick={() => investigate(a.name)}>
            Investigate
          </Button>
        </div>
      ) : null}
    </div>
  );
}

// ------------------------------------------------------------------ right rail

function ThreatOrb({ s }: { s: IncidentSummary }) {
  const tint = s.threat_level === "critical" ? "var(--sev-critical)" : s.threat_level === "elevated" ? "var(--sev-high)" : "var(--ok)";
  const word = s.threat_level === "critical" ? "Critical" : s.threat_level === "elevated" ? "Elevated" : "Calm";
  return (
    <div className="glass relative shrink-0 overflow-hidden p-4" style={{ "--orb-tint": tint } as CSSProperties}>
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-2 text-[13px] font-semibold">
          <Sparkles className="size-4 text-primary" aria-hidden /> ClickGuard Sense
        </span>
        <span className="flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
          <span className="live-dot text-ok" aria-hidden /> live
        </span>
      </div>
      <div className="relative mx-auto my-5 grid size-36 place-items-center" style={{ perspective: "600px" }} aria-hidden>
        <span className="orbit size-[150%]" />
        <span className="orbit orbit-spin size-[125%] opacity-70" />
        <span className="orb size-24">
          <span className="orb-glint top-[18%] right-[16%]" />
        </span>
      </div>
      <div className="flex items-end justify-between">
        <div>
          <div className="eyebrow">Threat level</div>
          <div className="mt-1 text-[20px] font-extrabold" style={{ color: tint }}>{word}</div>
        </div>
        <div className="text-right">
          <div className="tabular font-mono text-[20px] font-bold">{s.open}</div>
          <div className="eyebrow">active</div>
        </div>
      </div>
    </div>
  );
}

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

function Triage({ i, onContain, containing }: { i: Incident; onContain: () => void; containing: boolean }) {
  const setStatus = useSetStatus();
  const rec = i.recommendation;
  const steps = [...i.alerts, ...i.responses].sort((a, b) => (a.time < b.time ? -1 : 1));
  return (
    <Panel
      title="Automated triage"
      icon={Workflow}
      actions={<span className="tag rounded-md bg-primary/10 px-1.5 py-0.5 text-primary">{i.confidence}% confidence</span>}
      bodyClassName="flex min-h-0 flex-col"
    >
      <p className="-mt-1 mb-3 text-[12px] text-muted-foreground">
        {i.status === "open" ? (rec?.action === "contain" ? "Waiting for your approval" : "Needs a look") : i.status === "contained" ? "Contained — confirm and resolve" : "Closed"}
      </p>
      <ol className="relative space-y-3 border-l border-border pl-4">
        {steps.map((a, n) => (
          <li key={n} className="relative">
            <span
              className="absolute top-1.5 -left-[21px] size-2.5 rounded-full ring-4 ring-card"
              style={{ background: a.kind === "response" || a.source === "incident" ? "var(--ok)" : SEV_TINT[a.severity] }}
              aria-hidden
            />
            <div className="flex items-center gap-2">
              <span className="tabular font-mono text-[10.5px] text-muted-foreground">{fmtTime(a.time)}</span>
              <span className="tag rounded bg-fg/[0.06] px-1 py-px text-[9.5px] text-muted-foreground">{SOURCE_LABEL[a.source] ?? a.source}</span>
              <span className="sr-only">{a.severity}</span>
            </div>
            <div className="selectable mt-0.5 text-[12.5px] leading-snug">{a.summary}</div>
            {a.action ? <div className="mt-0.5 font-mono text-[10.5px] text-ok">→ {a.action}</div> : null}
          </li>
        ))}
      </ol>

      {rec ? (
        <div
          className={cx(
            "mt-4 rounded-xl border p-3.5",
            rec.action === "contain" ? "border-sev-critical/40 bg-sev-critical/[0.06]" : "border-ok/35 bg-ok/[0.05]",
          )}
        >
          <div className={cx("tag", rec.action === "contain" ? "text-sev-critical" : "text-ok")}>
            {rec.action === "contain" ? "Needs approval" : rec.action === "resolve" ? "Ready to close" : "Suggested"}
          </div>
          <div className="mt-1 text-[14px] font-bold">{rec.title}</div>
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
            {rec.action === "contain" ? (
              <Button variant="danger" icon={Crosshair} busy={containing} onClick={onContain}>
                Approve & contain
              </Button>
            ) : null}
            {rec.action === "review" ? (
              <Button variant="primary" icon={Search} onClick={() => useApp.getState().setPage("scan")}>
                Open Scan & Clean
              </Button>
            ) : null}
            {i.status !== "resolved" ? (
              <Button variant={rec.action === "resolve" ? "primary" : "ghost"} icon={CheckCircle2} onClick={() => void setStatus(i, "resolved")}>
                {rec.action === "resolve" ? "Mark resolved" : "Dismiss as resolved"}
              </Button>
            ) : null}
          </div>
        </div>
      ) : null}
      {i.status === "resolved" ? (
        <Button className="mt-4 self-start" variant="ghost" icon={RotateCcw} onClick={() => void setStatus(i, "open")}>
          Reopen
        </Button>
      ) : null}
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

function Detail({ i, summary }: { i: Incident; summary: IncidentSummary }) {
  const running = i.status === "open";
  const now = useNow(running);
  const start = new Date(i.first).getTime();
  const end = i.contained_at ? new Date(i.contained_at).getTime() : now;
  const { busy, run } = useContain(i);
  const canContain = running && i.recommendation?.action === "contain";
  const tint = statusTint(i);
  const pathAssets = i.nodes.filter((n) => n.kind !== "remote").length;

  return (
    <div className="flex min-w-0 flex-col gap-5">
      <div>
        <div className="flex flex-wrap items-center gap-3">
          <Chip incident={i} />
          <span className="font-mono text-[12px] text-muted-foreground">{i.id}</span>
          <span className="ml-auto">
            <Stepper i={i} />
          </span>
        </div>
        <h1 className="mt-3 text-[26px] leading-tight font-extrabold tracking-tight text-balance">{i.title}</h1>
        <p className="mt-1.5 max-w-3xl text-[13px] text-muted-foreground">{i.summary}</p>
        <div className="mt-2.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-muted-foreground">
          <span>
            Opened <span className="font-mono text-foreground">{fmtTime(i.first)}</span> by ClickGuard
          </span>
          <span aria-hidden>·</span>
          <span>
            {i.alerts.length} alert{i.alerts.length === 1 ? "" : "s"}
          </span>
          {i.techniques.length ? (
            <>
              <span aria-hidden>·</span>
              <span className="flex flex-wrap gap-1">
                MITRE
                {i.techniques.map((t) => (
                  <span key={t.id} title={t.name} className="rounded bg-fg/[0.06] px-1 font-mono text-[11px] text-foreground">
                    {t.id}
                  </span>
                ))}
              </span>
            </>
          ) : null}
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Kpi label="Alerts grouped" value={String(i.alerts.length)} sub={i.sources.map((s) => SOURCE_LABEL[s] ?? s).join(" · ")} />
        <Kpi label="Assets in path" value={String(pathAssets)} sub={`${i.assets.filter((a) => a.state === "compromised").length} compromised`} />
        <Kpi label="Techniques" value={String(i.techniques.length)} sub={i.techniques[0]?.name ?? "—"} />
        <Kpi
          label={running ? "Time to contain · running" : "Time to contain"}
          value={fmtClock(end - start)}
          tone={running ? "danger" : "ok"}
          sub={i.contained_at ? `Contained at ${fmtTime(i.contained_at)}` : "since first alert"}
        >
          <Squiggle tone={tint} running={running} />
        </Kpi>
      </div>

      <Panel title="Attack path" icon={Layers} actions={<span className="eyebrow">{i.nodes.length} nodes</span>}>
        <AttackPath i={i} />
      </Panel>

      {i.rotation_keys && i.rotation_keys.length > 0 ? (
        <Panel
          title="Rotation checklist"
          icon={KeyRound}
          actions={
            <span className="eyebrow">
              {i.rotation_keys.filter((r) => r.rotated).length} of {i.rotation_keys.length} rotated
            </span>
          }
        >
          <p className="mb-3 text-[12px] text-muted-foreground">
            Treat these keys as exposed and rotate them from a clean session, checking each off as you go.
          </p>
          <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {i.rotation_keys.map((r) => (
              <li key={r.key}>
                <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-border bg-fg/[0.02] px-3 py-2 text-[12.5px] transition-colors hover:bg-fg/[0.05]">
                  <input
                    type="checkbox"
                    className="size-4 accent-[var(--primary)]"
                    checked={r.rotated}
                    onChange={(e) => {
                      const next = e.target.checked;
                      void api
                        .incidentSetRotated(i.id, r.key, next)
                        .then(() => useApp.getState().refreshIncidents())
                        .catch((err) => useApp.getState().fail("Could not update rotation checklist", err));
                    }}
                  />
                  <span className={cx("truncate font-mono", r.rotated && "text-muted-foreground line-through")}>{r.key}</span>
                </label>
              </li>
            ))}
          </ul>
        </Panel>
      ) : null}

      {i.assets.length ? (
        <section>
          <h2 className="mb-2.5 flex items-center gap-2 text-[14px] font-bold">
            Affected <span className="tabular rounded-md bg-fg/[0.06] px-1.5 font-mono text-[11px] font-semibold text-muted-foreground">{i.assets.length}</span>
          </h2>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {i.assets.map((a) => (
              <AssetCard key={a.kind + a.name} a={a} canContain={canContain} containing={busy} onContain={() => void run()} />
            ))}
          </div>
        </section>
      ) : null}

      {/* Narrow windows: the right rail drops below the detail. */}
      <div className="grid gap-4 min-[1400px]:hidden md:grid-cols-[280px_1fr]">
        <ThreatOrb s={summary} />
        <Triage i={i} onContain={() => void run()} containing={busy} />
      </div>
    </div>
  );
}

function AllQuiet({ s }: { s: IncidentSummary }) {
  const since = s.last_critical ? fmtAgo(s.last_critical) : "never";
  return (
    <div className="flex h-full flex-col items-center justify-center text-center">
      <div className="relative grid size-56 place-items-center" aria-hidden>
        {[1, 0.78, 0.56, 0.34].map((k) => (
          <span key={k} className="absolute rounded-full border border-ok/15" style={{ width: `${k * 100}%`, height: `${k * 100}%` }} />
        ))}
        <span className="absolute inset-0 rounded-full" style={{ background: "conic-gradient(from 0deg, transparent 0 80%, color-mix(in oklab, var(--ok) 28%, transparent))", animation: "orbit-spin-flat 4s linear infinite" }} />
        <span className="grid size-14 place-items-center rounded-full bg-ok/10 text-ok ring-1 ring-ok/40">
          <ShieldCheck className="size-6" />
        </span>
      </div>
      <h1 className="mt-6 text-[26px] font-extrabold tracking-tight">All quiet. Nothing needs you.</h1>
      <p className="mt-1.5 max-w-md text-[13px] text-muted-foreground">ClickGuard is watching the clipboard, processes, network and your password stores. Anything that needs a decision shows up here.</p>
      <div className="mt-7 grid grid-cols-3 gap-8">
        {[
          { v: fmtNum(s.alerts_today), l: "alerts today" },
          { v: since, l: "since last critical" },
          { v: `${s.auto_closed_pct}%`, l: "handled without you" },
        ].map((x) => (
          <div key={x.l}>
            <div className="tabular font-mono text-[20px] font-bold">{x.v}</div>
            <div className="eyebrow mt-1">{x.l}</div>
          </div>
        ))}
      </div>
    </div>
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

  const { busy, run } = useContain(selected);

  if (!data) {
    return (
      <div className="grid h-full place-items-center">
        <Spinner className="size-6 text-primary" />
      </div>
    );
  }

  const quiet = list.every((i) => i.status !== "open");

  return (
    <div className="grid h-full min-h-0 grid-cols-[288px_minmax(0,1fr)] gap-6 min-[1400px]:grid-cols-[288px_minmax(0,1fr)_320px]">
      <aside className="flex min-h-0 flex-col gap-4" aria-label="Queue">
        <AlertsToday s={data.summary} />
        <Queue list={list} tab={tab} setTab={setTab} />
      </aside>

      <section className="min-h-0 overflow-y-auto pr-1" aria-label="Incident">
        {quiet && (!selected || selected.status !== "open") && tab === "open" ? (
          <AllQuiet s={data.summary} />
        ) : selected ? (
          <Detail i={selected} summary={data.summary} />
        ) : (
          <AllQuiet s={data.summary} />
        )}
      </section>

      <aside className="hidden min-h-0 flex-col gap-4 overflow-y-auto pb-2 min-[1400px]:flex [&>*]:shrink-0" aria-label="Triage">
        <ThreatOrb s={data.summary} />
        {selected && !(quiet && tab === "open") ? (
          <Triage i={selected} onContain={() => void run()} containing={busy} />
        ) : (
          <Panel title="Automated triage" icon={Siren}>
            <p className="text-[12.5px] text-muted-foreground">
              <Clock3 className="mr-1 inline size-3.5" aria-hidden />
              Nothing waiting. New alerts are grouped and triaged here as they arrive.
            </p>
          </Panel>
        )}
      </aside>
    </div>
  );
}
