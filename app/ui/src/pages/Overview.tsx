import {
  Activity,
  ArrowRight,
  Clipboard,
  Cpu,
  Fingerprint,
  Globe2,
  KeyRound,
  type LucideIcon,
  Radar,
  Radio,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  Siren,
  Wifi,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { Banner, Button, Panel, RingGauge, SevBadge, Sparkline, StatTile, Switch } from "../components/ui";
import { api } from "../lib/ipc";
import { cx, fmtAgo, fmtNum, fmtTime } from "../lib/format";
import { useApp } from "../lib/store";
import type { DefenderInfo, EventItem, Status, TripwireInfo } from "../lib/types";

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

export function Overview() {
  const status = useApp((s) => s.status);
  const history = useApp((s) => s.history);
  const setGuard = useApp((s) => s.setGuard);
  const setPage = useApp((s) => s.setPage);
  const fail = useApp((s) => s.fail);
  const toast = useApp((s) => s.toast);
  const procScan = useApp((s) => s.procScan);
  const scanProcesses = useApp((s) => s.scanProcesses);

  const [def, setDef] = useState<DefenderInfo | null>(null);
  const [trip, setTrip] = useState<TripwireInfo | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [tripBusy, setTripBusy] = useState(false);

  const loadSlow = useCallback(async () => {
    const [d, t, e] = await Promise.allSettled([api.defenderStatus(), api.tripwireStatus(), api.recentEvents(8)]);
    if (d.status === "fulfilled") setDef(d.value);
    if (t.status === "fulfilled") setTrip(t.value);
    if (e.status === "fulfilled") setEvents(e.value);
  }, []);

  useEffect(() => {
    void loadSlow();
    if (!useApp.getState().procScan) void scanProcesses();
    const id = window.setInterval(() => void loadSlow(), 20_000);
    return () => window.clearInterval(id);
  }, [loadSlow, scanProcesses]);

  if (!status) return <OverviewSkeleton />;

  const { score, missing } = protectionScore(status, def, trip);
  const g = status.guard;
  const isAdmin = status.harden.is_admin;
  const tripArmed = !!trip?.status.enabled;
  const tripOn = g.tripwire && tripArmed;
  const grade = score >= 85 ? "Strong" : score >= 60 ? "Good" : score >= 35 ? "Partial" : "Weak";

  const setTripwire = async (on: boolean) => {
    if (!isAdmin) {
      fail("The tripwire needs administrator rights", "needs Administrator");
      return;
    }
    setTripBusy(true);
    try {
      if (on) {
        if (!tripArmed) await api.tripwireSet(true);
        await setGuard({ tripwire: true });
        toast({ kind: "ok", title: "Credential tripwire armed", body: "Reads of browser passwords, cookies and wallets are now watched." });
      } else {
        await setGuard({ tripwire: false });
        if (tripArmed) await api.tripwireSet(false);
        toast({ kind: "info", title: "Credential tripwire disarmed" });
      }
    } catch (err) {
      fail("Tripwire change failed", err);
    } finally {
      setTripBusy(false);
      void loadSlow();
    }
  };

  const layers: Array<{
    key: string;
    title: string;
    desc: string;
    icon: LucideIcon;
    on: boolean;
    toggle?: (v: boolean) => void;
    busy?: boolean;
    note?: string;
  }> = [
    { key: "clipboard", title: "Clipboard guard", desc: "Blocks ClickFix paste-and-run commands and crypto-address swaps.", icon: Clipboard, on: g.running && g.clipboard, toggle: (v) => void setGuard({ clipboard: v }) },
    { key: "process", title: "Process guard", desc: "Stops shells launched with download-and-run commands.", icon: Cpu, on: g.running && g.process, toggle: (v) => void setGuard({ process: v }) },
    { key: "network", title: "Network monitor", desc: "Flags data leaving to Telegram, Discord, paste sites, Tor and known-bad IPs.", icon: Globe2, on: g.running && g.network, toggle: (v) => void setGuard({ network: v }) },
    {
      key: "tripwire",
      title: "Credential tripwire",
      desc: "Alarms when anything but the owning app reads saved passwords or wallets.",
      icon: KeyRound,
      on: g.running && tripOn,
      toggle: (v) => void setTripwire(v),
      busy: tripBusy,
      note: !isAdmin ? "Needs administrator" : g.tripwire !== tripArmed ? "Half on — toggle to fix" : undefined,
    },
    { key: "tamper", title: "Tamper watch", desc: "Watches proxy, hosts file, root certificates, DNS and Defender exclusions.", icon: Fingerprint, on: g.running, note: "Always on while the guard runs" },
  ];

  const totalSpark = history.map((h) => h.total);
  const suspSpark = history.map((h) => h.suspicious);

  return (
    <div className="flex flex-col gap-5">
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

      {/* Hero: score + quick stats */}
      <div className="grid grid-cols-12 gap-5">
        <section className="glass rise-in relative col-span-12 flex items-center gap-8 overflow-hidden p-6 xl:col-span-7">
          <div className="pointer-events-none absolute -top-24 -right-24 size-72 rounded-full bg-primary/10 blur-3xl" aria-hidden />
          <RingGauge value={score}>
            <div className="text-center">
              <div className="tabular text-[40px] leading-none font-extrabold tracking-tight">{score}</div>
              <div className="eyebrow mt-1.5">Protection</div>
            </div>
          </RingGauge>
          <div className="relative min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className={cx("live-dot", g.running ? "text-ok" : "text-sev-critical")} aria-hidden />
              <span className="eyebrow">{g.running ? "Real-time protection active" : "Real-time protection off"}</span>
            </div>
            <h2 className="mt-2 text-[26px] leading-tight font-extrabold tracking-tight">
              Your PC is <span className="text-brand">{grade.toLowerCase()}ly</span> protected
            </h2>
            <p className="mt-2 max-w-md text-[13px] leading-relaxed text-muted-foreground">
              {missing.length === 0
                ? "Every layer is on. ClickGuard is watching your clipboard, processes, network and credentials."
                : `To raise the score: ${missing.slice(0, 3).join(", ").toLowerCase()}${missing.length > 3 ? ` and ${missing.length - 3} more` : ""}.`}
            </p>
            <div className="mt-5 flex flex-wrap gap-2">
              <Button variant="primary" icon={Radar} onClick={() => setPage("scan")}>
                Run system scan
              </Button>
              <Button variant="subtle" icon={ShieldHalf} onClick={() => setPage("protection")}>
                Harden this PC
              </Button>
            </div>
          </div>
        </section>

        <div className="col-span-12 grid grid-cols-2 gap-5 xl:col-span-5">
          <StatTile label="Connections" value={fmtNum(status.net.total)} sub={`${status.net.processes} programs online`} icon={Wifi} spark={totalSpark} onClick={() => setPage("network")} />
          <StatTile
            label="Suspicious"
            value={fmtNum(status.net.suspicious)}
            sub={status.net.critical ? `${status.net.critical} critical` : "outbound, last session"}
            icon={Siren}
            tone={status.net.critical ? "critical" : status.net.suspicious ? "high" : "ok"}
            spark={suspSpark}
            onClick={() => setPage("network")}
          />
          <StatTile
            label="Processes"
            value={procScan ? fmtNum(procScan.total) : "—"}
            sub={procScan ? (procScan.suspicious ? `${procScan.suspicious} need review` : "none suspicious") : "scanning…"}
            icon={Cpu}
            tone={procScan?.critical ? "critical" : procScan?.suspicious ? "high" : "violet"}
            onClick={() => setPage("processes")}
          />
          <StatTile
            label="Threat intel"
            value={fmtNum(status.intel.bad_ips + status.intel.bad_domains)}
            sub={`indicators · ${fmtAgo(status.intel.updated)}`}
            icon={Radio}
            tone="primary"
            onClick={() => setPage("network")}
          />
        </div>
      </div>

      {/* Layers bento */}
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-5">
        {layers.map((l, i) => (
          <div
            key={l.key}
            className={cx("glass rise-in flex flex-col gap-3 p-4 transition-[border-color] duration-200", l.on && "border-primary/25")}
            style={{ animationDelay: `${i * 50}ms` }}
          >
            <div className="flex items-center justify-between">
              <span className={cx("grid size-9 place-items-center rounded-xl ring-1", l.on ? "bg-primary/12 text-primary ring-primary/25" : "bg-fg/[0.05] text-muted-foreground ring-border")}>
                <l.icon className="size-[18px]" aria-hidden />
              </span>
              {l.toggle ? <Switch checked={l.on} onChange={l.toggle} label={l.title} disabled={l.busy || (l.key === "tripwire" && !isAdmin)} /> : null}
            </div>
            <div>
              <div className="flex items-center gap-2 text-[13.5px] font-semibold">
                {l.title}
              </div>
              <p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">{l.desc}</p>
            </div>
            <div className="mt-auto flex items-center gap-1.5 text-[11.5px] font-medium">
              {l.on ? <ShieldCheck className="size-3.5 text-ok" aria-hidden /> : <ShieldAlert className="size-3.5 text-sev-medium" aria-hidden />}
              <span className={l.on ? "text-ok" : "text-sev-medium"}>{l.on ? "On" : "Off"}</span>
              {l.note ? <span className="truncate text-muted-foreground">· {l.note}</span> : null}
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-12 gap-5">
        <Panel
          className="col-span-12 xl:col-span-7"
          eyebrow="Live"
          title="Outbound traffic"
          icon={Activity}
          actions={<Button size="sm" variant="ghost" onClick={() => setPage("network")}>Open <ArrowRight className="size-3.5" /></Button>}
        >
          <div className="grid grid-cols-2 gap-4">
            <div className="rounded-xl border border-border bg-fg/[0.02] p-3">
              <div className="flex items-baseline justify-between">
                <span className="eyebrow">All connections</span>
                <span className="tabular text-[15px] font-bold">{fmtNum(status.net.total)}</span>
              </div>
              <Sparkline values={totalSpark} className="mt-2 h-20 text-primary" label="Connections over the last minutes" />
            </div>
            <div className="rounded-xl border border-border bg-fg/[0.02] p-3">
              <div className="flex items-baseline justify-between">
                <span className="eyebrow">Suspicious</span>
                <span className="tabular text-[15px] font-bold">{fmtNum(status.net.suspicious)}</span>
              </div>
              <Sparkline values={suspSpark} className="mt-2 h-20 text-sev-high" label="Suspicious connections over the last minutes" />
            </div>
          </div>
          <div className="mt-3 flex items-center gap-2 text-[11.5px] text-muted-foreground">
            <span className={cx("live-dot", status.dns_live ? "text-ok" : "text-sev-medium")} aria-hidden />
            {status.dns_live ? "Live DNS attribution (ETW) active" : "Domain names from the DNS cache only — run as administrator for live DNS"}
          </div>
        </Panel>

        <Panel
          className="col-span-12 xl:col-span-5"
          eyebrow="Microsoft Defender"
          title={def?.status ? (def.status.Rtp ? "Real-time protection on" : "Real-time protection OFF") : "Checking…"}
          icon={ShieldCheck}
          actions={<Button size="sm" variant="ghost" onClick={() => setPage("scan")}>Scans <ArrowRight className="size-3.5" /></Button>}
        >
          <dl className="grid grid-cols-3 gap-3 text-center">
            {[
              ["Antivirus", def?.status ? (def.status.Av ? "On" : "Off") : "—", def?.status?.Av],
              ["Real-time", def?.status ? (def.status.Rtp ? "On" : "Off") : "—", def?.status?.Rtp],
              ["Signatures", def?.status ? `${def.status.Age}d old` : "—", def?.status ? def.status.Age <= 2 : undefined],
            ].map(([k, v, good]) => (
              <div key={String(k)} className="rounded-xl border border-border bg-fg/[0.02] px-2 py-3">
                <dt className="eyebrow">{k}</dt>
                <dd className={cx("mt-1 text-[15px] font-bold", good === undefined ? "" : good ? "text-ok" : "text-sev-high")}>{v}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-3 text-[12px] text-muted-foreground">
            {def ? (def.threats.length ? `${def.threats.length} active threat(s) need action.` : "No active threats.") : "Reading Defender status…"}
          </div>
        </Panel>
      </div>

      <Panel
        eyebrow="Recent"
        title="Activity"
        icon={Activity}
        actions={<Button size="sm" variant="ghost" onClick={() => setPage("activity")}>All activity <ArrowRight className="size-3.5" /></Button>}
      >
        {events.length === 0 ? (
          <div className="py-6 text-center text-[12.5px] text-muted-foreground">Nothing has happened yet. Alerts and actions show up here.</div>
        ) : (
          <ul className="divide-y divide-border">
            {events.map((e, i) => (
              <li key={`${e.time}-${i}`} className="flex items-center gap-3 py-2.5">
                <span className="tabular w-16 shrink-0 font-mono text-[11px] text-muted-foreground">{fmtTime(e.time)}</span>
                <span className="w-[86px] shrink-0">
                  <SevBadge severity={e.severity} />
                </span>
                <span className="w-20 shrink-0 font-mono text-[11px] text-muted-foreground uppercase">{e.source}</span>
                <span className="min-w-0 flex-1 truncate text-[12.5px]">{e.summary}</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="grid grid-cols-12 gap-5" aria-busy="true" aria-label="Loading">
      <div className="skeleton col-span-7 h-56" />
      <div className="col-span-5 grid grid-cols-2 gap-5">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className="skeleton h-[106px]" />
        ))}
      </div>
      {[0, 1, 2, 3, 4].map((i) => (
        <div key={i} className="skeleton col-span-12 h-24 md:col-span-6 xl:col-span-2" />
      ))}
    </div>
  );
}
