import {
  Archive,
  BadgeCheck,
  BadgeX,
  ChevronDown,
  ChevronUp,
  Cpu,
  FolderOpen,
  Globe2,
  HardDrive,
  type LucideIcon,
  OctagonX,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldOff,
  Timer,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { Banner, Button, Code, Drawer, Empty, ProgressBar, SearchInput, Segmented, SevBadge, StatTile, Switch } from "../components/ui";
import { api } from "../lib/ipc";
import { cx, fmtBytes, fmtDateTime, fmtNum, fmtUptime, isProtectedProgram, sevRank } from "../lib/format";
import { useApp } from "../lib/store";
import type { ProcEntry } from "../lib/types";

type Filter = "attention" | "all" | "user" | "online" | "unsigned";
type SortKey = "risk" | "name" | "pid" | "cpu" | "memory" | "connections";

export function Processes() {
  const procScan = useApp((s) => s.procScan);
  const scanning = useApp((s) => s.procScanning);
  const scanProcesses = useApp((s) => s.scanProcesses);

  // "Investigate" on an incident hands over a search term.
  const handoff = useApp((s) => s.procQuery);
  const [filter, setFilter] = useState<Filter>(() => (useApp.getState().procQuery ? "all" : "attention"));
  const [q, setQ] = useState(() => useApp.getState().procQuery);
  useEffect(() => {
    if (handoff) {
      setQ(handoff);
      setFilter("all");
      useApp.setState({ procQuery: "" });
    }
  }, [handoff]);
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "risk", desc: true });
  const [auto, setAuto] = useState(false);
  const [selected, setSelected] = useState<ProcEntry | null>(null);

  useEffect(() => {
    if (!useApp.getState().procScan) void scanProcesses();
  }, [scanProcesses]);

  useEffect(() => {
    if (!auto) return;
    const id = window.setInterval(() => void scanProcesses(), 15_000);
    return () => window.clearInterval(id);
  }, [auto, scanProcesses]);

  const all = useMemo(() => procScan?.processes ?? [], [procScan]);
  const counts = useMemo(
    () => ({
      attention: all.filter((p) => sevRank(p.risk) >= 1).length,
      all: all.length,
      user: all.filter((p) => p.user_folder).length,
      online: all.filter((p) => p.connections > 0).length,
      unsigned: all.filter((p) => p.user_folder && p.signed !== true).length,
    }),
    [all],
  );

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    const list = all.filter((p) => {
      if (filter === "attention" && sevRank(p.risk) < 1) return false;
      if (filter === "user" && !p.user_folder) return false;
      if (filter === "online" && p.connections === 0) return false;
      if (filter === "unsigned" && !(p.user_folder && p.signed !== true)) return false;
      if (!s) return true;
      return (
        p.name.toLowerCase().includes(s) ||
        String(p.pid) === s ||
        p.path.toLowerCase().includes(s) ||
        p.cmdline.toLowerCase().includes(s) ||
        p.signer.includes(s)
      );
    });
    const dir = sort.desc ? -1 : 1;
    const val = (p: ProcEntry): number | string => {
      switch (sort.key) {
        case "risk":
          return sevRank(p.risk) * 1000 + p.cpu;
        case "name":
          return p.name.toLowerCase();
        case "pid":
          return p.pid;
        case "cpu":
          return p.cpu;
        case "memory":
          return p.memory;
        case "connections":
          return p.connections;
      }
    };
    return [...list].sort((a, b) => {
      const va = val(a);
      const vb = val(b);
      return (va < vb ? -1 : va > vb ? 1 : 0) * dir;
    });
  }, [all, filter, q, sort]);

  const totalMem = all.reduce((n, p) => n + p.memory, 0);
  const totalCpu = all.reduce((n, p) => n + p.cpu, 0);

  const header = (key: SortKey, label: string, className?: string) => (
    <th scope="col" className={cx("px-3 py-2.5 font-medium", className)} aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}>
      <button
        type="button"
        className="inline-flex cursor-pointer items-center gap-1 tracking-wide uppercase hover:text-foreground"
        onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : key !== "name" }))}
      >
        {label}
        {sort.key === key ? sort.desc ? <ChevronDown className="size-3" aria-hidden /> : <ChevronUp className="size-3" aria-hidden /> : null}
      </button>
    </th>
  );

  return (
    <div className="flex h-full min-h-0 flex-col gap-5">
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatTile label="Running" value={procScan ? fmtNum(procScan.total) : "—"} sub={procScan ? `${totalCpu.toFixed(0)}% CPU · ${fmtBytes(totalMem)} RAM` : "scanning…"} icon={Cpu} tone="primary" />
        <StatTile
          label="Need review"
          value={procScan ? fmtNum(counts.attention) : "—"}
          sub={procScan ? `${procScan.suspicious} high or critical` : ""}
          icon={ShieldAlert}
          tone={procScan?.critical ? "critical" : procScan?.suspicious ? "high" : "ok"}
          onClick={() => setFilter("attention")}
        />
        <StatTile label="Unsigned in user folders" value={procScan ? fmtNum(procScan.unsigned_user) : "—"} sub="Temp, Downloads, AppData…" icon={BadgeX} tone={procScan?.unsigned_user ? "high" : "ok"} onClick={() => setFilter("unsigned")} />
        <StatTile label="Online" value={procScan ? fmtNum(counts.online) : "—"} sub="with live internet connections" icon={Globe2} tone="violet" onClick={() => setFilter("online")} />
      </div>

      {procScan && procScan.critical > 0 ? (
        <Banner tone="danger" title={`${procScan.critical} critical process${procScan.critical === 1 ? "" : "es"} running`}>
          Open each one to see why it was flagged. Stop it and quarantine its file if you don't recognise it.
        </Banner>
      ) : null}

      <section className="glass flex min-h-0 flex-1 flex-col overflow-hidden">
        <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
          <Segmented<Filter>
            label="Filter processes"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "attention", label: "Needs review", count: counts.attention },
              { value: "all", label: "All", count: counts.all },
              { value: "user", label: "User folders", count: counts.user },
              { value: "online", label: "Online", count: counts.online },
              { value: "unsigned", label: "Unsigned", count: counts.unsigned },
            ]}
          />
          <SearchInput className="min-w-48 flex-1" placeholder="Search name, PID, path, command line, signer…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search processes" />
          <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
            <Switch checked={auto} onChange={setAuto} label="Auto-refresh every 15 seconds" />
            Auto
          </label>
          <Button variant="primary" icon={scanning ? undefined : RefreshCw} busy={scanning} onClick={() => void scanProcesses()}>
            {scanning ? "Scanning…" : "Rescan"}
          </Button>
        </div>
        {scanning ? <ProgressBar indeterminate /> : <div className="h-1.5" />}

        <div className="min-h-0 flex-1 overflow-auto">
          {!procScan && scanning ? (
            <div className="space-y-2 p-4" aria-busy="true">
              {Array.from({ length: 8 }, (_, i) => (
                <div key={i} className="skeleton h-10" />
              ))}
            </div>
          ) : rows.length === 0 ? (
            <Empty
              icon={filter === "attention" ? BadgeCheck : ScanSearch}
              title={filter === "attention" ? "Nothing suspicious is running" : "No processes match"}
              body={filter === "attention" ? "Every running process passed the checks. Switch to All to browse them." : "Try another filter or search."}
              action={filter !== "all" ? <Button size="sm" onClick={() => setFilter("all")}>Show all processes</Button> : undefined}
            />
          ) : (
            <table className="w-full border-separate border-spacing-0 text-[12.5px]">
              <thead className="sticky top-0 z-10 bg-card/95 text-left text-[11px] tracking-wide text-muted-foreground uppercase backdrop-blur">
                <tr className="[&>th]:border-b [&>th]:border-border">
                  {header("risk", "Risk", "w-[108px] pl-4")}
                  {header("name", "Process")}
                  {header("pid", "PID", "w-20")}
                  {header("cpu", "CPU", "w-24")}
                  {header("memory", "Memory", "w-24")}
                  {header("connections", "Net", "w-16")}
                  <th scope="col" className="w-36 px-3 py-2.5 font-medium">Signature</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((p) => (
                  <tr
                    key={p.pid}
                    tabIndex={0}
                    onClick={() => setSelected(p)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelected(p);
                      }
                    }}
                    className={cx(
                      "cursor-pointer transition-colors duration-100 hover:bg-fg/[0.04] focus-visible:bg-primary/[0.06] [&>td]:border-b [&>td]:border-border/60",
                      p.risk === "Critical" && "bg-sev-critical/[0.05]",
                    )}
                  >
                    <td className="py-2 pr-3 pl-4">
                      <SevBadge severity={p.risk} />
                    </td>
                    <td className="max-w-0 px-3 py-2">
                      <div className="flex items-center gap-2">
                        <ProcIcon p={p} />
                        <div className="min-w-0">
                          <div className="truncate font-semibold">{p.name}</div>
                          <div className="truncate font-mono text-[10.5px] text-muted-foreground">{p.reasons[0] ?? (p.path || "no program path")}</div>
                        </div>
                      </div>
                    </td>
                    <td className="tabular px-3 py-2 font-mono text-[11.5px] text-muted-foreground">{p.pid}</td>
                    <td className="px-3 py-2">
                      <div className="flex items-center gap-2">
                        <div className="h-1 w-10 overflow-hidden rounded-full bg-fg/[0.08]" aria-hidden>
                          <div className="h-full rounded-full bg-primary" style={{ width: `${Math.min(100, p.cpu * 4)}%` }} />
                        </div>
                        <span className="tabular font-mono text-[11.5px]">{p.cpu.toFixed(1)}%</span>
                      </div>
                    </td>
                    <td className="tabular px-3 py-2 font-mono text-[11.5px]">{fmtBytes(p.memory)}</td>
                    <td className="tabular px-3 py-2 font-mono text-[11.5px]">{p.connections || <span className="text-muted-foreground">–</span>}</td>
                    <td className="px-3 py-2">
                      <SigCell p={p} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <footer className="flex items-center justify-between border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
          <span>
            Showing {rows.length} of {all.length}
          </span>
          <span>{procScan ? `Scanned ${fmtDateTime(procScan.scanned_at)}` : ""}</span>
        </footer>
      </section>

      <ProcessDrawer p={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

function ProcIcon({ p }: { p: ProcEntry }) {
  const tone =
    p.risk === "Critical" || p.risk === "High"
      ? "bg-sev-high/12 text-sev-high ring-sev-high/25"
      : p.system
        ? "bg-info/10 text-info ring-info/20"
        : p.user_folder
          ? "bg-brand-2/10 text-brand-2 ring-brand-2/20"
          : "bg-fg/[0.05] text-muted-foreground ring-border";
  const Icon: LucideIcon = p.system ? HardDrive : p.connections > 0 ? Globe2 : Cpu;
  return (
    <span className={cx("grid size-7 shrink-0 place-items-center rounded-lg ring-1", tone)}>
      <Icon className="size-3.5" aria-hidden />
    </span>
  );
}

function SigCell({ p }: { p: ProcEntry }) {
  if (p.system) return <span className="text-[11.5px] text-muted-foreground">Windows</span>;
  if (p.signed === true)
    return (
      <span className="inline-flex max-w-full items-center gap-1 text-[11.5px] text-ok">
        <BadgeCheck className="size-3.5 shrink-0" aria-hidden />
        <span className="truncate capitalize">{p.signer || "Signed"}</span>
      </span>
    );
  if (p.signed === false)
    return (
      <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-sev-high">
        <BadgeX className="size-3.5" aria-hidden /> Unsigned
      </span>
    );
  return <span className="text-[11.5px] text-muted-foreground">Not checked</span>;
}

function ProcessDrawer({ p, onClose }: { p: ProcEntry | null; onClose: () => void }) {
  const confirm = useApp((s) => s.confirm);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const scanProcesses = useApp((s) => s.scanProcesses);
  const [busy, setBusy] = useState<string | null>(null);

  if (!p) return <Drawer open={false} onClose={onClose} title="">{null}</Drawer>;

  const act = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } finally {
      setBusy(null);
    }
  };

  const kill = () =>
    act("kill", async () => {
      const ok = await confirm({
        title: `Stop ${p.name}?`,
        body: <>Process {p.pid} and every process it started will be ended. Unsaved work in them is lost.</>,
        confirm: "Stop process",
        danger: true,
      });
      if (!ok) return;
      try {
        await api.processKill(p.pid);
        toast({ kind: "ok", title: `${p.name} stopped` });
        onClose();
        void scanProcesses();
      } catch (err) {
        fail(`Could not stop ${p.name}`, err);
      }
    });

  const block = () =>
    act("block", async () => {
      const ok = await confirm({
        title: `Block ${p.name} from the internet?`,
        body: <>A Windows Firewall rule will block every outbound connection of this program. You can remove it on the Network page.</>,
        confirm: "Block program",
        danger: true,
      });
      if (!ok) return;
      try {
        const name = await api.firewallBlock(p.path, null);
        toast({ kind: "ok", title: "Program blocked", body: name });
      } catch (err) {
        fail("Could not block the program", err);
      }
    });

  const quarantine = () =>
    act("quarantine", async () => {
      const ok = await confirm({
        title: `Quarantine ${p.name}?`,
        body: (
          <>
            ClickGuard stops the process, then moves its program file into the backup folder and renames it so it can't run.
            Only do this for programs you don't recognise.
          </>
        ),
        confirm: "Stop and quarantine",
        danger: true,
      });
      if (!ok) return;
      try {
        const dir = await api.processQuarantine(p.pid, p.path);
        toast({ kind: "ok", title: `${p.name} quarantined`, body: `Backup: ${dir}` });
        onClose();
        void scanProcesses();
      } catch (err) {
        fail("Quarantine failed", err);
      }
    });

  const canBlock = !!p.path && !isProtectedProgram(p.path);
  const canQuarantine = !!p.path && !p.system;

  return (
    <Drawer
      open
      onClose={onClose}
      title={
        <div className="flex items-center gap-3">
          <ProcIcon p={p} />
          <div className="min-w-0">
            <div className="truncate text-[15px] font-bold">{p.name}</div>
            <div className="font-mono text-[11px] text-muted-foreground">PID {p.pid}</div>
          </div>
          <SevBadge severity={p.risk} />
        </div>
      }
    >
      <div className="flex flex-col gap-5">
        {p.reasons.length ? (
          <div className="flex flex-col gap-2">
            <div className="eyebrow">Why it was flagged</div>
            <ul className="flex flex-col gap-1.5">
              {p.reasons.map((r, i) => (
                <li key={i} className="flex items-start gap-2 rounded-lg border border-sev-high/25 bg-sev-high/[0.06] px-3 py-2 text-[12.5px] leading-relaxed">
                  <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-sev-high" aria-hidden />
                  <span className="selectable">{r}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <Banner tone="ok" title="No warning signs">This process passed every check.</Banner>
        )}

        <dl className="grid grid-cols-2 gap-3">
          {[
            ["CPU", `${p.cpu.toFixed(1)}%`, Cpu],
            ["Memory", fmtBytes(p.memory), HardDrive],
            ["Running for", fmtUptime(p.started) || "—", Timer],
            ["Connections", String(p.connections), Globe2],
          ].map(([k, v, Icon]) => {
            const I = Icon as LucideIcon;
            return (
              <div key={k as string} className="rounded-xl border border-border bg-fg/[0.02] px-3 py-2.5">
                <dt className="eyebrow flex items-center gap-1.5">
                  <I className="size-3" aria-hidden /> {k as string}
                </dt>
                <dd className="tabular mt-1 text-[14px] font-semibold">{v as string}</dd>
              </div>
            );
          })}
        </dl>

        <div className="flex flex-col gap-1.5">
          <div className="eyebrow">Program file</div>
          <Code>{p.path || "(no path — protected or kernel process)"}</Code>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-muted-foreground">
            <SigCell p={p} />
            {p.first_seen_label ? <span>First seen: {p.first_seen_label}</span> : null}
            {p.user_folder ? <span className="text-sev-medium">User-writable folder</span> : null}
            {p.system ? <span>Windows folder</span> : null}
          </div>
        </div>

        <div className="flex flex-col gap-1.5">
          <div className="eyebrow">Command line</div>
          <Code>{p.cmdline || "(not readable — run as administrator to see protected processes)"}</Code>
        </div>

        <div className="flex flex-col gap-1.5">
          <div className="eyebrow">Started by</div>
          <div className="text-[12.5px]">
            {p.parent_name || "unknown"} {p.ppid ? <span className="font-mono text-muted-foreground">(PID {p.ppid})</span> : null}
          </div>
        </div>

        <div className="sticky bottom-0 -mx-5 mt-2 flex flex-wrap gap-2 border-t border-border bg-popover px-5 py-4">
          <Button variant="danger" icon={OctagonX} busy={busy === "kill"} onClick={() => void kill()}>
            Stop process
          </Button>
          <Button variant="subtle" icon={ShieldOff} busy={busy === "block"} disabled={!canBlock} title={canBlock ? undefined : "Windows and Defender programs can't be blocked"} onClick={() => void block()}>
            Block internet
          </Button>
          <Button variant="subtle" icon={Archive} busy={busy === "quarantine"} disabled={!canQuarantine} onClick={() => void quarantine()}>
            Quarantine
          </Button>
          <Button variant="ghost" icon={FolderOpen} disabled={!p.path} onClick={() => api.revealPath(p.path).catch((e) => fail("Could not open the folder", e))}>
            Show file
          </Button>
        </div>
      </div>
    </Drawer>
  );
}
