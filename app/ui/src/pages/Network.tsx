import { BadgeCheck, BadgeX, Ban, Database, Globe2, Layers, Pause, Play, RefreshCw, ShieldOff, Trash2, Wifi } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Banner, Button, Code, Drawer, Empty, IconButton, Panel, SearchInput, Segmented, SevBadge, Switch } from "../components/ui";
import { api } from "../lib/ipc";
import { cx, fmtAgo, fmtNum, fmtTime, isProtectedProgram, sevRank } from "../lib/format";
import { useApp } from "../lib/store";
import type { Conn, FirewallRule } from "../lib/types";

type Min = "all" | "medium" | "high";

export function Network() {
  const status = useApp((s) => s.status);
  const fail = useApp((s) => s.fail);
  const toast = useApp((s) => s.toast);
  const refreshStatus = useApp((s) => s.refreshStatus);

  const [conns, setConns] = useState<Conn[]>([]);
  const [min, setMin] = useState<Min>("all");
  const [q, setQ] = useState("");
  const [paused, setPaused] = useState(false);
  const [grouped, setGrouped] = useState(false);
  const [sel, setSel] = useState<Conn | null>(null);
  const [rules, setRules] = useState<FirewallRule[] | null>(null);
  const [intelBusy, setIntelBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setConns(await api.netConnections(null, 600));
    } catch (err) {
      fail("Could not read connections", err);
    }
  }, [fail]);

  const loadRules = useCallback(async () => {
    try {
      setRules(await api.firewallList());
    } catch {
      setRules([]);
    }
  }, []);

  useEffect(() => {
    void load();
    void loadRules();
  }, [load, loadRules]);

  useEffect(() => {
    if (paused) return;
    const id = window.setInterval(() => void load(), 2500);
    return () => window.clearInterval(id);
  }, [paused, load]);

  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase();
    const floor = min === "high" ? 2 : min === "medium" ? 1 : -1;
    return conns.filter(
      (c) =>
        sevRank(c.severity) >= floor &&
        (!s ||
          c.process.toLowerCase().includes(s) ||
          c.remote_ip.includes(s) ||
          (c.domain ?? "").toLowerCase().includes(s) ||
          c.path.toLowerCase().includes(s) ||
          String(c.remote_port) === s),
    );
  }, [conns, min, q]);

  const groups = useMemo(() => {
    const m = new Map<string, Conn[]>();
    for (const c of filtered) {
      const k = c.path || c.process;
      m.set(k, [...(m.get(k) ?? []), c]);
    }
    return [...m.entries()]
      .map(([k, list]) => ({ key: k, list, worst: list.reduce((w, c) => Math.max(w, sevRank(c.severity)), -1) }))
      .sort((a, b) => b.worst - a.worst || b.list.length - a.list.length);
  }, [filtered]);

  const counts = {
    all: conns.length,
    medium: conns.filter((c) => sevRank(c.severity) >= 1).length,
    high: conns.filter((c) => sevRank(c.severity) >= 2).length,
  };

  const updateIntel = async () => {
    setIntelBusy(true);
    try {
      const r = await api.intelUpdate();
      const errors = r.sources.filter((s) => s.error);
      toast({
        kind: errors.length ? "warn" : "ok",
        title: errors.length ? "Some feeds failed to update" : "Threat intel updated",
        body: errors.length ? errors.map((e) => `${e.name}: ${e.error}`).join("\n") : `${fmtNum(r.bad_ips)} IPs, ${fmtNum(r.bad_domains)} domains`,
      });
      void refreshStatus();
    } catch (err) {
      fail("Threat intel update failed", err);
    } finally {
      setIntelBusy(false);
    }
  };

  return (
    <div className="grid h-full min-h-0 grid-cols-12 gap-5">
      <section className="glass col-span-12 flex min-h-[420px] flex-col overflow-hidden xl:col-span-8">
        <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
          <Segmented<Min>
            label="Minimum severity"
            value={min}
            onChange={setMin}
            options={[
              { value: "all", label: "All", count: counts.all },
              { value: "medium", label: "Medium+", count: counts.medium },
              { value: "high", label: "High+", count: counts.high },
            ]}
          />
          <SearchInput className="min-w-40 flex-1" placeholder="Program, domain, IP, port…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search connections" />
          <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
            <Switch checked={grouped} onChange={setGrouped} label="Group by program" />
            <Layers className="size-3.5" aria-hidden /> Group
          </label>
          <Button size="md" variant={paused ? "primary" : "subtle"} icon={paused ? Play : Pause} onClick={() => setPaused((p) => !p)}>
            {paused ? "Resume" : "Pause"}
          </Button>
        </div>
        <div className="flex items-center gap-2 border-b border-border/70 px-4 py-2 text-[11.5px] text-muted-foreground">
          <span className={cx("live-dot", paused ? "text-sev-medium" : "text-ok")} aria-hidden />
          {paused ? "Paused" : "Live · updates every 2.5 s"}
          <span className="mx-1">·</span>
          {status?.dns_live ? "Live DNS names" : "Names from DNS cache (run as admin for live DNS)"}
        </div>

        <div className="min-h-0 flex-1 overflow-auto">
          {filtered.length === 0 ? (
            <Empty
              icon={status?.guard.network ? Wifi : ShieldOff}
              title={status?.guard.network ? (conns.length ? "No connections match" : "Waiting for connections…") : "Network monitor is off"}
              body={status?.guard.network ? "New outbound connections appear here as they open." : "Turn it on from the Overview page."}
            />
          ) : grouped ? (
            <ul className="divide-y divide-border/70">
              {groups.map((g) => {
                const first = g.list[0]!;
                const worst = g.list.find((c) => sevRank(c.severity) === g.worst)?.severity ?? null;
                return (
                  <li key={g.key}>
                    <button type="button" onClick={() => setSel(first)} className="flex w-full cursor-pointer items-center gap-3 px-4 py-2.5 text-left hover:bg-fg/[0.04]">
                      <SevBadge severity={worst} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[12.5px] font-semibold">{first.process}</div>
                        <div className="truncate font-mono text-[10.5px] text-muted-foreground">{first.path}</div>
                      </div>
                      <span className="tabular rounded-md bg-fg/[0.06] px-2 py-0.5 font-mono text-[11px]">{g.list.length}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <table className="w-full border-separate border-spacing-0 text-[12.5px]">
              <thead className="sticky top-0 z-10 bg-card/95 text-left text-[11px] tracking-wide text-muted-foreground uppercase backdrop-blur">
                <tr className="[&>th]:border-b [&>th]:border-border [&>th]:px-3 [&>th]:py-2.5 [&>th]:font-medium">
                  <th className="w-[72px] pl-4">Time</th>
                  <th className="w-[100px]">Risk</th>
                  <th>Program</th>
                  <th>Destination</th>
                  <th className="w-16">Port</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((c, i) => (
                  <tr
                    key={`${c.time}-${c.pid}-${c.remote_ip}-${c.remote_port}-${i}`}
                    tabIndex={0}
                    onClick={() => setSel(c)}
                    onKeyDown={(e) => e.key === "Enter" && setSel(c)}
                    className={cx(
                      "cursor-pointer hover:bg-fg/[0.04] [&>td]:border-b [&>td]:border-border/60 [&>td]:px-3 [&>td]:py-2",
                      c.severity === "Critical" && "bg-sev-critical/[0.05]",
                    )}
                  >
                    <td className="tabular pl-4 font-mono text-[11px] text-muted-foreground">{fmtTime(c.time)}</td>
                    <td>
                      <SevBadge severity={c.severity} />
                    </td>
                    <td className="max-w-0">
                      <div className="truncate font-semibold">{c.process}</div>
                      {c.reasons[0] ? <div className="truncate text-[11px] text-muted-foreground">{c.reasons[0]}</div> : null}
                    </td>
                    <td className="max-w-0">
                      <div className="truncate">{c.domain ?? <span className="font-mono text-[11.5px]">{c.remote_ip}</span>}</div>
                      {c.domain ? <div className="truncate font-mono text-[10.5px] text-muted-foreground">{c.remote_ip}</div> : null}
                    </td>
                    <td className="tabular font-mono text-[11.5px]">{c.remote_port}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      <div className="col-span-12 flex min-h-0 flex-col gap-5 xl:col-span-4">
        <Panel
          eyebrow="Threat intel"
          title={`${fmtNum((status?.intel.bad_ips ?? 0) + (status?.intel.bad_domains ?? 0))} indicators`}
          icon={Database}
          actions={<IconButton label="Update threat intel now" icon={RefreshCw} onClick={() => void updateIntel()} disabled={intelBusy} className={intelBusy ? "animate-spin" : ""} />}
        >
          <ul className="flex flex-col gap-2">
            {(status?.intel.sources ?? []).map((s) => (
              <li key={s.name} className="flex items-center gap-3 rounded-xl border border-border bg-fg/[0.02] px-3 py-2">
                {s.error ? <BadgeX className="size-4 text-sev-high" aria-hidden /> : <BadgeCheck className="size-4 text-ok" aria-hidden />}
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[12.5px] font-semibold">{s.name}</div>
                  <div className="truncate text-[11px] text-muted-foreground">{s.error ?? `updated ${fmtAgo(s.updated)}`}</div>
                </div>
                <span className="tabular font-mono text-[11.5px]">{fmtNum(s.entries)}</span>
              </li>
            ))}
            {!status?.intel.sources.length ? <li className="text-[12px] text-muted-foreground">Feeds download in the background when the monitor runs.</li> : null}
          </ul>
        </Panel>

        <Panel eyebrow="Windows Firewall" title="Blocked by ClickGuard" icon={Ban} className="min-h-0 flex-1" bodyClassName="overflow-y-auto">
          {rules === null ? (
            <div className="skeleton h-16" />
          ) : rules.length === 0 ? (
            <div className="py-4 text-[12.5px] text-muted-foreground">Nothing blocked. Open a connection or a process to block it.</div>
          ) : (
            <ul className="flex flex-col gap-2">
              {rules.map((r) => (
                <li key={r.i} className="flex items-center gap-2 rounded-xl border border-border bg-fg/[0.02] py-1.5 pr-1.5 pl-3">
                  <ShieldOff className="size-3.5 shrink-0 text-sev-high" aria-hidden />
                  <span className="min-w-0 flex-1 truncate text-[12px]">{r.n}</span>
                  <IconButton
                    label={`Remove rule ${r.n}`}
                    icon={Trash2}
                    onClick={() =>
                      api
                        .firewallRemove(r.i)
                        .then(() => {
                          toast({ kind: "ok", title: "Firewall rule removed" });
                          void loadRules();
                        })
                        .catch((e) => fail("Could not remove the rule", e))
                    }
                  />
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <ConnDrawer c={sel} onClose={() => setSel(null)} onBlocked={() => void loadRules()} />
    </div>
  );
}

function ConnDrawer({ c, onClose, onBlocked }: { c: Conn | null; onClose: () => void; onBlocked: () => void }) {
  const confirm = useApp((s) => s.confirm);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const [busy, setBusy] = useState<string | null>(null);
  if (!c) return null;

  const block = async (kind: "program" | "ip") => {
    const ok = await confirm({
      title: kind === "program" ? `Block ${c.process} from the internet?` : `Block all traffic to ${c.remote_ip}?`,
      body: "A Windows Firewall rule is added in the ClickGuard group. Remove it any time from this page.",
      confirm: "Block",
      danger: true,
    });
    if (!ok) return;
    setBusy(kind);
    try {
      const name = kind === "program" ? await api.firewallBlock(c.path, null) : await api.firewallBlock(null, c.remote_ip);
      toast({ kind: "ok", title: "Blocked", body: name });
      onBlocked();
    } catch (err) {
      fail("Could not block", err);
    } finally {
      setBusy(null);
    }
  };
  const canBlockProgram = !!c.path && !isProtectedProgram(c.path);

  return (
    <Drawer
      open
      onClose={onClose}
      title={
        <div className="flex items-center gap-3">
          <span className="grid size-8 place-items-center rounded-lg bg-primary/10 text-primary ring-1 ring-primary/20">
            <Globe2 className="size-4" aria-hidden />
          </span>
          <div className="min-w-0">
            <div className="truncate text-[15px] font-bold">{c.domain ?? c.remote_ip}</div>
            <div className="font-mono text-[11px] text-muted-foreground">
              {c.process} · port {c.remote_port}
            </div>
          </div>
          <SevBadge severity={c.severity} />
        </div>
      }
    >
      <div className="flex flex-col gap-5">
        {c.reasons.length ? (
          <ul className="flex flex-col gap-1.5">
            {c.reasons.map((r, i) => (
              <li key={i} className="selectable rounded-lg border border-sev-high/25 bg-sev-high/[0.06] px-3 py-2 text-[12.5px]">
                {r}
              </li>
            ))}
          </ul>
        ) : (
          <Banner tone="ok" title="Nothing suspicious about this connection" />
        )}
        {c.action ? <Banner tone="info" title="Automatic action">{c.action}</Banner> : null}
        <dl className="grid grid-cols-2 gap-3 text-[12.5px]">
          {[
            ["Seen", fmtTime(c.time)],
            ["PID", String(c.pid)],
            ["Remote IP", c.remote_ip],
            ["Signature", c.signed === null ? "not checked" : c.signed ? "valid" : "unsigned"],
            ...(c.first_seen_label ? [["Program first seen", c.first_seen_label]] : []),
          ].map(([k, v]) => (
            <div key={k} className="rounded-xl border border-border bg-fg/[0.02] px-3 py-2.5">
              <dt className="eyebrow">{k}</dt>
              <dd className="selectable mt-1 font-mono text-[12.5px]">{v}</dd>
            </div>
          ))}
        </dl>
        <div className="flex flex-col gap-1.5">
          <div className="eyebrow">Program</div>
          <Code>{c.path || c.process}</Code>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="danger" icon={ShieldOff} busy={busy === "program"} disabled={!canBlockProgram} onClick={() => void block("program")}>
            Block program
          </Button>
          <Button variant="subtle" icon={Ban} busy={busy === "ip"} onClick={() => void block("ip")}>
            Block this IP
          </Button>
        </div>
        {!canBlockProgram && c.path ? <p className="text-[11.5px] text-muted-foreground">Windows and Defender programs can't be blocked; block the IP instead.</p> : null}
      </div>
    </Drawer>
  );
}
