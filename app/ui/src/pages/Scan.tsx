import {
  CheckCircle2,
  ChevronRight,
  CircleStop,
  Eraser,
  FileWarning,
  KeyRound,
  type LucideIcon,
  Power,
  Radar,
  ScanLine,
  ShieldCheck,
  Sparkles,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Banner, Button, Code, Panel, ProgressBar, SevBadge } from "../components/ui";
import { api, errText } from "../lib/ipc";
import { cx, sevRank } from "../lib/format";
import { useApp } from "../lib/store";
import type { DefenderInfo, FindingView, Severity } from "../lib/types";

const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];

export function Scan() {
  const scan = useApp((s) => s.scan);
  const scanning = useApp((s) => s.scanning);
  const runScan = useApp((s) => s.runScan);
  const report = useApp((s) => s.cleanReport);
  const setReport = useApp((s) => s.setCleanReport);
  const confirm = useApp((s) => s.confirm);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);

  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [open, setOpen] = useState<number | null>(null);
  const [cleaning, setCleaning] = useState(false);
  const [postScan, setPostScan] = useState(true);

  useEffect(() => {
    setPicked(new Set(scan?.findings.filter((f) => f.recommended).map((f) => f.idx) ?? []));
  }, [scan]);

  const bySev = useMemo(() => {
    const m = new Map<Severity, FindingView[]>();
    for (const f of scan?.findings ?? []) m.set(f.severity, [...(m.get(f.severity) ?? []), f]);
    return m;
  }, [scan]);

  const toggle = (idx: number) =>
    setPicked((p) => {
      const n = new Set(p);
      if (n.has(idx)) n.delete(idx);
      else n.add(idx);
      return n;
    });

  const clean = async () => {
    const n = picked.size;
    const ok = await confirm({
      title: `Clean ${n} item${n === 1 ? "" : "s"}?`,
      body: (
        <>
          Every change is backed up first, so it can be restored by hand.
          {postScan ? " A Microsoft Defender quick scan runs afterwards (5–15 minutes, in the background)." : ""}
        </>
      ),
      confirm: "Clean now",
      danger: true,
    });
    if (!ok) return;
    setCleaning(true);
    try {
      const r = await api.runClean([...picked], false);
      setReport(r);
      const failed = r.results.filter((x) => !x.ok).length;
      toast({ kind: failed ? "warn" : "ok", title: failed ? `Cleaned with ${failed} failure(s)` : "Clean-up done", body: `Backup: ${r.backup_dir}` });
      void useApp.getState().runScan();
      if (postScan) void runDefender("post-clean");
    } catch (err) {
      fail("Clean-up failed", err);
    } finally {
      setCleaning(false);
    }
  };

  const findings = scan?.findings ?? [];
  const fixable = findings.filter((f) => f.fix).length;
  const worst = findings.reduce<Severity | null>((w, f) => (sevRank(f.severity) > sevRank(w) ? f.severity : w), null);

  return (
    <div className="flex flex-col gap-5">
      {/* Scanner hero */}
      <section className="glass relative flex items-center gap-8 overflow-hidden p-6">
        <div className="pointer-events-none absolute inset-y-0 right-0 w-1/2 bg-[radial-gradient(closest-side,var(--glow-1),transparent)]" aria-hidden />
        <RadarDisc active={scanning} />
        <div className="relative min-w-0 flex-1">
          <div className="eyebrow">Deep system scan</div>
          <h2 className="mt-1.5 text-[24px] leading-tight font-extrabold tracking-tight">
            {scanning
              ? "Scanning your PC…"
              : scan
                ? findings.length
                  ? `${findings.length} finding${findings.length === 1 ? "" : "s"}, ${fixable} fixable`
                  : "No infection traces found"
                : "Look for malware traces"}
          </h2>
          <p className="mt-2 max-w-xl text-[13px] leading-relaxed text-muted-foreground">
            Checks Defender, running processes, autoruns, scheduled tasks, startup folders, Win+R and PowerShell history,
            PowerShell logs, Deno loaders, temp scripts, proxy, hosts file, certificates, DNS and live connections.
          </p>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <Button variant="primary" size="lg" icon={Radar} busy={scanning} onClick={() => void runScan()}>
              {scan ? "Scan again" : "Start scan"}
            </Button>
            {worst ? <SevBadge severity={worst} /> : null}
          </div>
          {scanning ? (
            <div className="mt-4 max-w-md">
              <ProgressBar indeterminate />
            </div>
          ) : null}
        </div>
      </section>

      {scan?.malware_ran ? (
        <Banner tone="danger" title="Logs show malware already ran on this PC">
          Cleaning removes what it left behind, but anything it stole is gone. From another device: change passwords, sign out of all
          sessions, turn on 2FA, and rotate API keys, tokens and SSH keys. Then run a Defender Offline scan.
        </Banner>
      ) : null}

      {report ? <CleanReportView /> : null}

      <div className="grid grid-cols-12 gap-5">
        <div className="col-span-12 flex flex-col gap-3 xl:col-span-8">
          {scan && findings.length > 0 ? (
            <>
              <div className="glass flex flex-wrap items-center gap-3 px-4 py-3">
                <span className="text-[12.5px] text-muted-foreground">
                  <span className="font-semibold text-foreground">{picked.size}</span> selected
                </span>
                <Button size="sm" variant="ghost" onClick={() => setPicked(new Set(findings.filter((f) => f.recommended).map((f) => f.idx)))}>
                  Recommended
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setPicked(new Set(findings.filter((f) => f.fix).map((f) => f.idx)))}>
                  All fixable
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setPicked(new Set())}>
                  None
                </Button>
                <label className="ml-auto flex cursor-pointer items-center gap-2 text-[12px] text-muted-foreground">
                  <input type="checkbox" className="size-3.5 accent-[var(--primary)]" checked={postScan} onChange={(e) => setPostScan(e.target.checked)} />
                  Defender quick scan after
                </label>
                <Button variant="danger" icon={Eraser} busy={cleaning} disabled={picked.size === 0} onClick={() => void clean()}>
                  Clean selected
                </Button>
              </div>
              {SEVS.filter((s) => bySev.has(s)).map((sev) => (
                <div key={sev} className="flex flex-col gap-2">
                  <div className="flex items-center gap-2 px-1 pt-2">
                    <SevBadge severity={sev} />
                    <span className="text-[12px] text-muted-foreground">{bySev.get(sev)!.length}</span>
                  </div>
                  {bySev.get(sev)!.map((f, i) => (
                    <FindingRow key={f.idx} f={f} picked={picked.has(f.idx)} onPick={() => toggle(f.idx)} open={open === f.idx} onOpen={() => setOpen(open === f.idx ? null : f.idx)} delay={i * 30} />
                  ))}
                </div>
              ))}
            </>
          ) : scan ? (
            <section className="glass flex flex-col items-center gap-3 py-14 text-center">
              <span className="grid size-14 place-items-center rounded-2xl bg-ok/10 text-ok ring-1 ring-ok/25">
                <ShieldCheck className="size-7" aria-hidden />
              </span>
              <div className="text-[16px] font-bold">All clear</div>
              <p className="max-w-sm text-[12.5px] text-muted-foreground">No ClickFix, loader or persistence traces were found.</p>
            </section>
          ) : !scanning ? (
            <section className="glass flex flex-col items-center gap-3 py-14 text-center">
              <ScanLine className="size-8 text-muted-foreground" aria-hidden />
              <p className="max-w-sm text-[12.5px] text-muted-foreground">Run a scan to see findings here. Nothing is changed until you choose to clean.</p>
            </section>
          ) : (
            <div className="space-y-2">
              {[0, 1, 2, 3].map((i) => (
                <div key={i} className="skeleton h-16" />
              ))}
            </div>
          )}
        </div>
        <div className="col-span-12 xl:col-span-4">
          <DefenderPanel />
        </div>
      </div>
    </div>
  );
}

function RadarDisc({ active }: { active: boolean }) {
  return (
    <div className="relative grid size-40 shrink-0 place-items-center rounded-full border border-primary/25 bg-[radial-gradient(circle,var(--glow-1),transparent_70%)]">
      {[0.33, 0.66].map((s) => (
        <div key={s} className="absolute rounded-full border border-primary/15" style={{ inset: `${s * 50}%` }} aria-hidden />
      ))}
      <div className="absolute inset-0 grid place-items-center" aria-hidden>
        <div className="h-px w-full bg-primary/15" />
      </div>
      <div className="absolute inset-0 grid place-items-center" aria-hidden>
        <div className="h-full w-px bg-primary/15" />
      </div>
      <div
        className={cx("absolute inset-0 rounded-full", active ? "sweep" : "opacity-40")}
        style={{ background: "conic-gradient(from 0deg, transparent 0deg, transparent 290deg, color-mix(in oklab, var(--primary) 55%, transparent) 360deg)" }}
        aria-hidden
      />
      <span className="relative grid size-12 place-items-center rounded-full bg-brand shadow-[0_0_30px] shadow-primary/50">
        <Radar className="size-6 text-primary-foreground" aria-hidden />
      </span>
    </div>
  );
}

function FindingRow({ f, picked, onPick, open, onOpen, delay }: { f: FindingView; picked: boolean; onPick: () => void; open: boolean; onOpen: () => void; delay: number }) {
  return (
    <div className={cx("glass rise-in overflow-hidden transition-[border-color]", picked && "border-primary/35")} style={{ animationDelay: `${delay}ms` }}>
      <div className="flex items-center gap-3 px-4 py-3">
        <input
          type="checkbox"
          className="size-4 shrink-0 cursor-pointer accent-[var(--primary)] disabled:cursor-not-allowed"
          checked={picked}
          disabled={!f.fix}
          onChange={onPick}
          aria-label={`Select ${f.location}`}
        />
        <button type="button" onClick={onOpen} aria-expanded={open} className="flex min-w-0 flex-1 cursor-pointer items-center gap-3 text-left">
          <span className="w-20 shrink-0 font-mono text-[10.5px] tracking-wider text-muted-foreground uppercase">{f.area}</span>
          <div className="min-w-0 flex-1">
            <div className="truncate text-[13px] font-semibold">{f.location}</div>
            <div className="truncate text-[12px] text-muted-foreground">{f.reason}</div>
          </div>
          {f.recommended ? <span className="hidden rounded-md bg-primary/10 px-1.5 py-0.5 text-[10.5px] font-semibold text-primary ring-1 ring-primary/20 md:inline">Recommended</span> : null}
          <ChevronRight className={cx("size-4 shrink-0 text-muted-foreground transition-transform duration-200", open && "rotate-90")} aria-hidden />
        </button>
      </div>
      {open ? (
        <div className="fade-in flex flex-col gap-2 border-t border-border px-4 py-3">
          {f.evidence ? (
            <>
              <div className="eyebrow">Evidence</div>
              <Code>{f.evidence}</Code>
            </>
          ) : null}
          <div className="flex flex-wrap items-center gap-2 text-[12px]">
            <span className="text-muted-foreground">Fix: </span>
            {f.fix ? (
              f.fix
            ) : f.area === "secrets" ? (
              <Button size="sm" variant="subtle" icon={KeyRound} onClick={() => useApp.getState().setPage("secrets")}>
                Protect with ClickGuard Vault
              </Button>
            ) : (
              "No automatic fix — review it by hand."
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}

function CleanReportView() {
  const report = useApp((s) => s.cleanReport)!;
  const setReport = useApp((s) => s.setCleanReport);
  const def = useApp((s) => s.defenderScan);
  const failed = report.results.filter((r) => !r.ok);
  return (
    <Panel
      eyebrow="Clean-up report"
      title={failed.length ? `${report.results.length - failed.length} done, ${failed.length} failed` : `${report.results.length} item(s) cleaned`}
      icon={Sparkles}
      actions={<Button size="sm" variant="ghost" onClick={() => setReport(null)}>Dismiss</Button>}
    >
      <ul className="flex flex-col gap-1.5">
        {report.results.map((r, i) => (
          <li key={i} className="flex items-start gap-2 text-[12.5px]">
            {r.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" aria-hidden /> : <XCircle className="mt-0.5 size-4 shrink-0 text-sev-critical" aria-hidden />}
            <div className="min-w-0">
              <div>{r.action}</div>
              {r.error ? <div className="text-[11.5px] text-sev-critical">{r.error}</div> : null}
            </div>
          </li>
        ))}
      </ul>
      <div className="mt-3 text-[11.5px] text-muted-foreground">
        Backup: <span className="selectable font-mono">{report.backup_dir}</span>
      </div>
      {failed.length ? <div className="mt-2 text-[12px] text-sev-medium">Some fixes need administrator rights. Restart as administrator and clean again.</div> : null}
      {def?.kind === "post-clean" ? (
        <div className="mt-4 rounded-xl border border-border bg-fg/[0.02] p-3">
          <div className="mb-2 flex items-center justify-between text-[12px]">
            <span className="font-semibold">Defender quick scan running…</span>
            <Elapsed since={def.started} />
          </div>
          <ProgressBar indeterminate />
        </div>
      ) : null}
    </Panel>
  );
}

function Elapsed({ since }: { since: number }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);
  const s = Math.round((now - since) / 1000);
  return <span className="tabular font-mono text-[11.5px] text-muted-foreground">{`${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`}</span>;
}

/** Run a Defender scan from anywhere; only one at a time. */
async function runDefender(kind: "quick" | "full" | "post-clean") {
  const st = useApp.getState();
  if (st.defenderScan) {
    st.toast({ kind: "info", title: "A Defender scan is already running" });
    return;
  }
  st.setDefenderScan({ kind, started: Date.now() });
  st.setDefenderStopRequested(false);
  try {
    const threats = await api.defenderScan(kind === "full" ? "full" : "quick");
    st.toast({
      kind: threats.length ? "warn" : "ok",
      title: threats.length ? `Defender found ${threats.length} threat(s)` : "Defender scan finished: no threats",
      body: threats.map((t) => t.Name).join(", ") || undefined,
    });
  } catch (err) {
    const s = useApp.getState();
    // A cancelled Start-MpScan fails with "Errors were encountered…": that is the Stop, not an error.
    if (s.defenderStopRequested && /error|cancel|stop/i.test(errText(err))) {
      s.toast({ kind: "info", title: "Defender scan stopped" });
    } else {
      s.fail("Defender scan failed", err);
    }
  } finally {
    useApp.getState().setDefenderScan(null);
    useApp.getState().setDefenderStopRequested(false);
  }
}

function DefenderPanel() {
  const def = useApp((s) => s.defenderScan);
  const confirm = useApp((s) => s.confirm);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const [info, setInfo] = useState<DefenderInfo | null>(null);
  const [stopping, setStopping] = useState(false);

  const load = useCallback(() => {
    api.defenderStatus().then(setInfo).catch(() => {});
  }, []);
  useEffect(() => {
    load();
  }, [load, def]);

  const stop = async () => {
    setStopping(true);
    useApp.getState().setDefenderStopRequested(true);
    try {
      await api.defenderCancel();
      toast({ kind: "ok", title: "Defender scan stopped" });
      if (!useApp.getState().defenderScan) useApp.getState().setDefenderStopRequested(false);
    } catch (err) {
      useApp.getState().setDefenderStopRequested(false);
      fail("Could not stop the scan", err);
    } finally {
      setStopping(false);
    }
  };

  const offline = async () => {
    const ok = await confirm({
      title: "Restart now for an Offline scan?",
      body: "Windows restarts right away and Defender scans for about 15 minutes before Windows loads — it can find rootkits that hide while Windows runs. Save your work first.",
      confirm: "Restart and scan",
      danger: true,
    });
    if (!ok) return;
    api.defenderOffline().catch((e) => fail("Could not start the Offline scan", e));
  };

  const s = info?.status;
  const rows: Array<[string, string, boolean | undefined, LucideIcon]> = [
    ["Antivirus", s ? (s.Av ? "On" : "Off") : "—", s?.Av, ShieldCheck],
    ["Real-time protection", s ? (s.Rtp ? "On" : "Off") : "—", s?.Rtp, ShieldCheck],
    ["Signatures", s ? `${s.Age} day(s) old` : "—", s ? s.Age <= 2 : undefined, FileWarning],
  ];
  return (
    <Panel eyebrow="Microsoft Defender" title="Antivirus scans" icon={ShieldCheck}>
      <ul className="flex flex-col gap-2">
        {rows.map(([k, v, good, Icon]) => (
          <li key={k} className="flex items-center gap-3 rounded-xl border border-border bg-fg/[0.02] px-3 py-2">
            <Icon className="size-4 text-muted-foreground" aria-hidden />
            <span className="flex-1 text-[12.5px]">{k}</span>
            <span className={cx("text-[12.5px] font-semibold", good === undefined ? "" : good ? "text-ok" : "text-sev-high")}>{v}</span>
          </li>
        ))}
      </ul>
      {info?.threats.length ? (
        <div className="mt-3 flex flex-col gap-1.5">
          <div className="eyebrow">Active threats</div>
          {info.threats.map((t) => (
            <div key={t.Id} className="rounded-lg border border-sev-critical/25 bg-sev-critical/[0.06] px-3 py-2 text-[12px]">
              <div className="font-semibold">{t.Name}</div>
              {t.Res ? <div className="selectable truncate font-mono text-[10.5px] text-muted-foreground">{t.Res}</div> : null}
            </div>
          ))}
        </div>
      ) : null}

      {def ? (
        <div className="mt-4 rounded-xl border border-primary/25 bg-primary/[0.05] p-3">
          <div className="mb-2 flex items-center justify-between text-[12px]">
            <span className="font-semibold">{def.kind === "full" ? "Full scan" : "Quick scan"} running…</span>
            <Elapsed since={def.started} />
          </div>
          <ProgressBar indeterminate />
          <p className="mt-2 text-[11px] text-muted-foreground">{def.kind === "full" ? "A full scan takes hours and uses a lot of CPU." : "Usually 5–15 minutes."}</p>
        </div>
      ) : null}

      <div className="mt-4 grid grid-cols-2 gap-2">
        <Button variant="primary" disabled={!!def} onClick={() => void runDefender("quick")}>
          Quick scan
        </Button>
        <Button variant="subtle" disabled={!!def} onClick={() => void runDefender("full")}>
          Full scan
        </Button>
        <Button variant="outline" icon={CircleStop} busy={stopping} onClick={() => void stop()}>
          Stop running scan
        </Button>
        <Button variant="ghost" icon={Power} onClick={() => void offline()}>
          Offline scan…
        </Button>
      </div>
    </Panel>
  );
}
