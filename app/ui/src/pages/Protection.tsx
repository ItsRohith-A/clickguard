import { CheckCircle2, Fingerprint, KeyRound, type LucideIcon, MinusCircle, Power, ScrollText, ShieldHalf, SquareTerminal, XCircle, Zap } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { Banner, Button, Panel, Switch } from "../components/ui";
import { api } from "../lib/ipc";
import { cx } from "../lib/format";
import { useApp } from "../lib/store";
import type { GuardConfig, HardenStep, TripwireInfo, WatchStatus } from "../lib/types";

export function Protection() {
  const status = useApp((s) => s.status);
  const setGuard = useApp((s) => s.setGuard);
  const refreshStatus = useApp((s) => s.refreshStatus);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const confirm = useApp((s) => s.confirm);

  const [trip, setTrip] = useState<TripwireInfo | null>(null);
  const [watch, setWatch] = useState<WatchStatus | null>(null);
  const [tripBusy, setTripBusy] = useState(false);
  const [steps, setSteps] = useState<HardenStep[] | null>(null);
  const [hardenBusy, setHardenBusy] = useState<string | null>(null);

  const loadTrip = useCallback(() => {
    api.tripwireStatus().then(setTrip).catch(() => {});
    api.secretsWatchStatus().then(setWatch).catch(() => {});
  }, []);
  useEffect(() => loadTrip(), [loadTrip]);

  if (!status) return <div className="skeleton h-96" />;
  const g = status.guard;
  const h = status.harden;
  const isAdmin = h.is_admin;

  const guardRows: Array<{ key: keyof GuardConfig; title: string; desc: string; icon: LucideIcon; admin?: boolean }> = [
    { key: "clipboard", title: "Clipboard guard", desc: "Swaps a pasted ClickFix command for a harmless warning line and restores crypto addresses a clipper replaced.", icon: ScrollText },
    { key: "process", title: "Process guard", desc: "Checks every new shell and any program started from a user folder against the ClickFix rules.", icon: SquareTerminal },
    { key: "kill", title: "Stop malicious processes", desc: "Ends the whole process tree of a critical detection (programs already running at start are only reported).", icon: Zap },
    { key: "network", title: "Network monitor", desc: "Scores every outbound connection: exfiltration channels, Tor and RAT ports, threat intel, unsigned programs.", icon: Power },
    { key: "autoblock", title: "Auto-block critical connections", desc: "Firewall-blocks and ends programs behind new critical connections.", icon: ShieldHalf, admin: true },
  ];

  const tripArmed = !!trip?.status.enabled;

  const setTripwire = async (on: boolean) => {
    setTripBusy(true);
    try {
      if (on) {
        const n = await api.tripwireSet(true);
        await setGuard({ tripwire: true });
        toast({ kind: "ok", title: `Tripwire armed on ${n} credential stores` });
      } else {
        await setGuard({ tripwire: false });
        await api.tripwireSet(false);
        toast({ kind: "info", title: "Tripwire disarmed" });
      }
    } catch (err) {
      fail("Tripwire change failed", err);
    } finally {
      setTripBusy(false);
      loadTrip();
    }
  };

  const harden = async (key: "run" | "log" | "auto", apply: boolean) => {
    if (key === "run" && apply) {
      const ok = await confirm({
        title: "Block the Win+R Run dialog?",
        body: "ClickFix scams need Win+R. With it blocked, Windows shows a “Restrictions” message instead. You can undo this here at any time.",
        confirm: "Block Win+R",
      });
      if (!ok) return;
    }
    setHardenBusy(`${key}-${apply}`);
    try {
      const args: [boolean, boolean, boolean] = [key === "run", key === "log", key === "auto"];
      const r = apply ? await api.applyHarden(...args) : await api.revertHarden(...args);
      setSteps(r);
      const bad = r.find((s) => s.status !== "ok");
      if (bad) toast({ kind: "warn", title: bad.name, body: bad.detail });
      else toast({ kind: "ok", title: r[0]?.name ?? "Done" });
      void refreshStatus();
    } catch (err) {
      fail("Hardening step failed", err);
    } finally {
      setHardenBusy(null);
    }
  };

  const hardenRows: Array<{ key: "run" | "log" | "auto"; title: string; desc: string; on: boolean; admin?: boolean }> = [
    { key: "run", title: "Block Win+R", desc: "Removes the Run dialog ClickFix pages tell you to open. Strongest single fix.", on: h.run_dialog_blocked },
    { key: "log", title: "PowerShell script logging", desc: "Records every PowerShell script block (event 4104) so scans can see what ran.", on: h.script_logging, admin: true },
    { key: "auto", title: "Start at login", desc: "Starts ClickGuard hidden in the tray when you sign in.", on: !!h.autostart },
  ];

  return (
    <div className="grid grid-cols-12 gap-5">
      <Panel className="col-span-12 xl:col-span-7" eyebrow="Real-time" title="Protection layers" icon={ShieldHalf}>
        <ul className="flex flex-col divide-y divide-border">
          {guardRows.map((r) => {
            const on = g[r.key];
            const disabled = !!r.admin && !isAdmin;
            return (
              <li key={r.key} className="flex items-center gap-4 py-3.5">
                <span className={cx("grid size-9 shrink-0 place-items-center rounded-xl ring-1", on ? "bg-primary/12 text-primary ring-primary/25" : "bg-fg/[0.05] text-muted-foreground ring-border")}>
                  <r.icon className="size-[18px]" aria-hidden />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-[13.5px] font-semibold">
                    {r.title}
                    {r.admin ? <span className="rounded bg-fg/[0.06] px-1.5 py-px font-mono text-[9.5px] tracking-wider text-muted-foreground uppercase">Admin</span> : null}
                  </div>
                  <p className="mt-0.5 text-[12px] leading-relaxed text-muted-foreground">{r.desc}</p>
                </div>
                <Switch checked={on} onChange={(v) => void setGuard({ [r.key]: v })} label={r.title} disabled={disabled} />
              </li>
            );
          })}
          <li className="flex items-center gap-4 py-3.5">
            <span
              className={cx(
                "grid size-9 shrink-0 place-items-center rounded-xl ring-1",
                tripArmed && g.tripwire ? "bg-primary/12 text-primary ring-primary/25" : "bg-fg/[0.05] text-muted-foreground ring-border",
              )}
            >
              <KeyRound className="size-[18px]" aria-hidden />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2 text-[13.5px] font-semibold">
                Secret files
                <span className="rounded bg-fg/[0.06] px-1.5 py-px font-mono text-[9.5px] tracking-wider text-muted-foreground uppercase">Admin</span>
              </div>
              <p className="mt-0.5 text-[12px] leading-relaxed text-muted-foreground">
                Audits reads of {watch?.watched_secrets ?? 0} plaintext secret file(s) and {watch?.decoy_count ?? 0} decoy(s), catching unsigned readers and 60s stealer sweeps.
              </p>
            </div>
            <Button size="sm" variant="outline" onClick={() => useApp.getState().setPage("secrets")}>
              Open Secrets
            </Button>
          </li>
        </ul>
      </Panel>

      <Panel
        className="col-span-12 xl:col-span-5"
        eyebrow="Credential tripwire"
        title={tripArmed && g.tripwire ? "Armed" : tripArmed || g.tripwire ? "Half on" : "Off"}
        icon={KeyRound}
        actions={<Switch checked={tripArmed && g.tripwire} onChange={(v) => void setTripwire(v)} label="Credential tripwire" disabled={!isAdmin || tripBusy} />}
      >
        {!isAdmin ? (
          <Banner tone="info" title="Needs administrator">
            Auditing file reads and the Security log is admin-only. Use “Run as admin” at the top.
          </Banner>
        ) : tripArmed !== g.tripwire ? (
          <Banner tone="warn" title="Only one half is on" action={<Button size="sm" onClick={() => void setTripwire(true)}>Fix</Button>}>
            The files are {tripArmed ? "armed" : "not armed"} but the watcher is {g.tripwire ? "on" : "off"}.
          </Banner>
        ) : null}
        <p className="mt-3 text-[12px] leading-relaxed text-muted-foreground">
          Infostealers all read the same files: browser passwords and cookies, Discord and Telegram sessions, crypto wallets.
          Any reader that isn't the owning, validly signed app raises a critical alert — and with “Stop malicious processes” on,
          it is ended and blocked from the internet.
        </p>
        <div className="mt-3 max-h-64 overflow-y-auto rounded-xl border border-border">
          {(trip?.targets ?? []).map((t) => (
            <div key={t.path} className="flex items-center gap-2 border-b border-border/60 px-3 py-2 last:border-0">
              <Fingerprint className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />
              <div className="min-w-0">
                <div className="truncate text-[12px] font-medium">{t.what}</div>
                <div className="selectable truncate font-mono text-[10px] text-muted-foreground">{t.path}</div>
              </div>
            </div>
          ))}
          {trip && trip.targets.length === 0 ? <div className="px-3 py-4 text-[12px] text-muted-foreground">No credential stores found on this PC.</div> : null}
          {!trip ? <div className="skeleton m-2 h-20" /> : null}
        </div>
      </Panel>

      <Panel className="col-span-12 xl:col-span-7" eyebrow="Hardening" title="Close the doors ClickFix uses" icon={ShieldHalf}>
        <ul className="flex flex-col gap-3">
          {hardenRows.map((r) => (
            <li key={r.key} className="flex items-center gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              {r.on ? <CheckCircle2 className="size-5 shrink-0 text-ok" aria-hidden /> : <MinusCircle className="size-5 shrink-0 text-muted-foreground" aria-hidden />}
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 text-[13px] font-semibold">
                  {r.title}
                  <span className={cx("text-[11px] font-semibold", r.on ? "text-ok" : "text-muted-foreground")}>{r.on ? "On" : "Off"}</span>
                </div>
                <p className="mt-0.5 text-[12px] text-muted-foreground">{r.desc}</p>
              </div>
              {r.on ? (
                <Button size="sm" variant="ghost" busy={hardenBusy === `${r.key}-false`} disabled={!!r.admin && !isAdmin} onClick={() => void harden(r.key, false)}>
                  Undo
                </Button>
              ) : (
                <Button size="sm" variant="primary" busy={hardenBusy === `${r.key}-true`} disabled={!!r.admin && !isAdmin} onClick={() => void harden(r.key, true)}>
                  Turn on
                </Button>
              )}
            </li>
          ))}
        </ul>
        {steps ? (
          <ul className="mt-3 flex flex-col gap-1">
            {steps.map((s, i) => (
              <li key={i} className="flex items-start gap-2 text-[12px]">
                {s.status === "ok" ? <CheckCircle2 className="mt-0.5 size-3.5 text-ok" aria-hidden /> : <XCircle className="mt-0.5 size-3.5 text-sev-high" aria-hidden />}
                <span>
                  <span className="font-medium">{s.name}</span> <span className="text-muted-foreground">— {s.status}{s.detail ? `: ${s.detail}` : ""}</span>
                </span>
              </li>
            ))}
          </ul>
        ) : null}
      </Panel>

      <Panel className="col-span-12 xl:col-span-5" eyebrow="Tamper watch" title="System settings baseline" icon={Fingerprint}>
        <p className="text-[12px] leading-relaxed text-muted-foreground">
          Every 2 minutes ClickGuard compares proxy settings, the hosts file, root certificates, DNS servers, Defender exclusions and
          services with a known-good baseline. After you change one of those on purpose, accept the current state so it stops alerting.
        </p>
        <Button
          className="mt-4"
          variant="subtle"
          icon={CheckCircle2}
          onClick={async () => {
            const ok = await confirm({
              title: "Accept the current settings as known-good?",
              body: "Only do this when you made the recent changes yourself. Malware changes these settings too.",
              confirm: "Accept baseline",
            });
            if (!ok) return;
            api
              .acceptBaseline()
              .then(() => toast({ kind: "ok", title: "Baseline accepted" }))
              .catch((e) => fail("Could not accept the baseline", e));
          }}
        >
          Accept current state
        </Button>
      </Panel>
    </div>
  );
}
