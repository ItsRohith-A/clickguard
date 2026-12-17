import { CheckCircle2, ChevronLeft, ChevronRight, FolderSearch, KeyRound, ShieldCheck, ShieldHalf, Terminal, X } from "lucide-react";
import { useState } from "react";

import { cx } from "../lib/format";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import { Button, IconButton } from "./ui";

const STEPS = [
  {
    id: "harden",
    title: "1. Windows hardening & autostart",
    icon: ShieldHalf,
    desc: "Blocks the Win+R Run dialog (the #1 ClickFix attack vector) and optionally starts ClickGuard hidden in the system tray when you sign in.",
    changes: "Writes only standard HKCU policies (`NoRun`) and HKCU Run entry; reversible anytime on Protection or Settings.",
  },
  {
    id: "cli",
    title: "2. Install the clickguard CLI command",
    icon: Terminal,
    desc: "Places `clickguard.exe` in your user PATH and links it inside `%LOCALAPPDATA%\\Microsoft\\WindowsApps` so `clickguard run -- ...` works in every terminal.",
    changes: "Adds `%LOCALAPPDATA%\\clickguard\\bin` to HKCU Environment PATH and removes cleanly on uninstall.",
  },
  {
    id: "roots",
    title: "3. Scan folders for plaintext secrets",
    icon: FolderSearch,
    desc: "Checks configured developer directories for exposed `.env` files, private keys, and credentials.",
    changes: "Read-only scan of dev folders (never reads Windows or Program Files; excludes binaries and node_modules).",
  },
  {
    id: "decoys",
    title: "4. Arm decoys & ransomware canaries",
    icon: KeyRound,
    desc: "Creates hidden credential decoys and canary documents in Documents/Desktop/Pictures to catch infostealers and mass encryption early.",
    changes: "Creates only synthetic ClickGuard-marked files; never overwrites or alters existing user files.",
  },
  {
    id: "admin",
    title: "5. Optional administrator elevation",
    icon: ShieldCheck,
    desc: "Live Kernel process ETW, ETW DNS names, Credential Tripwire SACLs, and Windows Firewall blocking require Administrator rights.",
    changes: "Relaunches ClickGuard with a standard Windows UAC prompt; you can stay Standard User if preferred.",
  },
] as const;

export function OnboardingWizard() {
  const open = useApp((s) => s.wizardOpen);
  const setOpen = useApp((s) => s.setWizardOpen);
  const status = useApp((s) => s.status);
  const refreshStatus = useApp((s) => s.refreshStatus);
  const scanSecrets = useApp((s) => s.scanSecrets);
  const setGuard = useApp((s) => s.setGuard);
  const setPage = useApp((s) => s.setPage);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);

  const [idx, setIdx] = useState(0);
  const [busy, setBusy] = useState(false);
  const [doneSteps, setDoneSteps] = useState<Record<string, boolean>>({});

  if (!open) return null;
  const step = STEPS[idx]!;
  const Icon = step.icon;

  const finish = async () => {
    setBusy(true);
    try {
      await api.appPrefsSet(true);
      setOpen(false);
      setIdx(0);
    } catch (err) {
      fail("Could not save onboarding state", err);
    } finally {
      setBusy(false);
    }
  };

  const applyStep = async () => {
    setBusy(true);
    try {
      if (step.id === "harden") {
        await api.applyHarden(true, false, true);
        await refreshStatus();
        toast({ kind: "ok", title: "Win+R blocked and tray autostart enabled" });
      } else if (step.id === "cli") {
        await api.installCliNow();
        toast({ kind: "ok", title: "Installed clickguard CLI into PATH" });
      } else if (step.id === "roots") {
        await scanSecrets();
        toast({ kind: "ok", title: "Completed initial secret discovery scan" });
      } else if (step.id === "decoys") {
        await api.secretsDecoysSet(true);
        await api.canarySet(true);
        await setGuard({ canary: true });
        toast({ kind: "ok", title: "Decoy honeytokens and ransomware canaries armed" });
      } else if (step.id === "admin") {
        await api.appPrefsSet(true);
        await api.relaunchAdmin();
      }
      setDoneSteps((d) => ({ ...d, [step.id]: true }));
    } catch (err) {
      fail(`Step "${step.title}" failed`, err);
    } finally {
      setBusy(false);
    }
  };

  const undoStep = async () => {
    setBusy(true);
    try {
      if (step.id === "harden") {
        await api.revertHarden(true, false, true);
        await refreshStatus();
      } else if (step.id === "decoys") {
        await api.secretsDecoysSet(false);
        await api.canarySet(false);
        await setGuard({ canary: false });
      }
      setDoneSteps((d) => ({ ...d, [step.id]: false }));
      toast({ kind: "info", title: `Reverted "${step.title}"` });
    } catch (err) {
      fail("Could not revert step", err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center p-6">
      <div className="fade-in absolute inset-0 bg-black/60 backdrop-blur-sm" aria-hidden />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="onboarding-title"
        className="rise-in relative flex w-full max-w-xl flex-col overflow-hidden rounded-2xl border border-border bg-popover shadow-[var(--elev-2)]"
      >
        <header className="flex items-center justify-between border-b border-border px-6 py-4">
          <div className="flex items-center gap-2.5">
            <span className="grid size-8 place-items-center rounded-lg bg-primary/12 text-primary ring-1 ring-primary/25">
              <Icon className="size-4" aria-hidden />
            </span>
            <div>
              <h2 id="onboarding-title" className="text-[15px] font-bold">
                Welcome to ClickGuard
              </h2>
              <div className="text-[11.5px] text-muted-foreground">
                Guided setup · Step {idx + 1} of {STEPS.length}
              </div>
            </div>
          </div>
          <IconButton label="Skip setup wizard" icon={X} onClick={() => void finish()} />
        </header>

        <div className="flex gap-1.5 border-b border-border px-6 py-2.5">
          {STEPS.map((s, i) => (
            <button
              key={s.id}
              type="button"
              onClick={() => setIdx(i)}
              aria-label={`Jump to step ${i + 1}: ${s.title}`}
              className={cx(
                "h-1.5 flex-1 cursor-pointer rounded-full transition-colors",
                i === idx ? "bg-primary" : doneSteps[s.id] ? "bg-ok" : "bg-fg/[0.12]",
              )}
            />
          ))}
        </div>

        <div className="flex flex-col gap-4 p-6">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[15px] font-semibold">{step.title}</h3>
            {doneSteps[step.id] ? (
              <span className="inline-flex items-center gap-1 rounded-full bg-ok/12 px-2.5 py-0.5 text-[11px] font-semibold text-ok">
                <CheckCircle2 className="size-3" aria-hidden /> Applied
              </span>
            ) : null}
          </div>
          <p className="text-[13px] leading-relaxed text-muted-foreground">{step.desc}</p>

          <div className="rounded-xl border border-border bg-fg/[0.02] p-3.5 text-[12px]">
            <div className="eyebrow">What this step changes</div>
            <p className="mt-1 text-foreground">{step.changes}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {step.id === "admin" && status?.harden.is_admin ? (
              <span className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-ok">
                <CheckCircle2 className="size-4" aria-hidden /> Already running as Administrator
              </span>
            ) : (
              <Button variant="primary" busy={busy} onClick={() => void applyStep()}>
                {step.id === "admin"
                  ? "Restart as Administrator"
                  : step.id === "roots"
                    ? "Run secret discovery scan"
                    : "Apply this step"}
              </Button>
            )}
            {doneSteps[step.id] && (step.id === "harden" || step.id === "decoys") ? (
              <Button size="sm" variant="ghost" busy={busy} onClick={() => void undoStep()}>
                Undo
              </Button>
            ) : null}
            {step.id === "roots" ? (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setOpen(false);
                  setPage("secrets");
                }}
              >
                Open Secrets Vault
              </Button>
            ) : null}
          </div>
        </div>

        <footer className="flex items-center justify-between border-t border-border bg-fg/[0.02] px-6 py-3.5">
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => void finish()}>
            Skip setup
          </Button>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" icon={ChevronLeft} disabled={idx === 0 || busy} onClick={() => setIdx((i) => Math.max(0, i - 1))}>
              Back
            </Button>
            {idx < STEPS.length - 1 ? (
              <Button size="sm" variant="subtle" onClick={() => setIdx((i) => Math.min(STEPS.length - 1, i + 1))}>
                Next <ChevronRight className="size-3.5" aria-hidden />
              </Button>
            ) : (
              <Button size="sm" variant="primary" busy={busy} onClick={() => void finish()}>
                Finish setup
              </Button>
            )}
          </div>
        </footer>
      </div>
    </div>
  );
}
