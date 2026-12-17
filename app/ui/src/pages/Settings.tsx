import { AlertOctagon, ArchiveRestore, Copy, Download, FolderOpen, KeyRound, Lock, ShieldCheck, ShieldHalf, Sliders, Terminal, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";

import { AppearancePanel } from "../components/Appearance";
import { Banner, Button, Code, Panel, Segmented, Switch, TextInput } from "../components/ui";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type { BackupProjectInfo, LogSettings, SecretsSettings, ShellIntegrationStatus, UninstallStep, WatchStatus } from "../lib/types";

const LOCK_OPTIONS = [
  { value: "5", label: "5 min" },
  { value: "15", label: "15 min" },
  { value: "30", label: "30 min" },
  { value: "60", label: "60 min" },
];

const RETENTION_OPTIONS = [
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
  { value: "180", label: "180 days" },
  { value: "365", label: "365 days" },
];

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function Settings() {
  const status = useApp((s) => s.status);
  const refreshStatus = useApp((s) => s.refreshStatus);
  const refreshVaultProjects = useApp((s) => s.refreshVaultProjects);
  const vaultProjects = useApp((s) => s.vaultProjects);
  const lockVault = useApp((s) => s.lockVault);
  const setPage = useApp((s) => s.setPage);
  const confirm = useApp((s) => s.confirm);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);

  const [secSettings, setSecSettings] = useState<SecretsSettings | null>(null);
  const [watch, setWatch] = useState<WatchStatus | null>(null);
  const [roots, setRoots] = useState<string[]>([]);
  const [logSettings, setLogSettings] = useState<LogSettings | null>(null);
  const [shellStatus, setShellStatus] = useState<ShellIntegrationStatus | null>(null);
  const [busy, setBusy] = useState(false);

  // Backup / restore state.
  const [backupDest, setBackupDest] = useState("");
  const [restoreSrc, setRestoreSrc] = useState("");
  const [inspectItems, setInspectItems] = useState<BackupProjectInfo[] | null>(null);
  const [phrases, setPhrases] = useState<Record<string, string>>({});
  const [strictPasses, setStrictPasses] = useState<Record<string, string>>({});
  const [replaceExisting, setReplaceExisting] = useState(false);

  // Uninstall cleanup state.
  const [restoreEnvOnClean, setRestoreEnvOnClean] = useState(false);
  const [cleanupResults, setCleanupResults] = useState<UninstallStep[] | null>(null);

  useEffect(() => {
    void refreshVaultProjects();
    Promise.allSettled([
      api.secretsSettingsGet(),
      api.secretsWatchStatus(),
      api.secretsRootsGet(),
      api.logSettingsGet(),
      api.secretsShellStatus(),
    ]).then(([s, w, r, l, sh]) => {
      if (s.status === "fulfilled") setSecSettings(s.value);
      if (w.status === "fulfilled") setWatch(w.value);
      if (r.status === "fulfilled") setRoots(r.value);
      if (l.status === "fulfilled") setLogSettings(l.value);
      if (sh.status === "fulfilled") setShellStatus(sh.value);
    });
  }, [refreshVaultProjects]);

  const updateAutoLock = async (minsStr: string) => {
    const mins = Number(minsStr);
    if (!Number.isFinite(mins)) return;
    setBusy(true);
    try {
      const next = await api.secretsSettingsSet(mins);
      setSecSettings(next);
      await refreshStatus();
      toast({ kind: "ok", title: `Vault idle lock set to ${mins} minutes` });
    } catch (err) {
      fail("Could not update auto-lock timeout", err);
    } finally {
      setBusy(false);
    }
  };

  const updateRetention = async (daysStr: string) => {
    const days = Number(daysStr);
    if (!Number.isFinite(days)) return;
    setBusy(true);
    try {
      const next = await api.logSettingsSet(days);
      setLogSettings(next);
      toast({ kind: "ok", title: `Log retention set to ${days} days` });
    } catch (err) {
      fail("Could not update log retention", err);
    } finally {
      setBusy(false);
    }
  };

  const toggleDecoys = async (on: boolean) => {
    setBusy(true);
    try {
      const next = await api.secretsDecoysSet(on);
      setWatch(next);
      toast({ kind: on ? "ok" : "info", title: on ? "Decoy honeytokens armed" : "Decoy honeytokens disarmed" });
    } catch (err) {
      fail("Could not toggle decoy traps", err);
    } finally {
      setBusy(false);
    }
  };

  const toggleAutostart = async (on: boolean) => {
    setBusy(true);
    try {
      if (on) {
        await api.applyHarden(false, false, true);
        toast({ kind: "ok", title: "ClickGuard will start automatically at Windows sign-in" });
      } else {
        await api.revertHarden(false, false, true);
        toast({ kind: "info", title: "Removed ClickGuard from startup" });
      }
      await refreshStatus();
    } catch (err) {
      fail("Startup setting failed", err);
    } finally {
      setBusy(false);
    }
  };

  const exportVaults = async () => {
    setBusy(true);
    try {
      const res = await api.secretsExportBackup(backupDest.trim() || null, null);
      toast({ kind: "ok", title: `Backed up ${res.projects.length} vault(s)`, body: res.path });
    } catch (err) {
      fail("Vault backup failed", err);
    } finally {
      setBusy(false);
    }
  };

  const inspectBackup = async () => {
    if (!restoreSrc.trim()) return;
    setBusy(true);
    try {
      const items = await api.secretsInspectBackup(restoreSrc.trim());
      setInspectItems(items);
      setPhrases({});
      setStrictPasses({});
    } catch (err) {
      fail("Could not read backup file", err);
    } finally {
      setBusy(false);
    }
  };

  const toggleShellHook = async (install: boolean) => {
    setBusy(true);
    try {
      const next = await api.secretsShellSet(install);
      setShellStatus(next);
      toast({
        kind: install ? "ok" : "info",
        title: install ? "PowerShell dev-tool hook installed" : "PowerShell dev-tool hook removed",
      });
    } catch (err) {
      fail("Could not update PowerShell hook", err);
    } finally {
      setBusy(false);
    }
  };

  const copyVscodeSnippet = async () => {
    try {
      const snippet = await api.secretsVscodeSnippet();
      await navigator.clipboard?.writeText(snippet);
      toast({ kind: "ok", title: "Copied .vscode/tasks.json snippet" });
    } catch (err) {
      fail("Could not generate VS Code snippet", err);
    }
  };

  const runRestoreBackup = async () => {
    if (!restoreSrc.trim() || !inspectItems) return;
    setBusy(true);
    try {
      const names = await api.secretsImportBackup(restoreSrc.trim(), phrases, strictPasses, replaceExisting);
      await refreshVaultProjects();
      await refreshStatus();
      setInspectItems(null);
      setRestoreSrc("");
      toast({ kind: "ok", title: `Restored ${names.length} vault project(s)`, body: names.join(", ") });
    } catch (err) {
      fail("Vault restore failed", err);
    } finally {
      setBusy(false);
    }
  };

  const runUninstallCleanup = async () => {
    setBusy(true);
    try {
      const p = await api.uninstallPlan(restoreEnvOnClean, true);
      const ok = await confirm({
        title: "Remove ClickGuard's changes from Windows?",
        body: (
          <div className="space-y-2 text-[12px]">
            <p>The following cleanup actions will run (data folder in AppData is kept):</p>
            <ul className="space-y-1 rounded-lg border border-border bg-fg/[0.03] p-2.5">
              {p.steps.map((s, idx) => (
                <li key={idx}>
                  <span className="font-mono text-[11px] uppercase">[{s.status}]</span> <strong>{s.name}</strong> — {s.detail}
                </li>
              ))}
            </ul>
          </div>
        ),
        confirm: "Remove changes",
        danger: true,
      });
      if (!ok) return;
      const results = await api.uninstallCleanup(restoreEnvOnClean, true);
      setCleanupResults(results);
      await refreshStatus();
      await refreshVaultProjects();
      toast({ kind: "info", title: "Cleanup completed" });
    } catch (err) {
      fail("Cleanup failed", err);
    } finally {
      setBusy(false);
    }
  };

  const mins = String(secSettings?.auto_lock_minutes ?? 15);
  const retDays = String(logSettings?.retention_days ?? 90);
  const isAdmin = status?.harden.is_admin ?? false;
  const totalLogBytes = (logSettings?.live_bytes ?? 0) + (logSettings?.rotated_bytes ?? 0);
  const missingRec = vaultProjects.filter((p) => !p.has_recovery);

  return (
    <div className="flex flex-col gap-5">
      {missingRec.length > 0 ? (
        <Banner
          tone="warn"
          title={`${missingRec.length} vault project${missingRec.length === 1 ? "" : "s"} lack${missingRec.length === 1 ? "s" : ""} a recovery key`}
          action={<Button size="sm" variant="outline" onClick={() => setPage("secrets")}>Open Secrets</Button>}
        >
          Configure a recovery key in Secrets Vault so you can back up and restore <span className="font-mono">{missingRec.map((p) => p.name).join(", ")}</span> on another PC.
        </Banner>
      ) : null}

      <div className="grid grid-cols-12 gap-5">
        <Panel
          className="col-span-12 xl:col-span-6"
          eyebrow="Secrets Vault"
          title="Encryption & session lock policy"
          icon={KeyRound}
          actions={
            status?.vault?.any_unlocked ? (
              <Button size="sm" variant="subtle" icon={Lock} onClick={() => void lockVault()}>
                Lock vault now
              </Button>
            ) : null
          }
        >
          <div className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">Idle auto-lock timeout</div>
                <div className="text-[12px] text-muted-foreground">Automatically wipes decrypted keys from memory after inactivity</div>
              </div>
              <Segmented label="Vault idle auto-lock" value={LOCK_OPTIONS.some((o) => o.value === mins) ? mins : "15"} onChange={(v) => void updateAutoLock(v)} options={LOCK_OPTIONS} />
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">Decoy honeytokens</div>
                <div className="text-[12px] text-muted-foreground">Bait credential files monitored for unauthorized reads ({watch?.decoys.length ?? 0} active)</div>
              </div>
              <Switch checked={!!watch?.decoys.length} onChange={(v) => void toggleDecoys(v)} label="Decoy honeytokens" disabled={busy} />
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">Secret discovery scan roots</div>
                <div className="text-[12px] text-muted-foreground">{roots.length} folder(s) configured for plaintext .env scans</div>
              </div>
              <Button size="sm" variant="outline" onClick={() => setPage("secrets")}>
                Manage roots
              </Button>
            </div>
          </div>
        </Panel>

        <Panel className="col-span-12 xl:col-span-6" eyebrow="Endpoint & Logs" title="Startup, privileges & log retention" icon={Sliders}>
          <div className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">First-run setup wizard</div>
                <div className="text-[12px] text-muted-foreground">Re-open the guided walkthrough for hardening, CLI, secret roots and decoys</div>
              </div>
              <Button size="sm" variant="outline" onClick={() => useApp.getState().setWizardOpen(true)}>
                Open wizard
              </Button>
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">Launch at Windows login</div>
                <div className="text-[12px] text-muted-foreground">Start ClickGuard minimized to the system tray when you sign in</div>
              </div>
              <Switch checked={!!status?.harden.autostart} onChange={(v) => void toggleAutostart(v)} label="Launch at login" disabled={busy} />
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">Log retention</div>
                <div className="text-[12px] text-muted-foreground">
                  Current size: {fmtBytes(totalLogBytes)} ({logSettings?.rotated_files ?? 0} rotated file(s))
                </div>
              </div>
              <Segmented
                label="Log retention days"
                value={RETENTION_OPTIONS.some((o) => o.value === retDays) ? retDays : "90"}
                onChange={(v) => void updateRetention(v)}
                options={RETENTION_OPTIONS}
              />
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div>
                <div className="text-[13px] font-semibold">Privilege level</div>
                <div className="text-[12px] text-muted-foreground">
                  {isAdmin ? "Running elevated (ETW DNS, WFP Firewall, and Tripwire enabled)" : "Standard user — elevate for firewall, tripwire & live DNS"}
                </div>
              </div>
              {isAdmin ? (
                <span className="inline-flex items-center gap-1.5 rounded-full bg-ok/12 px-3 py-1 text-[11.5px] font-semibold text-ok ring-1 ring-ok/25">
                  <ShieldCheck className="size-3.5" aria-hidden /> Administrator
                </span>
              ) : (
                <Button size="sm" variant="primary" icon={ShieldHalf} onClick={() => api.relaunchAdmin().catch((e) => fail("Elevation failed", e))}>
                  Run as admin
                </Button>
              )}
            </div>

            <div className="flex flex-col gap-2 rounded-xl border border-border bg-fg/[0.02] px-4 py-3">
              <div className="flex items-center justify-between gap-2">
                <div className="text-[13px] font-semibold">Local logs, vaults &amp; quarantine path</div>
                <Button size="sm" variant="subtle" icon={FolderOpen} onClick={() => api.openDataDir().catch((e) => fail("Could not open data folder", e))}>
                  Open folder
                </Button>
              </div>
              <Code className="max-h-16">{status?.data_dir ?? "…"}</Code>
            </div>
          </div>
        </Panel>
      </div>

      {/* Vault backup & recovery */}
      <Panel eyebrow="Backup & Recovery" title="Back up or restore encrypted vaults across PCs" icon={ArchiveRestore}>
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-12 flex flex-col gap-3 rounded-xl border border-border bg-fg/[0.02] p-4 xl:col-span-6">
            <div className="text-[13px] font-semibold">Back up vaults to a portable bundle</div>
            <p className="text-[12px] text-muted-foreground">
              Strips Windows-bound DPAPI wrappers and exports ciphertext unlockable only with each project&apos;s recovery phrase.
            </p>
            <div className="flex gap-2">
              <TextInput
                placeholder="Optional path (default: Documents\clickguard-vault-backup-….json)"
                value={backupDest}
                onChange={(e) => setBackupDest(e.target.value)}
                aria-label="Backup file destination"
                className="font-mono text-[12px]"
              />
              <Button variant="primary" icon={Download} busy={busy} disabled={vaultProjects.length === 0} onClick={() => void exportVaults()}>
                Back up vaults
              </Button>
            </div>
          </div>

          <div className="col-span-12 flex flex-col gap-3 rounded-xl border border-border bg-fg/[0.02] p-4 xl:col-span-6">
            <div className="text-[13px] font-semibold">Restore from backup</div>
            <div className="flex gap-2">
              <TextInput
                placeholder="Path to backup .json file"
                value={restoreSrc}
                onChange={(e) => setRestoreSrc(e.target.value)}
                aria-label="Backup file path to restore"
                className="font-mono text-[12px]"
              />
              <Button variant="outline" busy={busy} disabled={!restoreSrc.trim()} onClick={() => void inspectBackup()}>
                Inspect
              </Button>
            </div>
            {inspectItems ? (
              <div className="flex flex-col gap-3 rounded-xl border border-border bg-card p-3">
                {inspectItems.map((item) => (
                  <div key={item.project_id} className="flex flex-col gap-1.5 border-b border-border/60 pb-2.5 last:border-none last:pb-0">
                    <div className="flex items-center justify-between text-[12px]">
                      <span className="font-mono font-semibold">{item.name}</span>
                      <span className="text-muted-foreground">
                        {item.mode} · {item.key_count} keys {item.exists_locally ? "· exists locally" : ""}
                      </span>
                    </div>
                    <TextInput
                      type="password"
                      placeholder={`Recovery phrase for ${item.name}`}
                      value={phrases[item.project_id] ?? ""}
                      onChange={(e) => setPhrases((m) => ({ ...m, [item.project_id]: e.target.value }))}
                      className="font-mono text-[12px]"
                    />
                    {item.mode === "strict" ? (
                      <TextInput
                        type="password"
                        placeholder={`New Strict passphrase on this PC for ${item.name}`}
                        value={strictPasses[item.project_id] ?? ""}
                        onChange={(e) => setStrictPasses((m) => ({ ...m, [item.project_id]: e.target.value }))}
                        className="font-mono text-[12px]"
                      />
                    ) : null}
                  </div>
                ))}
                <div className="flex items-center justify-between pt-1">
                  <label className="flex cursor-pointer items-center gap-2 text-[12px] text-muted-foreground">
                    <input
                      type="checkbox"
                      checked={replaceExisting}
                      onChange={(e) => setReplaceExisting(e.target.checked)}
                      className="size-3.5 accent-[var(--primary)]"
                    />
                    Overwrite existing matching local vaults
                  </label>
                  <Button size="sm" variant="primary" busy={busy} onClick={() => void runRestoreBackup()}>
                    Restore vaults
                  </Button>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </Panel>

      <AppearancePanel />

      {/* Shell & editor integration */}
      <Panel eyebrow="Developer workflow" title="Shell &amp; editor integration for clickguard run" icon={Terminal}>
        <div className="grid grid-cols-12 gap-5">
          <div className="col-span-12 flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] p-4 xl:col-span-7">
            <div className="min-w-0">
              <div className="text-[13px] font-semibold">PowerShell $PROFILE wrapper hook</div>
              <p className="mt-0.5 text-[12px] text-muted-foreground">
                Wraps <span className="font-mono">npm</span>, <span className="font-mono">pnpm</span>, <span className="font-mono">node</span>, <span className="font-mono">python</span> and <span className="font-mono">docker</span> with <span className="font-mono">clickguard run --</span> inside folders with <span className="font-mono">.clickguard.json</span>. Keeps a <span className="font-mono">.bak</span> backup and bypasses when <span className="font-mono">CLICKGUARD_NO_HOOK=1</span>.
              </p>
            </div>
            <Switch
              checked={Boolean(shellStatus?.installed)}
              onChange={(v) => void toggleShellHook(v)}
              label="PowerShell shell hook"
              disabled={busy}
            />
          </div>
          <div className="col-span-12 flex items-center justify-between gap-4 rounded-xl border border-border bg-fg/[0.02] p-4 xl:col-span-5">
            <div className="min-w-0">
              <div className="text-[13px] font-semibold">VS Code task snippet</div>
              <p className="mt-0.5 text-[12px] text-muted-foreground">
                Copy a ready-to-paste <span className="font-mono">.vscode/tasks.json</span> configuration to launch dev servers via the vault.
              </p>
            </div>
            <Button size="sm" variant="outline" icon={Copy} onClick={() => void copyVscodeSnippet()}>
              Copy snippet
            </Button>
          </div>
        </div>
      </Panel>

      {/* Danger zone: uninstall cleanup */}
      <Panel eyebrow="Danger zone" title="Remove ClickGuard's changes from Windows" icon={AlertOctagon}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <p className="text-[12.5px] text-muted-foreground">
              Reverts Win+R and PowerShell hardening, removes CLI PATH/WindowsApps links, strips ClickGuard firewall rules and tripwire SACLs, and removes decoy files.
            </p>
            <label className="flex cursor-pointer items-center gap-2 text-[12px] text-muted-foreground">
              <input
                type="checkbox"
                checked={restoreEnvOnClean}
                onChange={(e) => setRestoreEnvOnClean(e.target.checked)}
                className="size-3.5 accent-[var(--primary)]"
              />
              Also restore plaintext .env files from all encrypted vaults
            </label>
          </div>
          <Button variant="danger" icon={Trash2} busy={busy} onClick={() => void runUninstallCleanup()}>
            Remove ClickGuard&apos;s changes
          </Button>
        </div>
        {cleanupResults ? (
          <ul className="mt-4 divide-y divide-border rounded-xl border border-border bg-fg/[0.02] px-4 py-2 text-[12px]">
            {cleanupResults.map((s, idx) => (
              <li key={idx} className="flex items-center justify-between gap-3 py-1.5">
                <span className="font-medium">{s.name}</span>
                <span className="font-mono text-[11px] text-muted-foreground">[{s.status}] {s.detail}</span>
              </li>
            ))}
          </ul>
        ) : null}
      </Panel>
    </div>
  );
}
