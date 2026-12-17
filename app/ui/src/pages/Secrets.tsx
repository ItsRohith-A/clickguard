import {
  AlertOctagon,
  AlertTriangle,
  BadgeCheck,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Eye,
  EyeOff,
  FileCode2,
  Fingerprint,
  FolderGit2,
  FolderOpen,
  GitCommitHorizontal,
  History,
  Info,
  KeyRound,
  Lock,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Unlock,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  Banner,
  Button,
  Code,
  Drawer,
  Empty,
  IconButton,
  IconChip,
  ProgressBar,
  SearchInput,
  Segmented,
  SevBadge,
  StatTile,
  Switch,
  TextInput,
} from "../components/ui";
import { cx, fmtAgo, fmtDateTime, fmtNum, fmtTime, sevRank } from "../lib/format";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type {
  AclState,
  ApprovedCommand,
  ConflictPrefer,
  EventItem,
  GitHistoryFinding,
  GitState,
  MaskedKey,
  SecretFile,
  VaultProject,
  WatchStatus,
} from "../lib/types";

type Filter = "action" | "all" | "git" | "keys";
type SortKey = "risk" | "file" | "kind" | "count" | "git" | "acl";

const KIND_LABELS: Record<string, string> = {
  dotenv: ".env",
  "private-key": "Private key",
  "cloud-cred": "Cloud creds",
  "package-token": "Pkg token",
  "git-cred": "Git creds",
  terraform: "Terraform",
  config: "Config",
};

function fileName(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

function needsAction(f: SecretFile): boolean {
  return f.risk === "Critical" || f.risk === "High" || f.acl.state === "broad" || f.git_tracked;
}

function isKeyFile(f: SecretFile): boolean {
  return f.kind === "private-key" || f.secrets.some((s) => s.pattern_id === "private-key");
}

function isEnvImportable(f: SecretFile): boolean {
  const n = fileName(f.path).toLowerCase();
  return (
    (n === ".env" || n.startsWith(".env.")) &&
    !n.endsWith(".example") &&
    !n.endsWith(".sample") &&
    !n.endsWith(".template") &&
    !n.endsWith(".dist")
  );
}

function fmtMMSS(secs: number | null | undefined): string {
  if (secs === null || secs === undefined) return "session";
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function riskSummary(f: SecretFile): string {
  const parts: string[] = [];
  if (f.git_tracked) {
    parts.push(
      "This file is tracked by Git. Anyone with access to the repository or its commit history can read these secrets even if you delete the file later.",
    );
  } else if (f.git_state === "unignored") {
    parts.push("This file sits inside a Git repository and is not listed in .gitignore, so a single `git add .` could commit it.");
  }

  if (f.secrets.some((s) => s.pattern_id === "private-key")) {
    parts.push("It holds an unencrypted private key without a passphrase, so any program running as you can use or copy it directly.");
  } else if (f.risk === "High" || f.secrets.some((s) => s.severity === "High")) {
    parts.push("It contains live cloud, payment, or service credentials in plaintext, which infostealers and malicious npm/pip scripts look for first.");
  } else {
    parts.push("It stores plaintext secrets on disk where any script or package running under your account can read them.");
  }

  if (f.acl.state === "broad") {
    parts.push("File permissions also allow broader local accounts (such as Users or Authenticated Users) to read it.");
  }
  return parts.join(" ");
}

export function Secrets() {
  const secretsScan = useApp((s) => s.secretsScan);
  const scanning = useApp((s) => s.secretsScanning);
  const scanSecrets = useApp((s) => s.scanSecrets);
  const vaultProjects = useApp((s) => s.vaultProjects);
  const refreshVaultProjects = useApp((s) => s.refreshVaultProjects);
  const editVaultTarget = useApp((s) => s.editVaultTarget);
  const lockVault = useApp((s) => s.lockVault);
  const status = useApp((s) => s.status);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);

  const [filter, setFilter] = useState<Filter>("action");
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "risk", desc: true });
  const [selected, setSelected] = useState<SecretFile | null>(null);
  const [selectedProject, setSelectedProject] = useState<VaultProject | null>(null);
  const [importTarget, setImportTarget] = useState<SecretFile | null>(null);
  const [rootsOpen, setRootsOpen] = useState(false);
  const [autoLock, setAutoLock] = useState<number>(15);
  const [watch, setWatch] = useState<WatchStatus | null>(null);
  const [watchBusy, setWatchBusy] = useState(false);
  const [approvedCmds, setApprovedCmds] = useState<ApprovedCommand[]>([]);
  const [gitHistory, setGitHistory] = useState<GitHistoryFinding[]>([]);
  const [gitScanning, setGitScanning] = useState(false);

  const loadWatch = useCallback(() => {
    api.secretsWatchStatus().then(setWatch).catch(() => {});
    api.secretsApprovedList().then(setApprovedCmds).catch(() => {});
    api.secretsGitHistoryCached().then(setGitHistory).catch(() => {});
  }, []);

  const runGitHistoryScan = async () => {
    setGitScanning(true);
    try {
      const list = await api.secretsGitHistoryScan();
      setGitHistory(list);
      toast({
        kind: list.length ? "warn" : "ok",
        title: list.length ? `Found ${list.length} secret(s) in Git commit history` : "No leaked secrets found in recent Git history",
      });
    } catch (err) {
      fail("Git history scan failed", err);
    } finally {
      setGitScanning(false);
    }
  };

  useEffect(() => {
    if (!useApp.getState().secretsScan) void scanSecrets();
    void refreshVaultProjects();
    loadWatch();
    api
      .secretsSettingsGet()
      .then((s) => setAutoLock(s.auto_lock_minutes))
      .catch(() => {});
  }, [scanSecrets, refreshVaultProjects, loadWatch]);

  useEffect(() => {
    if (!selected || !secretsScan) return;
    const fresh = secretsScan.files.find((f) => f.path === selected.path) ?? null;
    if (fresh !== selected) setSelected(fresh);
  }, [secretsScan, selected]);

  useEffect(() => {
    if (!editVaultTarget) return;
    const targetProj = vaultProjects.find((p) => p.project_id === editVaultTarget.projectId);
    if (targetProj) {
      setSelectedProject(targetProj);
    }
  }, [editVaultTarget, vaultProjects]);

  useEffect(() => {
    if (!selectedProject) return;
    const fresh = vaultProjects.find((p) => p.project_id === selectedProject.project_id) ?? null;
    if (fresh !== selectedProject) setSelectedProject(fresh);
  }, [vaultProjects, selectedProject]);

  const all = useMemo(() => secretsScan?.files ?? [], [secretsScan]);

  const counts = useMemo(
    () => ({
      action: all.filter(needsAction).length,
      all: all.length,
      git: all.filter((f) => f.git_tracked).length,
      keys: all.filter(isKeyFile).length,
    }),
    [all],
  );

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    const list = all.filter((f) => {
      if (filter === "action" && !needsAction(f)) return false;
      if (filter === "git" && !f.git_tracked) return false;
      if (filter === "keys" && !isKeyFile(f)) return false;
      if (!s) return true;
      return (
        f.path.toLowerCase().includes(s) ||
        f.project_name.toLowerCase().includes(s) ||
        f.kind.toLowerCase().includes(s) ||
        f.secrets.some((h) => h.key_name.toLowerCase().includes(s) || h.pattern_name.toLowerCase().includes(s))
      );
    });
    const dir = sort.desc ? -1 : 1;
    const gitRank = (g: GitState) => (g === "tracked" ? 3 : g === "unignored" ? 2 : g === "ignored" ? 1 : 0);
    const aclRank = (a: AclState) => (a === "broad" ? 3 : a === "unknown" ? 2 : a === "inherited" ? 1 : 0);
    const val = (f: SecretFile): number | string => {
      switch (sort.key) {
        case "risk":
          return sevRank(f.risk) * 100 + f.secrets.length;
        case "file":
          return f.path.toLowerCase();
        case "kind":
          return f.kind;
        case "count":
          return f.secrets.length;
        case "git":
          return gitRank(f.git_state);
        case "acl":
          return aclRank(f.acl.state);
      }
    };
    return [...list].sort((a, b) => {
      const va = val(a);
      const vb = val(b);
      return (va < vb ? -1 : va > vb ? 1 : 0) * dir;
    });
  }, [all, filter, q, sort]);

  const header = (key: SortKey, label: string, className?: string) => (
    <th
      scope="col"
      className={cx("px-3 py-2.5 font-medium", className)}
      aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}
    >
      <button
        type="button"
        className="inline-flex cursor-pointer items-center gap-1 tracking-wide uppercase hover:text-foreground"
        onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : key !== "file" }))}
      >
        {label}
        {sort.key === key ? sort.desc ? <ChevronDown className="size-3" aria-hidden /> : <ChevronUp className="size-3" aria-hidden /> : null}
      </button>
    </th>
  );

  const totalKeys = useMemo(() => all.reduce((n, f) => n + f.secrets.length, 0), [all]);
  const anyUnlocked = status?.vault?.any_unlocked || vaultProjects.some((p) => p.unlocked);

  const changeAutoLock = async (mins: number) => {
    try {
      const res = await api.secretsSettingsSet(mins);
      setAutoLock(res.auto_lock_minutes);
      await useApp.getState().refreshStatus();
      await refreshVaultProjects();
      toast({
        kind: "ok",
        title: mins === 0 ? "Auto-lock set to end of session" : `Auto-lock set to ${mins} minutes`,
      });
    } catch (err) {
      fail("Could not update auto-lock", err);
    }
  };

  const toggleDecoys = async (on: boolean) => {
    setWatchBusy(true);
    try {
      const next = await api.secretsDecoysSet(on);
      setWatch(next);
      toast({ kind: on ? "ok" : "info", title: on ? "Decoy files created" : "Decoy files removed" });
    } catch (err) {
      fail("Could not update decoys", err);
    } finally {
      setWatchBusy(false);
    }
  };

  const clearApprovals = async () => {
    try {
      await api.secretsApprovedClear(null);
      setApprovedCmds([]);
      toast({ kind: "info", title: "Cleared remembered command approvals" });
    } catch (err) {
      fail("Could not clear approvals", err);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        <StatTile
          label="Plaintext secret files"
          value={secretsScan ? fmtNum(secretsScan.total) : "—"}
          sub={secretsScan ? `${fmtNum(totalKeys)} key(s) across ${secretsScan.roots.length} root(s)` : "scanning…"}
          icon={KeyRound}
          tone={secretsScan?.total ? "high" : "ok"}
          onClick={() => setFilter("all")}
        />
        <StatTile
          label="Critical (git-tracked)"
          value={secretsScan ? fmtNum(secretsScan.critical) : "—"}
          sub={secretsScan?.critical ? "secrets committed or staged in Git" : "no tracked secret files"}
          icon={FolderGit2}
          tone={secretsScan?.critical ? "critical" : "ok"}
          onClick={() => setFilter("git")}
        />
        <StatTile
          label="Protected projects"
          value={fmtNum(vaultProjects.length)}
          sub={
            vaultProjects.length
              ? `${vaultProjects.filter((p) => p.unlocked).length} unlocked right now`
              : "Protect a .env below to create a vault"
          }
          icon={Lock}
          tone={vaultProjects.length ? "ok" : "primary"}
        />
        <StatTile
          label="Last scan"
          value={secretsScan ? fmtAgo(secretsScan.scanned_at) : "—"}
          sub={secretsScan ? `${fmtNum(secretsScan.duration_ms)} ms${secretsScan.partial ? " (partial)" : ""}` : "waiting for first scan"}
          icon={Clock}
          tone="violet"
        />
      </div>

      {(() => {
        const missingRec = vaultProjects.filter((p) => !p.has_recovery);
        if (missingRec.length === 0) return null;
        return (
          <Banner
            tone="warn"
            title={`${missingRec.length} vault project${missingRec.length === 1 ? "" : "s"} ha${missingRec.length === 1 ? "s" : "ve"} no recovery key`}
            action={
              <Button size="sm" variant="outline" onClick={() => setSelectedProject(missingRec[0] ?? null)}>
                Set up recovery
              </Button>
            }
          >
            Without a recovery key, reinstalling Windows or losing your profile makes{" "}
            <span className="font-mono">{missingRec.map((p) => p.name).join(", ")}</span> unreadable.
          </Banner>
        );
      })()}

      {/* Vault projects section */}
      <section className="glass flex flex-col gap-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <IconChip icon={Lock} />
            <div>
              <h2 className="text-[14px] font-semibold tracking-tight">Local encrypted vault</h2>
              <div className="text-[11.5px] text-muted-foreground">
                {vaultProjects.length} protected project{vaultProjects.length === 1 ? "" : "s"}
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <label className="flex items-center gap-2 text-[12px] text-muted-foreground">
              <span>Auto-lock</span>
              <select
                value={autoLock}
                onChange={(e) => void changeAutoLock(Number(e.target.value))}
                aria-label="Vault auto-lock timeout"
                className="h-8 rounded-lg border border-border-strong bg-input px-2.5 text-[12px] text-foreground outline-none focus:border-primary"
              >
                <option value={5}>5 min</option>
                <option value={15}>15 min</option>
                <option value={60}>60 min</option>
                <option value={0}>Never in session</option>
              </select>
            </label>
            {anyUnlocked ? (
              <Button size="sm" variant="outline" icon={Lock} onClick={() => void lockVault()}>
                Lock all
              </Button>
            ) : null}
          </div>
        </div>

        {vaultProjects.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-border bg-fg/[0.02] px-4 py-4">
            <div className="min-w-0 flex-1 text-[12.5px] leading-relaxed text-muted-foreground">
              <span className="font-semibold text-foreground">Keep plaintext secrets off your disk.</span> Click a{" "}
              <span className="font-mono">.env</span> row below and choose <strong className="text-foreground">Protect with Vault</strong> to
              encrypt its keys locally, replace it with an empty stub, and inject secrets only when running via{" "}
              <span className="font-mono">clickguard run -- …</span>.
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {vaultProjects.map((p) => (
              <button
                key={p.project_id}
                type="button"
                onClick={() => setSelectedProject(p)}
                className={cx(
                  "flex cursor-pointer flex-col gap-3 rounded-xl border p-4 text-left transition-colors duration-150 hover:border-primary/35 hover:bg-fg/[0.04]",
                  p.unlocked ? "border-ok/30 bg-ok/[0.04]" : "border-border bg-fg/[0.02]",
                )}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate text-[14px] font-bold">{p.name}</div>
                    <div className="truncate font-mono text-[11px] text-muted-foreground" title={p.root}>
                      {p.root}
                    </div>
                  </div>
                  {p.unlocked ? (
                    <span className="inline-flex shrink-0 items-center gap-1 rounded-md bg-ok/12 px-2 py-0.5 text-[11px] font-semibold text-ok ring-1 ring-ok/25 ring-inset">
                      <Unlock className="size-3" aria-hidden />
                      Unlocked · {fmtMMSS(p.remaining_secs)}
                    </span>
                  ) : (
                    <span className="inline-flex shrink-0 items-center gap-1 rounded-md bg-fg/[0.06] px-2 py-0.5 text-[11px] font-medium text-muted-foreground ring-1 ring-border ring-inset">
                      <Lock className="size-3" aria-hidden />
                      Locked
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-muted-foreground">
                  <span
                    className={cx(
                      "inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10.5px] font-semibold ring-1 ring-inset",
                      p.mode === "strict"
                        ? "bg-brand-2/12 text-brand-2 ring-brand-2/25"
                        : "bg-primary/10 text-primary ring-primary/20",
                    )}
                  >
                    {p.mode === "strict" ? "Strict" : "Standard"}
                  </span>
                  <span className="tabular">{p.key_count} key{p.key_count === 1 ? "" : "s"}</span>
                  <span>·</span>
                  <span>Used {fmtAgo(p.last_used)}</span>
                </div>
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Watch panel: decoys, read tripwire, last read, broker approvals */}
      <section className="glass flex flex-col gap-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <IconChip icon={Radar} />
            <div>
              <h2 className="text-[14px] font-semibold tracking-tight">Secret-file watch</h2>
              <div className="text-[11.5px] text-muted-foreground">
                {watch ? `${watch.watched_secrets} secret file(s) · ${watch.decoy_count} decoy(s)` : "Loading watch state…"}
              </div>
            </div>
          </div>
          <label className="flex items-center gap-2.5 text-[12.5px] font-medium">
            <span>Decoy honeytokens</span>
            <Switch
              checked={watch?.decoys_enabled ?? false}
              onChange={(v) => void toggleDecoys(v)}
              label="Enable decoy honeytoken files"
              disabled={watchBusy}
            />
          </label>
        </div>

        {watch && !watch.admin ? (
          <Banner
            tone="info"
            title="Needs administrator for live read auditing"
            action={
              <Button size="sm" variant="outline" onClick={() => void api.relaunchAdmin().catch((e) => fail("Could not restart as admin", e))}>
                Run as admin
              </Button>
            }
          >
            Decoy files can be created without admin, but Windows Security audit logs (event 4663) require running ClickGuard as administrator and arming the Credential tripwire.
          </Banner>
        ) : watch && !(watch.tripwire_armed && watch.guard_tripwire) ? (
          <Banner
            tone="warn"
            title="Tripwire is not armed"
            action={
              <Button size="sm" variant="outline" onClick={() => useApp.getState().setPage("protection")}>
                Open Protection
              </Button>
            }
          >
            Turn on Credential tripwire on the Protection page to audit reads of decoy and plaintext secret files.
          </Banner>
        ) : null}

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded-xl border border-border bg-fg/[0.02] px-4 py-3 text-[12px]">
            <div className="eyebrow">Last secret read alert</div>
            {watch?.last_read ? (
              <div className="mt-1.5 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate font-semibold">
                    {watch.last_read.process} → {watch.last_read.target}
                  </div>
                  <div className="text-muted-foreground">
                    {fmtDateTime(watch.last_read.time)}
                    {watch.last_read.action ? ` · ${watch.last_read.action}` : ""}
                  </div>
                </div>
                <SevBadge severity={watch.last_read.severity} />
              </div>
            ) : (
              <div className="mt-1.5 text-muted-foreground">No suspicious secret-file reads recorded.</div>
            )}
          </div>

          <div className="rounded-xl border border-border bg-fg/[0.02] px-4 py-3 text-[12px]">
            <div className="flex items-center justify-between gap-2">
              <span className="eyebrow">Broker command approvals</span>
              {approvedCmds.length > 0 ? (
                <button
                  type="button"
                  onClick={() => void clearApprovals()}
                  className="cursor-pointer text-[11px] font-medium text-primary hover:underline"
                >
                  Revoke all ({approvedCmds.length})
                </button>
              ) : null}
            </div>
            {approvedCmds.length === 0 ? (
              <div className="mt-1.5 text-muted-foreground">
                No remembered <span className="font-mono">clickguard run</span> commands. ClickGuard asks before injecting secrets.
              </div>
            ) : (
              <div className="mt-1.5 truncate font-mono text-[11.5px] text-foreground">
                {approvedCmds.map((a) => a.command_label).slice(0, 3).join(", ")}
                {approvedCmds.length > 3 ? ` +${approvedCmds.length - 3} more` : ""}
              </div>
            )}
            <p className="mt-1.5 text-[11px] leading-snug text-muted-foreground">
              Approvals are a speed bump, not a lock: a program already running as you can also read
              Standard vaults directly. Use Strict mode for keys that matter most.
            </p>
          </div>
        </div>
      </section>

      {secretsScan && secretsScan.critical > 0 ? (
        <Banner tone="danger" title={`${secretsScan.critical} plaintext secret file${secretsScan.critical === 1 ? "" : "s"} tracked by Git`}>
          Remove them from Git tracking and rotate any exposed keys: secrets in Git history remain readable even after deleting the file.
        </Banner>
      ) : null}

      {/* Git commit history secret scan (#16) */}
      <section className="glass flex flex-col gap-3 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <IconChip icon={GitCommitHorizontal} />
            <div>
              <h2 className="text-[14px] font-semibold tracking-tight">Git commit history scan</h2>
              <div className="text-[11.5px] text-muted-foreground">
                Checks up to 500 commits per repository (last 2 years, 30 s budget) without storing plaintext values.
              </div>
            </div>
          </div>
          <Button size="sm" variant="subtle" icon={GitCommitHorizontal} busy={gitScanning} onClick={() => void runGitHistoryScan()}>
            {gitScanning ? "Scanning history…" : "Scan Git history"}
          </Button>
        </div>
        {gitHistory.length > 0 ? (
          <div className="overflow-x-auto rounded-xl border border-border">
            <table className="w-full text-left text-[12px]">
              <thead className="border-b border-border bg-fg/[0.03] text-[10.5px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Commit</th>
                  <th className="px-3 py-2">File</th>
                  <th className="px-3 py-2">Key</th>
                  <th className="px-3 py-2">Masked</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {gitHistory.slice(0, 12).map((g, idx) => (
                  <tr key={`${g.commit}-${g.file}-${g.key_name}-${idx}`}>
                    <td className="px-3 py-2"><SevBadge severity={g.severity} /></td>
                    <td className="px-3 py-2 font-mono text-[11px]">{g.commit}</td>
                    <td className="px-3 py-2 max-w-[200px] truncate font-mono text-[11px]" title={`${g.repo_root}\\${g.file}`}>{g.file}</td>
                    <td className="px-3 py-2 font-mono font-semibold">{g.key_name}</td>
                    <td className="px-3 py-2 font-mono text-muted-foreground">{g.masked}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-xl border border-border bg-fg/[0.02] px-4 py-2.5 text-[12px] text-muted-foreground">
            No Git history leaks recorded yet. Run <span className="font-mono">Scan Git history</span> (or <span className="font-mono">clickguard secrets scan --history</span>) to audit prior commits.
          </div>
        )}
      </section>

      {secretsScan?.partial ? (
        <Banner
          tone="warn"
          title="Scan reached the 20s time budget (partial results)"
          action={
            <Button size="sm" variant="outline" onClick={() => setRootsOpen(true)}>
              Edit roots
            </Button>
          }
        >
          Some folders were not reached. Narrow your scan roots in Settings for a complete scan.
        </Banner>
      ) : null}

      <section className="glass flex min-h-[340px] flex-col overflow-hidden">
        <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
          <Segmented<Filter>
            label="Filter secret files"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "action", label: "Needs action", count: counts.action },
              { value: "all", label: "All", count: counts.all },
              { value: "git", label: "Git-tracked", count: counts.git },
              { value: "keys", label: "Keys", count: counts.keys },
            ]}
          />
          <SearchInput
            className="min-w-44 flex-1"
            placeholder="Search path, project, kind, key name…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Search secret files"
          />
          <Button variant="outline" icon={SlidersHorizontal} onClick={() => setRootsOpen(true)}>
            Scan roots
          </Button>
          <Button variant="primary" icon={scanning ? undefined : RefreshCw} busy={scanning} onClick={() => void scanSecrets()}>
            {scanning ? "Scanning…" : "Rescan"}
          </Button>
        </div>
        {scanning ? <ProgressBar indeterminate /> : <div className="h-1.5" />}

        <div className="max-h-[520px] min-h-0 flex-1 overflow-auto">
          {!secretsScan && scanning ? (
            <div className="space-y-2 p-4" aria-busy="true">
              {Array.from({ length: 6 }, (_, i) => (
                <div key={i} className="skeleton h-11" />
              ))}
            </div>
          ) : rows.length === 0 ? (
            <Empty
              icon={filter === "action" ? BadgeCheck : ScanSearch}
              title={filter === "action" ? "No urgent plaintext secrets found" : "No secret files match"}
              body={
                filter === "action"
                  ? "No Critical, High, Git-tracked, or broadly readable secret files were detected. Switch to All to browse everything found."
                  : "Try another filter, search query, or add folders in Scan roots."
              }
              action={
                filter !== "all" ? (
                  <Button size="sm" onClick={() => setFilter("all")}>
                    Show all findings
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <table className="w-full border-separate border-spacing-0 text-[12.5px]">
              <thead className="sticky top-0 z-10 bg-card/95 text-left text-[11px] tracking-wide text-muted-foreground uppercase backdrop-blur">
                <tr className="[&>th]:border-b [&>th]:border-border">
                  {header("risk", "Risk", "w-[108px] pl-4")}
                  {header("file", "File")}
                  {header("kind", "Kind", "w-28")}
                  {header("count", "Secrets found", "w-56")}
                  {header("git", "Git", "w-32")}
                  {header("acl", "ACL", "w-32 pr-4")}
                </tr>
              </thead>
              <tbody>
                {rows.map((f) => {
                  const previewKeys = f.secrets
                    .slice(0, 2)
                    .map((s) => s.key_name)
                    .join(", ");
                  return (
                    <tr
                      key={f.path}
                      tabIndex={0}
                      onClick={() => setSelected(f)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelected(f);
                        }
                      }}
                      className={cx(
                        "cursor-pointer transition-colors duration-100 hover:bg-fg/[0.04] focus-visible:bg-primary/[0.06] [&>td]:border-b [&>td]:border-border/60",
                        f.risk === "Critical" && "bg-sev-critical/[0.05]",
                      )}
                    >
                      <td className="py-2.5 pr-3 pl-4">
                        <SevBadge severity={f.risk} />
                      </td>
                      <td className="max-w-0 px-3 py-2.5">
                        <div className="flex items-center gap-2.5">
                          <span
                            className={cx(
                              "grid size-7 shrink-0 place-items-center rounded-lg ring-1",
                              f.risk === "Critical"
                                ? "bg-sev-critical/12 text-sev-critical ring-sev-critical/25"
                                : f.risk === "High"
                                  ? "bg-sev-high/12 text-sev-high ring-sev-high/25"
                                  : "bg-fg/[0.05] text-muted-foreground ring-border",
                            )}
                          >
                            <FileCode2 className="size-3.5" aria-hidden />
                          </span>
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="truncate font-semibold">{f.project_name}</span>
                              <span className="shrink-0 font-mono text-[11px] text-muted-foreground">{fileName(f.path)}</span>
                            </div>
                            <div className="truncate font-mono text-[11px] text-muted-foreground" title={f.path}>
                              {f.path}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <span className="inline-flex rounded-md border border-border bg-fg/[0.03] px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                          {KIND_LABELS[f.kind] ?? f.kind}
                        </span>
                      </td>
                      <td className="max-w-0 px-3 py-2.5">
                        <div className="flex items-center gap-1.5">
                          <span className="tabular rounded bg-fg/[0.07] px-1.5 py-0.5 font-mono text-[11px] font-semibold">
                            {f.secrets.length}
                          </span>
                          <span className="truncate font-mono text-[11.5px] text-muted-foreground">
                            {previewKeys}
                            {f.secrets.length > 2 ? ` +${f.secrets.length - 2}` : ""}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <GitChip state={f.git_state} />
                      </td>
                      <td className="py-2.5 pr-4 pl-3">
                        <AclChip state={f.acl.state} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2 text-[11px] text-muted-foreground">
          <span>
            Showing {rows.length} of {all.length} file(s) · ACL restriction stops other local users and some sandboxes, not malware running as you
          </span>
          <span>{secretsScan ? `Scanned ${fmtDateTime(secretsScan.scanned_at)}` : ""}</span>
        </footer>
      </section>

      <SecretDrawer
        f={selected}
        onClose={() => setSelected(null)}
        onProtect={(file) => {
          setSelected(null);
          setImportTarget(file);
        }}
      />
      <ProjectDrawer
        project={selectedProject}
        onClose={() => setSelectedProject(null)}
      />
      <ImportModal
        file={importTarget}
        onClose={() => setImportTarget(null)}
      />
      <RootsDrawer open={rootsOpen} onClose={() => setRootsOpen(false)} />
    </div>
  );
}

function GitChip({ state }: { state: GitState }) {
  switch (state) {
    case "tracked":
      return (
        <span className="inline-flex items-center gap-1 rounded-md bg-sev-critical/12 px-1.5 py-0.5 text-[11px] font-semibold text-sev-critical ring-1 ring-sev-critical/30 ring-inset">
          <AlertOctagon className="size-3" aria-hidden /> Tracked
        </span>
      );
    case "unignored":
      return (
        <span className="inline-flex items-center gap-1 rounded-md bg-sev-medium/12 px-1.5 py-0.5 text-[11px] font-semibold text-sev-medium ring-1 ring-sev-medium/30 ring-inset">
          <AlertTriangle className="size-3" aria-hidden /> Not ignored
        </span>
      );
    case "ignored":
      return (
        <span className="inline-flex items-center gap-1 rounded-md bg-ok/10 px-1.5 py-0.5 text-[11px] font-semibold text-ok ring-1 ring-ok/25 ring-inset">
          <CheckCircle2 className="size-3" aria-hidden /> Ignored
        </span>
      );
    default:
      return <span className="text-[11.5px] text-muted-foreground">Not git</span>;
  }
}

function AclChip({ state }: { state: AclState }) {
  switch (state) {
    case "restricted":
      return (
        <span className="inline-flex items-center gap-1 rounded-md bg-ok/10 px-1.5 py-0.5 text-[11px] font-semibold text-ok ring-1 ring-ok/25 ring-inset">
          <Lock className="size-3" aria-hidden /> Restricted
        </span>
      );
    case "broad":
      return (
        <span className="inline-flex items-center gap-1 rounded-md bg-sev-high/12 px-1.5 py-0.5 text-[11px] font-semibold text-sev-high ring-1 ring-sev-high/30 ring-inset">
          <Users className="size-3" aria-hidden /> Broad access
        </span>
      );
    case "inherited":
      return (
        <span
          title="Same permissions as its folder: you, SYSTEM and Administrators"
          className="inline-flex items-center gap-1 rounded-md bg-fg/[0.06] px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground ring-1 ring-border ring-inset"
        >
          <ShieldCheck className="size-3" aria-hidden /> Inherited
        </span>
      );
    default:
      return <span className="text-[11.5px] text-muted-foreground">Unknown</span>;
  }
}

function SecretDrawer({
  f,
  onClose,
  onProtect,
}: {
  f: SecretFile | null;
  onClose: () => void;
  onProtect: (f: SecretFile) => void;
}) {
  const confirm = useApp((s) => s.confirm);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const updateSecretAcl = useApp((s) => s.updateSecretAcl);
  const removeSecretFile = useApp((s) => s.removeSecretFile);
  const [busy, setBusy] = useState<string | null>(null);

  if (!f) {
    return (
      <Drawer open={false} onClose={onClose} title="">
        {null}
      </Drawer>
    );
  }

  const act = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } finally {
      setBusy(null);
    }
  };

  const restrict = () =>
    act("acl", async () => {
      try {
        const acl = await api.secretsRestrict(f.path);
        updateSecretAcl(f.path, acl);
        toast({
          kind: "ok",
          title: "File access restricted",
          body: "Only your account, SYSTEM, and Administrators can read it now (previous ACL backed up).",
        });
      } catch (err) {
        fail("Could not restrict file access", err);
      }
    });

  const unrestrict = () =>
    act("acl", async () => {
      try {
        const acl = await api.secretsUnrestrict(f.path);
        updateSecretAcl(f.path, acl);
        toast({ kind: "ok", title: "Original ACL restored" });
      } catch (err) {
        fail("Could not restore ACL", err);
      }
    });

  const ignore = () =>
    act("ignore", async () => {
      const ok = await confirm({
        title: `Ignore ${fileName(f.path)}?`,
        body: (
          <>
            ClickGuard will stop reporting <span className="font-mono">{f.path}</span> in future secret scans. You can undo this by editing{" "}
            <span className="font-mono">secrets.json</span> in the data folder.
          </>
        ),
        confirm: "Ignore file",
      });
      if (!ok) return;
      try {
        await api.secretsIgnore(f.path);
        removeSecretFile(f.path);
        toast({ kind: "info", title: `Ignored ${fileName(f.path)}` });
        onClose();
      } catch (err) {
        fail("Could not ignore file", err);
      }
    });

  const canImport = isEnvImportable(f);

  return (
    <Drawer
      open
      onClose={onClose}
      title={
        <div className="flex items-center gap-3">
          <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary ring-1 ring-primary/20">
            <KeyRound className="size-4" aria-hidden />
          </span>
          <div className="min-w-0">
            <div className="truncate text-[15px] font-bold">{fileName(f.path)}</div>
            <div className="truncate text-[11.5px] text-muted-foreground">{f.project_name}</div>
          </div>
          <SevBadge severity={f.risk} />
        </div>
      }
    >
      <div className="flex flex-col gap-5">
        <div className="flex flex-col gap-2">
          <div className="eyebrow">Why this is risky</div>
          <div className="rounded-xl border border-sev-high/25 bg-sev-high/[0.06] px-3.5 py-3 text-[12.5px] leading-relaxed">
            {riskSummary(f)}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <div className="eyebrow">Secrets found ({f.secrets.length})</div>
          <ul className="flex flex-col gap-2">
            {f.secrets.map((h, i) => (
              <li
                key={`${h.key_name}-${h.pattern_id}-${i}`}
                className="flex items-center justify-between gap-3 rounded-xl border border-border bg-fg/[0.02] px-3 py-2.5"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-[12.5px] font-semibold">{h.key_name}</div>
                  <div className="text-[11.5px] text-muted-foreground">{h.pattern_name}</div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="rounded-md border border-border bg-fg/[0.03] px-2 py-0.5 font-mono text-[11.5px] text-muted-foreground">
                    {h.masked}
                  </span>
                  <SevBadge severity={h.severity} />
                </div>
              </li>
            ))}
          </ul>
        </div>

        <div className="flex flex-col gap-1.5">
          <div className="eyebrow">File path</div>
          <Code>{f.path}</Code>
          <div className="flex flex-wrap items-center gap-3 pt-1 text-[12px] text-muted-foreground">
            <GitChip state={f.git_state} />
            <AclChip state={f.acl.state} />
            {f.modified ? <span>Modified {fmtDateTime(f.modified)}</span> : null}
          </div>
        </div>

        <Banner tone="info" title="What Restrict access stops (and what it doesn't)">
          <div>{f.acl.detail}.</div>
          <div className="mt-1">
            Removing inheritance and broad grants stops <strong>other Windows accounts and some sandboxed apps</strong> from reading this file. It
            does <strong>not</strong> stop malware running under your own user account.
          </div>
        </Banner>

        <div className="sticky bottom-0 -mx-5 mt-2 flex flex-wrap items-center gap-2 border-t border-border bg-popover px-5 py-4">
          <Button
            variant="primary"
            icon={ShieldCheck}
            disabled={!canImport}
            title={canImport ? "Encrypt into ClickGuard Vault and replace with a stub" : "Only .env files can be imported into the vault"}
            onClick={() => onProtect(f)}
          >
            Protect with Vault
          </Button>
          {f.acl.state === "restricted" ? (
            <Button variant="subtle" icon={Unlock} busy={busy === "acl"} onClick={() => void unrestrict()}>
              Restore ACL
            </Button>
          ) : (
            <Button variant="subtle" icon={Lock} busy={busy === "acl"} onClick={() => void restrict()}>
              Restrict access
            </Button>
          )}
          <Button
            variant="ghost"
            icon={FolderOpen}
            onClick={() => api.revealPath(f.path).catch((e) => fail("Could not open folder", e))}
          >
            Show file
          </Button>
          <Button variant="ghost" icon={EyeOff} busy={busy === "ignore"} onClick={() => void ignore()}>
            Ignore
          </Button>
        </div>
      </div>
    </Drawer>
  );
}

function ProjectDrawer({
  project,
  onClose,
}: {
  project: VaultProject | null;
  onClose: () => void;
}) {
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const confirm = useApp((s) => s.confirm);
  const refreshVaultProjects = useApp((s) => s.refreshVaultProjects);
  const setVaultUnlockState = useApp((s) => s.setVaultUnlockState);
  const editVaultTarget = useApp((s) => s.editVaultTarget);
  const setEditVaultTarget = useApp((s) => s.setEditVaultTarget);
  const refreshStatus = useApp((s) => s.refreshStatus);
  const scanSecrets = useApp((s) => s.scanSecrets);

  const [activeProfile, setActiveProfile] = useState("default");
  const [newProfileInput, setNewProfileInput] = useState("");
  const [keys, setKeys] = useState<MaskedKey[]>([]);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [pass, setPass] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);

  // Revealed single key (auto-clears after 20 s).
  const [revealed, setRevealed] = useState<{ key: string; value: string; expiresAt: number } | null>(null);
  const [revealSecs, setRevealSecs] = useState(0);

  // Add / edit key state.
  const [newKey, setNewKey] = useState("");
  const [newVal, setNewVal] = useState("");
  const [showNewVal, setShowNewVal] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [restoreDeleteVault, setRestoreDeleteVault] = useState(false);
  const [helloAvail, setHelloAvail] = useState(false);
  const [recoveryPhrase, setRecoveryPhrase] = useState<string | null>(null);
  const [copiedRecovery, setCopiedRecovery] = useState(false);

  useEffect(() => {
    api.secretsHelloAvailable().then(setHelloAvail).catch(() => setHelloAvail(false));
  }, []);

  const clearReveal = useCallback(() => {
    setRevealed(null);
    setRevealSecs(0);
  }, []);

  const loadUnlockedData = useCallback(async (pid: string, name: string, prof: string) => {
    try {
      const [k, evs] = await Promise.all([api.secretsKeys(pid, prof), api.recentEvents(120)]);
      setKeys(k);
      setEvents(
        evs.filter(
          (e) =>
            e.source === "secrets" &&
            (e.meta?.target === name || e.meta?.target === pid || e.detail.includes(pid) || e.summary.includes(name)),
        ),
      );
    } catch {
      setKeys([]);
    }
  }, []);

  useEffect(() => {
    clearReveal();
    setPass("");
    if (project && editVaultTarget && project.project_id === editVaultTarget.projectId) {
      setNewKey(editVaultTarget.key);
      setEditVaultTarget(null);
    } else {
      setNewKey("");
    }
    setNewVal("");
    setKeys([]);
    setRecoveryPhrase(null);
    setCopiedRecovery(false);
    if (!project) return;
    const profList = project.profiles?.length ? project.profiles : ["default"];
    const nextProf = profList.includes(activeProfile) ? activeProfile : profList[0]!;
    if (nextProf !== activeProfile) setActiveProfile(nextProf);
    if (project.unlocked) {
      void loadUnlockedData(project.project_id, project.name, nextProf);
    } else {
      api
        .recentEvents(80)
        .then((evs) =>
          setEvents(
            evs.filter(
              (e) =>
                e.source === "secrets" &&
                (e.meta?.target === project.name ||
                  e.meta?.target === project.project_id ||
                  e.detail.includes(project.project_id) ||
                  e.summary.includes(project.name)),
            ),
          ),
        )
        .catch(() => setEvents([]));
    }
  }, [project, clearReveal, loadUnlockedData]);

  // 20-second reveal auto-mask timer.
  useEffect(() => {
    if (!revealed) return;
    const tick = () => {
      const rem = Math.ceil((revealed.expiresAt - Date.now()) / 1000);
      if (rem <= 0) {
        clearReveal();
      } else {
        setRevealSecs(rem);
      }
    };
    tick();
    const id = window.setInterval(tick, 500);
    return () => window.clearInterval(id);
  }, [revealed, clearReveal]);

  if (!project) {
    return (
      <Drawer open={false} onClose={onClose} title="">
        {null}
      </Drawer>
    );
  }

  const unlock = async () => {
    setBusy(true);
    try {
      const st = await api.secretsUnlock(project.project_id, project.mode === "strict" ? pass : null);
      setVaultUnlockState(st);
      setPass("");
      await refreshVaultProjects();
      await loadUnlockedData(project.project_id, project.name, activeProfile);
      toast({ kind: "ok", title: `Unlocked ${project.name}` });
    } catch (err) {
      fail("Unlock failed", err);
    } finally {
      setBusy(false);
    }
  };

  const unlockHello = async () => {
    setBusy(true);
    try {
      const st = await api.secretsUnlockHello(project.project_id);
      setVaultUnlockState(st);
      await refreshVaultProjects();
      await loadUnlockedData(project.project_id, project.name, activeProfile);
      toast({ kind: "ok", title: `Unlocked ${project.name} with Windows Hello` });
    } catch (err) {
      fail("Windows Hello unlock failed — enter your passphrase", err);
    } finally {
      setBusy(false);
    }
  };

  const enableHello = async () => {
    setBusy(true);
    try {
      await api.secretsHelloEnable(project.project_id);
      await refreshVaultProjects();
      toast({ kind: "ok", title: "Windows Hello enabled for this project" });
    } catch (err) {
      fail("Could not enable Windows Hello", err);
    } finally {
      setBusy(false);
    }
  };

  const setupRecovery = async () => {
    setBusy(true);
    try {
      const phrase = await api.secretsRecoverySet(
        project.project_id,
        project.mode === "strict" && !project.unlocked ? pass : null,
      );
      setRecoveryPhrase(phrase);
      await refreshVaultProjects();
      toast({ kind: "ok", title: "Recovery key generated — save it offline now" });
    } catch (err) {
      fail("Could not configure recovery key", err);
    } finally {
      setBusy(false);
    }
  };

  const removeRecovery = async () => {
    const ok = await confirm({
      title: `Remove recovery key from ${project.name}?`,
      body: "You will no longer be able to restore this project on another Windows user or PC without setting up a new key.",
      confirm: "Remove key",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await api.secretsRecoveryClear(project.project_id);
      setRecoveryPhrase(null);
      await refreshVaultProjects();
      toast({ kind: "info", title: "Recovery key removed" });
    } catch (err) {
      fail("Could not remove recovery key", err);
    } finally {
      setBusy(false);
    }
  };

  const reveal = async (keyName: string) => {
    if (revealed?.key === keyName) {
      clearReveal();
      return;
    }
    try {
      const val = await api.secretsReveal(project.project_id, keyName, activeProfile);
      setRevealed({ key: keyName, value: val, expiresAt: Date.now() + 20_000 });
    } catch (err) {
      fail(`Could not reveal ${keyName}`, err);
    }
  };

  const copyKey = async (keyName: string) => {
    try {
      await api.secretsCopy(project.project_id, keyName, activeProfile);
      toast({ kind: "ok", title: `Copied ${keyName}`, body: "Clipboard will be cleared automatically after 30 seconds." });
    } catch (err) {
      fail(`Could not copy ${keyName}`, err);
    }
  };

  const saveKey = async () => {
    const k = newKey.trim();
    if (!k) return;
    setBusy(true);
    try {
      await api.secretsSet(project.project_id, k, newVal, activeProfile);
      setNewKey("");
      setNewVal("");
      await refreshVaultProjects();
      await loadUnlockedData(project.project_id, project.name, activeProfile);
      toast({ kind: "ok", title: `Saved ${k} (${activeProfile})` });
    } catch (err) {
      fail("Could not save key", err);
    } finally {
      setBusy(false);
    }
  };

  const deleteKey = async (keyName: string) => {
    const ok = await confirm({
      title: `Delete ${keyName}?`,
      body: <>This removes <span className="font-mono">{keyName}</span> from profile <span className="font-mono">{activeProfile}</span> for {project.name}.</>,
      confirm: "Delete key",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await api.secretsDelete(project.project_id, keyName, activeProfile);
      if (revealed?.key === keyName) clearReveal();
      await refreshVaultProjects();
      await loadUnlockedData(project.project_id, project.name, activeProfile);
      toast({ kind: "info", title: `Deleted ${keyName}` });
    } catch (err) {
      fail("Could not delete key", err);
    } finally {
      setBusy(false);
    }
  };

  const restore = async () => {
    const ok = await confirm({
      title: `Restore plaintext .env for ${project.name}?`,
      body: (
        <>
          This writes decrypted secrets from profile <span className="font-mono">{activeProfile}</span> back to disk at <span className="font-mono">{project.root}</span>.
          {restoreDeleteVault ? " The encrypted vault file will also be deleted." : " The encrypted vault will be kept."}
        </>
      ),
      confirm: "Restore plaintext",
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      const dest = await api.secretsRestore(
        project.project_id,
        restoreDeleteVault,
        project.mode === "strict" && !project.unlocked ? pass : null,
        activeProfile,
      );
      clearReveal();
      await refreshVaultProjects();
      await refreshStatus();
      void scanSecrets();
      toast({ kind: "warn", title: "Plaintext restored", body: dest });
      if (restoreDeleteVault) onClose();
    } catch (err) {
      fail("Restore failed", err);
    } finally {
      setBusy(false);
    }
  };

  const runSnippet = activeProfile === "default" ? "clickguard run -- npm run dev" : `clickguard run --profile ${activeProfile} -- npm run dev`;
  const allProfiles = Array.from(new Set([...(project.profiles ?? ["default"]), activeProfile]));

  return (
    <Drawer
      open
      onClose={() => {
        clearReveal();
        onClose();
      }}
      title={
        <div className="flex items-center gap-3">
          <span className="grid size-8 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary ring-1 ring-primary/20">
            <Lock className="size-4" aria-hidden />
          </span>
          <div className="min-w-0">
            <div className="truncate text-[15px] font-bold">{project.name}</div>
            <div className="truncate font-mono text-[11px] text-muted-foreground">{project.root}</div>
          </div>
          <span
            className={cx(
              "inline-flex shrink-0 items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-semibold ring-1 ring-inset",
              project.unlocked ? "bg-ok/12 text-ok ring-ok/25" : "bg-fg/[0.06] text-muted-foreground ring-border",
            )}
          >
            {project.unlocked ? <Unlock className="size-3" aria-hidden /> : <Lock className="size-3" aria-hidden />}
            {project.unlocked ? `Unlocked · ${fmtMMSS(project.remaining_secs)}` : "Locked"}
          </span>
        </div>
      }
    >
      <div className="flex flex-col gap-5">
        {!project.unlocked ? (
          <div className="flex flex-col gap-3 rounded-xl border border-border bg-fg/[0.02] p-4">
            <div className="text-[13px] font-semibold">
              {project.mode === "strict" ? "Strict vault — enter passphrase to unlock" : "Standard vault — unlock with your Windows session"}
            </div>
            <p className="text-[12px] text-muted-foreground">
              {project.key_count} key(s){project.key_names.length ? `: ${project.key_names.join(", ")}` : ""}.
            </p>
            {project.mode === "strict" ? (
              <div className="flex flex-col gap-2.5">
                {project.hello_enabled && helloAvail ? (
                  <div>
                    <Button variant="primary" icon={Fingerprint} busy={busy} onClick={() => void unlockHello()}>
                      Unlock with Windows Hello
                    </Button>
                  </div>
                ) : null}
                <form
                  className="flex gap-2"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void unlock();
                  }}
                >
                  <div className="relative flex-1">
                    <TextInput
                      type={showPass ? "text" : "password"}
                      placeholder="Vault passphrase"
                      value={pass}
                      onChange={(e) => setPass(e.target.value)}
                      aria-label="Vault passphrase"
                      className="pr-9"
                    />
                    <button
                      type="button"
                      aria-label={showPass ? "Hide passphrase" : "Show passphrase"}
                      onClick={() => setShowPass((v) => !v)}
                      className="absolute top-1.5 right-1.5 grid size-6 cursor-pointer place-items-center rounded text-muted-foreground hover:text-foreground"
                    >
                      {showPass ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                    </button>
                  </div>
                  <Button type="submit" variant={project.hello_enabled && helloAvail ? "subtle" : "primary"} icon={Unlock} busy={busy} disabled={!pass}>
                    Unlock
                  </Button>
                </form>
              </div>
            ) : (
              <div>
                <Button variant="primary" icon={Unlock} busy={busy} onClick={() => void unlock()}>
                  Unlock vault
                </Button>
              </div>
            )}
          </div>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-fg/[0.02] p-2.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="px-1 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">Profile</span>
                {allProfiles.map((pr) => (
                  <button
                    key={pr}
                    type="button"
                    onClick={() => {
                      setActiveProfile(pr);
                      void loadUnlockedData(project.project_id, project.name, pr);
                    }}
                    className={cx(
                      "cursor-pointer rounded-md px-2.5 py-1 font-mono text-[11.5px] font-medium transition-colors",
                      activeProfile === pr ? "bg-primary text-primary-foreground" : "bg-fg/[0.05] text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {pr}
                  </button>
                ))}
              </div>
              <form
                className="flex items-center gap-1"
                onSubmit={(e) => {
                  e.preventDefault();
                  const p = newProfileInput.trim().toLowerCase();
                  if (!p) return;
                  setNewProfileInput("");
                  setActiveProfile(p);
                  setKeys([]);
                }}
              >
                <input
                  type="text"
                  value={newProfileInput}
                  onChange={(e) => setNewProfileInput(e.target.value)}
                  placeholder="+ profile"
                  aria-label="New vault profile name"
                  className="h-7 w-24 rounded-md border border-border bg-input px-2 font-mono text-[11px] outline-none focus:border-primary"
                />
              </form>
            </div>

            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <div className="eyebrow">Keys ({keys.length})</div>
                {revealed ? (
                  <span className="font-mono text-[11px] font-semibold text-sev-medium">
                    Revealing {revealed.key} · {revealSecs}s
                  </span>
                ) : null}
              </div>
              <ul className="flex flex-col gap-2">
                {keys.map((k) => {
                  const isShown = revealed?.key === k.key;
                  return (
                    <li
                      key={k.key}
                      className="flex items-center justify-between gap-2 rounded-xl border border-border bg-fg/[0.02] px-3 py-2"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-mono text-[12.5px] font-semibold">{k.key}</div>
                        <div className="selectable truncate font-mono text-[11.5px] text-muted-foreground">
                          {isShown ? revealed.value : k.masked}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <IconButton
                          label={isShown ? `Hide ${k.key}` : `Reveal ${k.key} for 20s`}
                          icon={isShown ? EyeOff : Eye}
                          onClick={() => void reveal(k.key)}
                        />
                        <IconButton label={`Copy ${k.key} (clears in 30s)`} icon={Copy} onClick={() => void copyKey(k.key)} />
                        <IconButton
                          label={`Edit ${k.key}`}
                          icon={Pencil}
                          onClick={() => {
                            setNewKey(k.key);
                            setNewVal("");
                          }}
                        />
                        <IconButton label={`Delete ${k.key}`} icon={Trash2} onClick={() => void deleteKey(k.key)} />
                      </div>
                    </li>
                  );
                })}
              </ul>
            </div>

            <form
              className="flex flex-col gap-2 rounded-xl border border-border bg-fg/[0.02] p-3.5"
              onSubmit={(e) => {
                e.preventDefault();
                void saveKey();
              }}
            >
              <div className="eyebrow">Add or update key</div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <TextInput
                  placeholder="KEY_NAME"
                  value={newKey}
                  onChange={(e) => setNewKey(e.target.value)}
                  aria-label="Key name"
                  className="font-mono"
                />
                <div className="relative">
                  <TextInput
                    type={showNewVal ? "text" : "password"}
                    placeholder="Secret value"
                    value={newVal}
                    onChange={(e) => setNewVal(e.target.value)}
                    aria-label="Secret value"
                    className="pr-9 font-mono"
                  />
                  <button
                    type="button"
                    aria-label={showNewVal ? "Hide value" : "Show value"}
                    onClick={() => setShowNewVal((v) => !v)}
                    className="absolute top-1.5 right-1.5 grid size-6 cursor-pointer place-items-center rounded text-muted-foreground hover:text-foreground"
                  >
                    {showNewVal ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                  </button>
                </div>
              </div>
              <div className="flex justify-end">
                <Button type="submit" size="sm" variant="subtle" icon={Plus} busy={busy} disabled={!newKey.trim() || !newVal}>
                  Save key
                </Button>
              </div>
            </form>
          </>
        )}

        <div className="flex flex-col gap-2">
          <div className="eyebrow flex items-center gap-1.5">
            <Terminal className="size-3.5" aria-hidden /> How to run
          </div>
          <div className="flex items-center gap-2 rounded-xl border border-border bg-fg/[0.03] px-3 py-2">
            <code className="selectable flex-1 truncate font-mono text-[12px]">{runSnippet}</code>
            <IconButton
              label="Copy run command"
              icon={copiedSnippet ? Check : Copy}
              onClick={() => {
                void navigator.clipboard?.writeText(runSnippet);
                setCopiedSnippet(true);
                window.setTimeout(() => setCopiedSnippet(false), 1800);
              }}
            />
          </div>
          <p className="text-[11.5px] leading-relaxed text-muted-foreground">
            Run from <span className="font-mono">{project.root}</span>. Frameworks such as Next.js and Vite read{" "}
            <span className="font-mono">.env</span> themselves, but the stub has no values and real environment variables take precedence, so it
            works without changes. Need a file on disk for Docker? Add <span className="font-mono">--mount .env</span> (reopens a brief window
            until the child exits).
          </p>
        </div>

        <div className="flex flex-col gap-2.5 rounded-xl border border-border bg-fg/[0.02] p-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="eyebrow">Recovery key</div>
              <div className="mt-0.5 text-[12px] text-muted-foreground">
                {project.has_recovery
                  ? "Configured — lets you export and restore this vault on another PC without DPAPI."
                  : "Not configured — set up an offline phrase so reinstalling Windows will not lock you out."}
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-1.5">
              <Button
                size="sm"
                variant="outline"
                busy={busy}
                disabled={project.mode === "strict" && !project.unlocked && !pass}
                onClick={() => void setupRecovery()}
              >
                {project.has_recovery ? "Replace" : "Set up"}
              </Button>
              {project.has_recovery ? (
                <Button size="sm" variant="ghost" busy={busy} onClick={() => void removeRecovery()}>
                  Remove
                </Button>
              ) : null}
            </div>
          </div>
          {recoveryPhrase ? (
            <div className="flex flex-col gap-2.5 rounded-xl border border-sev-medium/40 bg-sev-medium/[0.08] p-3">
              <div className="text-[12px] font-semibold text-foreground">
                Save this recovery phrase now — ClickGuard never stores it and will not show it again:
              </div>
              <div className="flex items-center gap-2 rounded-lg border border-border bg-card px-3 py-2">
                <code className="selectable flex-1 font-mono text-[13px] font-bold tracking-wider">{recoveryPhrase}</code>
                <IconButton
                  label="Copy recovery phrase (clears in 30s)"
                  icon={copiedRecovery ? Check : Copy}
                  onClick={() => {
                    const phraseCopy = recoveryPhrase;
                    void navigator.clipboard?.writeText(phraseCopy);
                    setCopiedRecovery(true);
                    window.setTimeout(() => {
                      setCopiedRecovery(false);
                      void navigator.clipboard?.readText().then((cur) => {
                        if (cur === phraseCopy) return navigator.clipboard?.writeText("");
                      }).catch(() => {});
                    }, 30_000);
                  }}
                />
              </div>
              <div className="flex justify-end">
                <Button size="sm" variant="primary" icon={Check} onClick={() => setRecoveryPhrase(null)}>
                  I saved it
                </Button>
              </div>
            </div>
          ) : null}
        </div>

        <div className="flex flex-col gap-2">
          <div className="eyebrow flex items-center gap-1.5">
            <History className="size-3.5" aria-hidden /> Recent access log
          </div>
          {events.length === 0 ? (
            <div className="text-[12px] text-muted-foreground">No vault events recorded for this project yet.</div>
          ) : (
            <ul className="flex max-h-40 flex-col gap-1.5 overflow-y-auto">
              {events.slice(0, 12).map((e, i) => (
                <li key={i} className="flex items-baseline justify-between gap-2 rounded-lg border border-border bg-fg/[0.02] px-3 py-1.5 text-[11.5px]">
                  <span className="truncate">{e.summary}</span>
                  <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground">{fmtTime(e.time)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="sticky bottom-0 -mx-5 mt-2 flex flex-wrap items-center justify-between gap-3 border-t border-border bg-popover px-5 py-4">
          <div className="flex flex-wrap items-center gap-3">
            {project.mode === "strict" && project.unlocked && helloAvail && !project.hello_enabled ? (
              <Button size="sm" variant="outline" icon={Fingerprint} busy={busy} onClick={() => void enableHello()}>
                Enable Windows Hello
              </Button>
            ) : null}
            <label className="flex cursor-pointer items-center gap-2 text-[12px] text-muted-foreground">
              <input
                type="checkbox"
                className="size-3.5 accent-[var(--primary)]"
                checked={restoreDeleteVault}
                onChange={(e) => setRestoreDeleteVault(e.target.checked)}
              />
              Delete vault after restore
            </label>
          </div>
          <Button
            variant="danger"
            icon={RotateCcw}
            busy={busy}
            disabled={project.mode === "strict" && !project.unlocked && !pass}
            onClick={() => void restore()}
          >
            Restore plaintext
          </Button>
        </div>
      </div>
    </Drawer>
  );
}

function ImportModal({
  file,
  onClose,
}: {
  file: SecretFile | null;
  onClose: () => void;
}) {
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const scanSecrets = useApp((s) => s.scanSecrets);
  const refreshVaultProjects = useApp((s) => s.refreshVaultProjects);
  const refreshStatus = useApp((s) => s.refreshStatus);

  const [strict, setStrict] = useState(false);
  const [profile, setProfile] = useState("default");
  const [pass, setPass] = useState("");
  const [pass2, setPass2] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [busy, setBusy] = useState(false);
  const [conflicts, setConflicts] = useState<string[] | null>(null);
  const [resolutions, setResolutions] = useState<Record<string, ConflictPrefer>>({});
  const dialogRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!file) return;
    setStrict(false);
    const fn = fileName(file.path).toLowerCase();
    setProfile(fn.startsWith(".env.") && fn.slice(5) ? fn.slice(5) : "default");
    setPass("");
    setPass2("");
    setConflicts(null);
    setResolutions({});
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [file, onClose]);

  if (!file) return null;

  const submit = async () => {
    if (strict) {
      if (!pass) {
        fail("Passphrase required", "Enter a passphrase for strict mode.");
        return;
      }
      if (pass !== pass2) {
        fail("Passphrases don't match", "Enter the same passphrase in both fields.");
        return;
      }
    }
    setBusy(true);
    try {
      const res = await api.secretsImport(
        file.path,
        strict,
        strict ? pass : null,
        conflicts ? resolutions : undefined,
        profile.trim() || null,
      );
      if (res.needs_resolution) {
        const init: Record<string, ConflictPrefer> = {};
        for (const k of res.conflicts) init[k] = "vault";
        setResolutions(init);
        setConflicts(res.conflicts);
        return;
      }
      await refreshVaultProjects();
      await refreshStatus();
      void scanSecrets();
      toast({
        kind: "ok",
        title: `Protected ${res.key_count} secret(s) in ${res.project_name}`,
        body: res.gitignore_added.length ? `Added to .gitignore: ${res.gitignore_added.join(", ")}` : "Replaced with a ClickGuard stub.",
      });
      onClose();
    } catch (err) {
      fail("Could not protect file", err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 grid place-items-center p-6">
      <div className="fade-in absolute inset-0 bg-black/55 backdrop-blur-sm" onClick={onClose} aria-hidden />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="import-vault-title"
        className="rise-in relative flex max-h-[90vh] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-border bg-popover shadow-[var(--elev-2)]"
      >
        <header className="flex items-center justify-between border-b border-border px-5 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="size-4 text-primary" aria-hidden />
            <h2 id="import-vault-title" className="text-[15px] font-bold">
              Protect {fileName(file.path)} with Vault
            </h2>
          </div>
          <IconButton label="Close" icon={X} onClick={onClose} />
        </header>

        <div className="flex flex-col gap-4 overflow-y-auto p-5 text-[12.5px] leading-relaxed">
          <Code>{file.path}</Code>

          {file.git_tracked ? (
            <Banner tone="danger" title="Tracked by Git — rotate these keys">
              Even after importing into the vault, previous Git commits still hold the old values. Rotate these keys and remove the file from Git
              history.
            </Banner>
          ) : null}

          <div className="rounded-xl border border-border bg-fg/[0.02] p-3.5 text-muted-foreground">
            <ul className="list-disc space-y-1 pl-4">
              <li>
                Overwrites and replaces <span className="font-mono text-foreground">{fileName(file.path)}</span> with an empty ClickGuard stub.
              </li>
              <li>
                Ensures <span className="font-mono text-foreground">.env*</span> (except <span className="font-mono">!.env.example</span>) and{" "}
                <span className="font-mono text-foreground">.clickguard.json</span> are listed in <span className="font-mono">.gitignore</span>.
              </li>
              <li>SSDs and cloud/OS backups can retain prior copies of deleted plaintext — rotate keys that were ever committed or synced.</li>
            </ul>
          </div>

          {conflicts ? (
            <div className="flex flex-col gap-2.5 rounded-xl border border-sev-medium/35 bg-sev-medium/[0.06] p-3.5">
              <div className="font-semibold text-foreground">Conflicting keys in existing project vault</div>
              <p className="text-[12px] text-muted-foreground">Choose which value to keep for each conflicting key:</p>
              {conflicts.map((k) => (
                <div key={k} className="flex items-center justify-between gap-3 rounded-lg border border-border bg-popover/70 px-3 py-2">
                  <span className="font-mono text-[12px] font-semibold">{k}</span>
                  <div className="flex gap-1.5">
                    {(["vault", "file"] as const).map((choice) => (
                      <button
                        key={choice}
                        type="button"
                        onClick={() => setResolutions((r) => ({ ...r, [k]: choice }))}
                        className={cx(
                          "cursor-pointer rounded-md px-2.5 py-1 text-[11.5px] font-medium ring-1 transition-colors",
                          resolutions[k] === choice
                            ? "bg-primary/15 text-primary ring-primary/35"
                            : "text-muted-foreground ring-border hover:text-foreground",
                        )}
                      >
                        {choice === "vault" ? "Keep vault" : "Use file"}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="flex flex-col gap-2.5">
              <div>
                <div className="eyebrow mb-1">Target profile</div>
                <TextInput
                  placeholder="default (or production, staging, local)"
                  value={profile}
                  onChange={(e) => setProfile(e.target.value)}
                  aria-label="Target vault profile"
                  className="font-mono text-[12px]"
                />
              </div>
              <div className="eyebrow">Protection mode</div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => setStrict(false)}
                  className={cx(
                    "flex cursor-pointer flex-col gap-1 rounded-xl border p-3 text-left transition-colors",
                    !strict ? "border-primary bg-primary/[0.08]" : "border-border hover:bg-fg/[0.03]",
                  )}
                >
                  <span className="text-[13px] font-semibold">Standard (Windows DPAPI)</span>
                  <span className="text-[11.5px] text-muted-foreground">Locked to your Windows user login. Instant unlock.</span>
                </button>
                <button
                  type="button"
                  onClick={() => setStrict(true)}
                  className={cx(
                    "flex cursor-pointer flex-col gap-1 rounded-xl border p-3 text-left transition-colors",
                    strict ? "border-primary bg-primary/[0.08]" : "border-border hover:bg-fg/[0.03]",
                  )}
                >
                  <span className="text-[13px] font-semibold">Strict (+ Passphrase)</span>
                  <span className="text-[11.5px] text-muted-foreground">Also stops same-user processes from decrypting without your passphrase.</span>
                </button>
              </div>

              {strict ? (
                <div className="mt-1 flex flex-col gap-2">
                  <div className="relative">
                    <TextInput
                      type={showPass ? "text" : "password"}
                      placeholder="New passphrase"
                      value={pass}
                      onChange={(e) => setPass(e.target.value)}
                      aria-label="New vault passphrase"
                      className="pr-9"
                    />
                    <button
                      type="button"
                      aria-label={showPass ? "Hide passphrase" : "Show passphrase"}
                      onClick={() => setShowPass((v) => !v)}
                      className="absolute top-1.5 right-1.5 grid size-6 cursor-pointer place-items-center rounded text-muted-foreground hover:text-foreground"
                    >
                      {showPass ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                    </button>
                  </div>
                  <TextInput
                    type={showPass ? "text" : "password"}
                    placeholder="Confirm passphrase"
                    value={pass2}
                    onChange={(e) => setPass2(e.target.value)}
                    aria-label="Confirm vault passphrase"
                  />
                </div>
              ) : null}
            </div>
          )}
        </div>

        <footer className="flex justify-end gap-2 border-t border-border px-5 py-4">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" icon={Lock} busy={busy} onClick={() => void submit()}>
            {conflicts ? "Merge into vault" : "Encrypt & replace with stub"}
          </Button>
        </footer>
      </div>
    </div>
  );
}

function RootsDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const scanSecrets = useApp((s) => s.scanSecrets);
  const [roots, setRoots] = useState<string[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setRoots(await api.secretsRootsGet());
    } catch (err) {
      fail("Could not load scan roots", err);
    }
  }, [fail]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

  const save = async (next: string[]) => {
    setBusy(true);
    try {
      const saved = await api.secretsRootsSet(next);
      setRoots(saved);
    } catch (err) {
      fail("Could not save scan roots", err);
    } finally {
      setBusy(false);
    }
  };

  const add = async () => {
    const val = draft.trim();
    if (!val) return;
    await save([...roots, val]);
    setDraft("");
    toast({ kind: "ok", title: "Scan root added" });
  };

  const remove = async (target: string) => {
    await save(roots.filter((r) => r !== target));
    toast({ kind: "info", title: "Scan root removed" });
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={
        <span className="flex items-center gap-2.5">
          <SlidersHorizontal className="size-4 text-primary" aria-hidden />
          <span className="text-[15px] font-bold">Secret scan roots</span>
        </span>
      }
    >
      <div className="flex flex-col gap-5">
        <p className="text-[12.5px] leading-relaxed text-muted-foreground">
          ClickGuard scans these folders (up to depth 8, files ≤ 1 MiB, skipping <span className="font-mono">node_modules</span>,{" "}
          <span className="font-mono">.git</span>, build outputs, and drive-root system directories) plus standard user credential paths like{" "}
          <span className="font-mono">.aws</span>, <span className="font-mono">.ssh</span>, and <span className="font-mono">.npmrc</span>.
        </p>

        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void add();
          }}
        >
          <TextInput
            placeholder="D:\Projects"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            aria-label="Folder path to scan"
          />
          <Button type="submit" variant="primary" icon={Plus} busy={busy} disabled={!draft.trim()}>
            Add
          </Button>
        </form>

        <ul className="flex flex-col gap-1.5">
          {roots.map((r) => (
            <li key={r} className="flex items-center gap-2 rounded-xl border border-border bg-fg/[0.02] py-1.5 pr-1.5 pl-3">
              <span className="min-w-0 flex-1 truncate font-mono text-[12px]" title={r}>
                {r}
              </span>
              <IconButton label={`Remove ${r}`} icon={Trash2} disabled={busy} onClick={() => void remove(r)} />
            </li>
          ))}
          {roots.length === 0 ? (
            <li className="flex items-center gap-2 rounded-xl border border-border px-3 py-3 text-[12px] text-muted-foreground">
              <Info className="size-4" aria-hidden /> No custom roots configured (only well-known user credential files will be scanned).
            </li>
          ) : null}
        </ul>

        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button
            variant="subtle"
            icon={RefreshCw}
            onClick={() => {
              onClose();
              void scanSecrets();
            }}
          >
            Rescan now
          </Button>
        </div>
      </div>
    </Drawer>
  );
}
