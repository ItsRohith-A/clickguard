import {
  BadgeCheck,
  BadgeX,
  Clock,
  FolderOpen,
  History,
  RefreshCw,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Banner, Button, Code, Drawer, Empty, SearchInput, Segmented, StatTile } from "../components/ui";
import { fmtTime } from "../lib/format";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type { PersistenceDiff, PersistenceEntry } from "../lib/types";

type DiffFilter = "all" | "attention" | "added" | "changed" | "removed";

function DiffBadge({ change }: { change: PersistenceDiff }) {
  if (change === "added") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-sev-high/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-sev-high">
        <ShieldAlert className="size-3" aria-hidden />
        New
      </span>
    );
  }
  if (change === "changed") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-sev-medium/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-sev-medium">
        <Clock className="size-3" aria-hidden />
        Changed
      </span>
    );
  }
  if (change === "removed") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-fg/[0.08] px-2 py-0.5 font-mono text-[10px] font-semibold text-muted-foreground">
        Removed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-ok/12 px-2 py-0.5 font-mono text-[10px] font-medium text-ok">
      Tracked
    </span>
  );
}

export function Persistence() {
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const confirm = useApp((s) => s.confirm);

  const [entries, setEntries] = useState<PersistenceEntry[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [filter, setFilter] = useState<DiffFilter>("all");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<PersistenceEntry | null>(null);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const list = await api.persistenceList();
      setEntries(list);
    } catch (err) {
      fail("Could not snapshot persistence entries", err);
    } finally {
      setBusy(false);
    }
  }, [fail]);

  useEffect(() => {
    void load();
  }, [load]);

  const counts = useMemo(() => {
    const list = entries ?? [];
    const added = list.filter((e) => e.change === "added").length;
    const changed = list.filter((e) => e.change === "changed").length;
    const removed = list.filter((e) => e.change === "removed").length;
    return {
      all: list.length,
      attention: added + changed + removed,
      added,
      changed,
      removed,
    };
  }, [entries]);

  const rows = useMemo(() => {
    const list = entries ?? [];
    const s = q.trim().toLowerCase();
    return list.filter((e) => {
      if (filter === "attention" && e.change === "unchanged") return false;
      if (filter === "added" && e.change !== "added") return false;
      if (filter === "changed" && e.change !== "changed") return false;
      if (filter === "removed" && e.change !== "removed") return false;
      if (!s) return true;
      return (
        e.name.toLowerCase().includes(s) ||
        e.location.toLowerCase().includes(s) ||
        e.command.toLowerCase().includes(s) ||
        e.signer.toLowerCase().includes(s) ||
        e.category.toLowerCase().includes(s)
      );
    });
  }, [entries, filter, q]);

  const handleDisable = async (e: PersistenceEntry) => {
    const ok = await confirm({
      title: `Disable ${e.name}?`,
      body: `This disables (for scheduled tasks) or removes with backup (for Run/Startup entries) ${e.location}. You can restore from the backup folder later.`,
      confirm: "Disable entry",
      danger: true,
    });
    if (!ok) return;
    setActionBusy(e.id);
    try {
      const msg = await api.persistenceDisable(e.id);
      toast({ kind: "ok", title: `Disabled ${e.name}`, body: msg });
      setSelected(null);
      await load();
    } catch (err) {
      fail("Could not disable persistence entry", err);
    } finally {
      setActionBusy(null);
    }
  };

  const handleDelete = async (e: PersistenceEntry) => {
    const ok = await confirm({
      title: `Delete ${e.name}?`,
      body: `ClickGuard will back up and delete ${e.location}. Malware often recreates Run keys if its running process is still active — contain the process too if needed.`,
      confirm: "Back up & delete",
      danger: true,
    });
    if (!ok) return;
    setActionBusy(e.id);
    try {
      const backup = await api.persistenceDelete(e.id);
      toast({ kind: "ok", title: `Deleted ${e.name}`, body: `Backup: ${backup}` });
      setSelected(null);
      await load();
    } catch (err) {
      fail("Could not delete persistence entry", err);
    } finally {
      setActionBusy(null);
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col gap-5">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatTile label="Tracked entries" value={counts.all} sub="Run keys, scheduled tasks, Startup" icon={History} />
        <StatTile
          label="New since last snapshot"
          value={counts.added}
          sub={counts.added > 0 ? "Added since previous check" : "No new additions"}
          icon={ShieldAlert}
          tone={counts.added > 0 ? "critical" : "ok"}
        />
        <StatTile
          label="Changed"
          value={counts.changed}
          sub="Modified command line or target"
          icon={Clock}
          tone={counts.changed > 0 ? "high" : "ok"}
        />
        <StatTile label="Removed" value={counts.removed} sub="Present in previous snapshot only" icon={Trash2} />
      </div>

      <Banner
        tone="info"
        title="Persistence snapshot & diff"
        action={
          <Button size="sm" variant="subtle" icon={RefreshCw} busy={busy} onClick={() => void load()}>
            Refresh snapshot
          </Button>
        }
      >
        Daily snapshots save to the data folder so new Run keys, scheduled tasks and Startup shortcuts stand out with signer status and first-seen history.
      </Banner>

      <div className="flex flex-wrap items-center gap-3">
        <Segmented<DiffFilter>
          label="Filter persistence entries"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All", count: counts.all },
            { value: "attention", label: "Changes", count: counts.attention },
            { value: "added", label: "New", count: counts.added },
            { value: "changed", label: "Modified", count: counts.changed },
            { value: "removed", label: "Removed", count: counts.removed },
          ]}
        />
        <div className="ml-auto flex items-center gap-2">
          <SearchInput value={q} onChange={(ev) => setQ(ev.target.value)} placeholder="Search name, command, signer…" className="w-72" />
        </div>
      </div>

      <div className="panel min-h-0 flex-1 overflow-auto">
        {!entries ? (
          <div className="skeleton m-4 h-64" />
        ) : rows.length === 0 ? (
          <div className="p-8">
            <Empty icon={History} title="No persistence entries match this filter" body="Try switching to All or clearing the search box." />
          </div>
        ) : (
          <table className="w-full text-left text-[12.5px]">
            <thead className="sticky top-0 z-10 bg-card/95 backdrop-blur border-b border-border text-[11px] uppercase tracking-wider text-muted-foreground">
              <tr>
                <th className="px-3 py-2.5">Change</th>
                <th className="px-3 py-2.5">Category</th>
                <th className="px-3 py-2.5">Name</th>
                <th className="px-3 py-2.5">Signer</th>
                <th className="px-3 py-2.5">Command / Target</th>
                <th className="px-3 py-2.5">First seen</th>
                <th className="px-3 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/70">
              {rows.map((e) => (
                <tr
                  key={e.id}
                  tabIndex={0}
                  onClick={() => setSelected(e)}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                      ev.preventDefault();
                      setSelected(e);
                    } else if (ev.key === "ArrowDown") {
                      ev.preventDefault();
                      (ev.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                    } else if (ev.key === "ArrowUp") {
                      ev.preventDefault();
                      (ev.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                    }
                  }}
                  className="cursor-pointer hover:bg-fg/[0.03] focus-visible:bg-primary/[0.08] transition-colors"
                >
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <DiffBadge change={e.change} />
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-muted-foreground">{e.category}</td>
                  <td className="px-3 py-2.5 font-semibold text-foreground">{e.name}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    {e.signed === true ? (
                      <span className="inline-flex items-center gap-1 text-ok">
                        <BadgeCheck className="size-3.5" aria-hidden />
                        <span className="max-w-32 truncate">{e.signer || "Signed"}</span>
                      </span>
                    ) : e.signed === false ? (
                      <span className="inline-flex items-center gap-1 text-sev-high">
                        <BadgeX className="size-3.5" aria-hidden />
                        Unsigned
                      </span>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 max-w-[200px] xl:max-w-xs truncate font-mono text-[11px] text-muted-foreground">{e.command}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-muted-foreground">{fmtTime(e.first_seen)}</td>
                  <td className="px-3 py-2.5 text-right whitespace-nowrap" onClick={(ev) => ev.stopPropagation()}>
                    {e.removable ? (
                      <div className="inline-flex items-center gap-1.5">
                        <Button size="sm" variant="ghost" busy={actionBusy === e.id} onClick={() => void handleDisable(e)}>
                          Disable
                        </Button>
                        <Button size="sm" variant="subtle" busy={actionBusy === e.id} onClick={() => void handleDelete(e)}>
                          Delete
                        </Button>
                      </div>
                    ) : (
                      <span className="text-[11px] text-muted-foreground">Snapshot history</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <Drawer
        open={!!selected}
        onClose={() => setSelected(null)}
        title={
          selected ? (
            <div>
              <div className="text-[15px] font-bold">{selected.name}</div>
              <div className="text-[11px] text-muted-foreground">
                {selected.category} · First seen {fmtTime(selected.first_seen)}
              </div>
            </div>
          ) : (
            ""
          )
        }
      >
        {selected ? (
          <div className="flex flex-col gap-4">
            <div className="flex items-center gap-2">
              <DiffBadge change={selected.change} />
              {selected.signed === true ? (
                <span className="inline-flex items-center gap-1 text-[12px] text-ok">
                  <BadgeCheck className="size-3.5" aria-hidden />
                  Signed ({selected.signer || "Microsoft / Trusted"})
                </span>
              ) : selected.signed === false ? (
                <span className="inline-flex items-center gap-1 text-[12px] text-sev-high">
                  <BadgeX className="size-3.5" aria-hidden />
                  Unsigned executable
                </span>
              ) : null}
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-muted-foreground">Location</div>
              <Code className="mt-1 block">{selected.location}</Code>
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wider text-muted-foreground">Command</div>
              <Code className="mt-1 block">{selected.command}</Code>
            </div>
            {selected.exe_path ? (
              <div>
                <div className="text-[11px] uppercase tracking-wider text-muted-foreground">Executable path</div>
                <div className="mt-1 flex items-center gap-2">
                  <Code className="flex-1">{selected.exe_path}</Code>
                  <Button
                    size="sm"
                    variant="subtle"
                    icon={FolderOpen}
                    onClick={() => api.revealPath(selected.exe_path).catch((err) => fail("Could not open folder", err))}
                  >
                    Reveal
                  </Button>
                </div>
              </div>
            ) : null}
            {selected.removable ? (
              <div className="flex items-center gap-2 pt-2 border-t border-border">
                <Button variant="subtle" busy={actionBusy === selected.id} onClick={() => void handleDisable(selected)}>
                  Disable
                </Button>
                <Button variant="danger" busy={actionBusy === selected.id} onClick={() => void handleDelete(selected)}>
                  Back up & delete
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
