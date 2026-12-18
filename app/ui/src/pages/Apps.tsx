import {
  AppWindow,
  Ban,
  FolderOpen,
  Globe2,
  Lock,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  TerminalSquare,
  TriangleAlert,
  Wifi,
  WifiOff,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Banner, Button, Code, Drawer, Empty, SearchInput, Segmented, StatTile, Switch, TextInput } from "../components/ui";
import { cx } from "../lib/format";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type { AppNetEntry, AppNetResult } from "../lib/types";

type Filter = "all" | "online" | "blocked" | "tools";

const SOURCE_LABEL: Record<AppNetEntry["source"], string> = {
  "start-menu": "Start menu",
  installed: "Installed",
  "windows-tool": "Windows tool",
  online: "Seen online",
  rule: "Firewall rule",
};

/** Allowed / blocked / partly blocked, always with an icon and a word (never colour only). */
function StateBadge({ app }: { app: AppNetEntry }) {
  if (app.state === "blocked") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-sev-critical/12 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-sev-critical">
        <WifiOff className="size-3" aria-hidden />
        Blocked
      </span>
    );
  }
  if (app.state === "partial") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-sev-medium/15 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-sev-medium">
        <TriangleAlert className="size-3" aria-hidden />
        Partly blocked
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-ok/12 px-2 py-0.5 font-mono text-[10.5px] font-medium text-ok">
      <Wifi className="size-3" aria-hidden />
      Allowed
    </span>
  );
}

function OnlineCell({ n }: { n: number }) {
  if (n === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11.5px] text-foreground">
      <span className="relative flex size-2" aria-hidden>
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-ok/60" />
        <span className="relative inline-flex size-2 rounded-full bg-ok" />
      </span>
      {n} live
    </span>
  );
}

export function Apps() {
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const confirm = useApp((s) => s.confirm);

  const [apps, setApps] = useState<AppNetEntry[] | null>(null);
  const [admin, setAdmin] = useState(true);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<AppNetEntry | null>(null);
  const [files, setFiles] = useState<string[] | null>(null);
  const [manual, setManual] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.appsList();
      setApps(list.apps);
      setAdmin(list.admin);
      setSelected((cur) => (cur ? (list.apps.find((a) => a.id === cur.id) ?? null) : null));
    } catch (err) {
      fail("Could not list apps", err);
    } finally {
      setLoading(false);
    }
  }, [fail]);

  useEffect(() => {
    void load();
    // Live connection counts drift; refresh quietly while the page is open.
    const id = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 30_000);
    return () => window.clearInterval(id);
  }, [load]);

  // Which files a block covers, shown in the drawer before the user decides.
  useEffect(() => {
    setFiles(null);
    if (!selected) return;
    let live = true;
    api
      .appsFiles(selected.path)
      .then((f) => live && setFiles(f))
      .catch(() => live && setFiles([selected.path]));
    return () => {
      live = false;
    };
  }, [selected?.path]); // eslint-disable-line react-hooks/exhaustive-deps

  const counts = useMemo(() => {
    const list = apps ?? [];
    const tools = list.filter((a) => a.source === "windows-tool");
    return {
      all: list.length,
      online: list.filter((a) => a.online > 0).length,
      blocked: list.filter((a) => a.state !== "allowed").length,
      tools: tools.length,
      toolsBlocked: tools.filter((a) => a.state === "blocked").length,
      conns: list.reduce((n, a) => n + a.online, 0),
    };
  }, [apps]);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (apps ?? []).filter((a) => {
      if (filter === "online" && a.online === 0) return false;
      if (filter === "blocked" && a.state === "allowed") return false;
      if (filter === "tools" && a.source !== "windows-tool") return false;
      if (!s) return true;
      return a.name.toLowerCase().includes(s) || a.path.toLowerCase().includes(s) || a.publisher.toLowerCase().includes(s);
    });
  }, [apps, filter, q]);

  const report = (name: string, r: AppNetResult) => {
    if (r.state === "allowed") {
      toast({ kind: "ok", title: `${name} can use the internet again`, body: `${r.removed} firewall rule(s) removed.` });
      return;
    }
    const cut = r.dropped > 0 ? ` ${r.dropped} live connection(s) cut.` : "";
    if (r.still_online > 0) {
      toast({
        kind: "warn",
        title: `${name} is blocked`,
        body: `${r.added} rule(s) added.${cut} ${r.still_online} connection(s) are still open (IPv6): restart ${name} to end them.`,
      });
    } else {
      toast({ kind: "ok", title: `${name} is cut off the internet`, body: `${r.added} rule(s) added.${cut}` });
    }
  };

  const setBlocked = async (app: Pick<AppNetEntry, "id" | "name" | "path" | "source" | "hint">, blocked: boolean) => {
    if (blocked && app.source === "windows-tool") {
      const ok = await confirm({
        title: `Block ${app.name} from the internet?`,
        body: `${app.hint ?? ""} Some installers or admin scripts may need it online; you can allow it again here at any time.`,
        confirm: "Block internet",
        danger: true,
      });
      if (!ok) return;
    }
    setBusy(app.id);
    try {
      const r = await api.appsSetBlocked(app.path, blocked);
      report(app.name, r);
      await load();
    } catch (err) {
      fail(blocked ? `Could not block ${app.name}` : `Could not allow ${app.name}`, err);
    } finally {
      setBusy(null);
    }
  };

  const blockManual = async () => {
    const path = manual.trim().replace(/^"|"$/g, "");
    if (!path) return;
    const name = path.split("\\").pop() ?? path;
    await setBlocked({ id: path.toLowerCase(), name, path, source: "rule", hint: null }, true);
    setManual("");
  };

  return (
    <div className="flex h-full min-h-0 flex-col gap-5">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatTile label="Apps found" value={counts.all} sub="Start menu, installed & online" icon={AppWindow} onClick={() => setFilter("all")} />
        <StatTile
          label="Online now"
          value={counts.online}
          sub={`${counts.conns} live connection(s)`}
          icon={Globe2}
          onClick={() => setFilter("online")}
        />
        <StatTile
          label="Blocked"
          value={counts.blocked}
          sub={counts.blocked ? "Cut off the internet" : "Every app can go online"}
          icon={Ban}
          tone={counts.blocked ? "violet" : "primary"}
          onClick={() => setFilter("blocked")}
        />
        <StatTile
          label="Download tools blocked"
          value={`${counts.toolsBlocked}/${counts.tools}`}
          sub={counts.toolsBlocked === counts.tools && counts.tools > 0 ? "ClickFix downloads stopped" : "PowerShell, mshta, certutil…"}
          icon={TerminalSquare}
          tone={counts.toolsBlocked === counts.tools && counts.tools > 0 ? "ok" : "high"}
          onClick={() => setFilter("tools")}
        />
      </div>

      {!admin ? (
        <Banner
          tone="warn"
          title="Administrator needed to block or allow apps"
          action={
            <Button size="sm" variant="primary" icon={ShieldHalf} onClick={() => api.relaunchAdmin().catch((e) => fail("Elevation failed", e))}>
              Restart as administrator
            </Button>
          }
        >
          You can see every app and its live connections. Changing Windows Firewall rules needs elevation.
        </Banner>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <Segmented<Filter>
          label="Filter apps"
          value={filter}
          onChange={setFilter}
          options={[
            { value: "all", label: "All", count: counts.all },
            { value: "online", label: "Online", count: counts.online },
            { value: "blocked", label: "Blocked", count: counts.blocked },
            { value: "tools", label: "Windows tools", count: counts.tools },
          ]}
        />
        <div className="ml-auto flex items-center gap-2">
          <SearchInput value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search app, publisher, path…" className="w-64" />
          <Button size="md" variant="subtle" icon={RefreshCw} busy={loading} onClick={() => void load()}>
            Refresh
          </Button>
        </div>
      </div>

      <form
        className="flex items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void blockManual();
        }}
      >
        <TextInput
          value={manual}
          onChange={(e) => setManual(e.target.value)}
          placeholder="Not listed? Paste a program path, e.g. C:\Tools\app.exe"
          aria-label="Program path to block"
          className="flex-1 font-mono text-[12px]"
        />
        <Button type="submit" size="md" variant="outline" icon={Plus} disabled={!manual.trim() || !admin} busy={busy === manual.trim().toLowerCase()}>
          Block program
        </Button>
      </form>

      <div className="panel min-h-0 flex-1 overflow-auto">
        {!apps ? (
          <div className="skeleton m-4 h-64" />
        ) : rows.length === 0 ? (
          <div className="p-8">
            <Empty icon={AppWindow} title="No apps match" body="Switch to All or clear the search box." />
          </div>
        ) : (
          <table className="w-full text-left text-[12.5px]">
            <thead className="sticky top-0 z-10 border-b border-border bg-card/95 text-[11px] uppercase tracking-wider text-muted-foreground backdrop-blur">
              <tr>
                <th className="px-3 py-2.5">App</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Online</th>
                <th className="px-3 py-2.5">Program</th>
                <th className="px-3 py-2.5 text-right">Internet</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/70">
              {rows.map((a) => (
                <tr
                  key={a.id}
                  tabIndex={0}
                  onClick={() => setSelected(a)}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter") {
                      ev.preventDefault();
                      setSelected(a);
                    } else if (ev.key === "ArrowDown") {
                      ev.preventDefault();
                      (ev.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
                    } else if (ev.key === "ArrowUp") {
                      ev.preventDefault();
                      (ev.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
                    }
                  }}
                  className="cursor-pointer transition-colors hover:bg-fg/[0.03] focus-visible:bg-primary/[0.08]"
                >
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-2.5">
                      <span
                        className={cx(
                          "grid size-7 shrink-0 place-items-center rounded-md border border-border",
                          a.source === "windows-tool" ? "bg-sev-high/10 text-sev-high" : "bg-fg/[0.04] text-muted-foreground",
                        )}
                        aria-hidden
                      >
                        {a.source === "windows-tool" ? <TerminalSquare className="size-3.5" /> : <AppWindow className="size-3.5" />}
                      </span>
                      <div className="min-w-0">
                        <div className="max-w-[260px] truncate font-semibold text-foreground">{a.name}</div>
                        <div className="max-w-[260px] truncate text-[11px] text-muted-foreground">
                          {a.publisher || SOURCE_LABEL[a.source]}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <StateBadge app={a} />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <OnlineCell n={a.online} />
                  </td>
                  <td className="max-w-[220px] truncate px-3 py-2.5 font-mono text-[11px] text-muted-foreground xl:max-w-sm" title={a.path}>
                    {a.path}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-right" onClick={(ev) => ev.stopPropagation()}>
                    {a.protected ? (
                      <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground" title={a.protected}>
                        <Lock className="size-3" aria-hidden />
                        Protected
                      </span>
                    ) : (
                      <div className="inline-flex items-center gap-2">
                        {a.state === "partial" ? (
                          <Button size="sm" variant="ghost" disabled={!admin} busy={busy === a.id} onClick={() => void setBlocked(a, true)}>
                            Block new files
                          </Button>
                        ) : null}
                        <Switch
                          checked={a.state === "allowed"}
                          disabled={!admin || busy === a.id}
                          label={`Internet access for ${a.name}`}
                          onChange={(on) => void setBlocked(a, !on)}
                        />
                      </div>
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
                {selected.publisher ? `${selected.publisher} · ` : ""}
                {SOURCE_LABEL[selected.source]}
              </div>
            </div>
          ) : (
            ""
          )
        }
      >
        {selected ? (
          <div className="flex flex-col gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <StateBadge app={selected} />
              <OnlineCell n={selected.online} />
            </div>

            {selected.protected ? (
              <Banner tone="info" title="Can't be blocked">
                {selected.protected}. Cutting it off could break Windows or ClickGuard's protection.
              </Banner>
            ) : null}
            {selected.hint ? (
              <Banner tone="warn" title="Why block it">
                {selected.hint}
              </Banner>
            ) : null}
            {selected.state === "partial" ? (
              <Banner tone="warn" title={`${selected.missing} new program file(s) not blocked`}>
                The app probably updated and added new files. Block again to cover them.
              </Banner>
            ) : null}

            <div>
              <div className="text-[11px] uppercase tracking-wider text-muted-foreground">Program</div>
              <div className="mt-1 flex items-center gap-2">
                <Code className="flex-1 break-all">{selected.path}</Code>
                <Button
                  size="sm"
                  variant="subtle"
                  icon={FolderOpen}
                  disabled={!selected.exists}
                  onClick={() => api.revealPath(selected.path).catch((err) => fail("Could not open folder", err))}
                >
                  Reveal
                </Button>
              </div>
            </div>

            {selected.remotes.length ? (
              <div>
                <div className="text-[11px] uppercase tracking-wider text-muted-foreground">Talking to right now</div>
                <ul className="mt-1 flex flex-col gap-1">
                  {selected.remotes.map((r) => (
                    <li key={r}>
                      <Code>{r}</Code>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            <div>
              <div className="text-[11px] uppercase tracking-wider text-muted-foreground">
                {selected.state === "allowed" ? "Blocking covers" : "Blocked files"}
                {files ? ` (${files.length})` : ""}
              </div>
              <div className="mt-1 max-h-48 overflow-auto rounded-lg border border-border bg-fg/[0.02] p-2">
                {!files ? (
                  <div className="skeleton h-10" />
                ) : (
                  <ul className="flex flex-col gap-0.5 font-mono text-[11px] text-muted-foreground">
                    {files.map((f) => (
                      <li key={f} className="break-all">
                        {f}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <p className="mt-1.5 text-[11.5px] leading-relaxed text-muted-foreground">
                {selected.folder
                  ? "Helper programs in the app's folder are blocked too, so it can't get online through an updater or a background process."
                  : "Only this program file is blocked."}{" "}
                Rules block both incoming and outgoing traffic on every network.
              </p>
            </div>

            {!selected.protected ? (
              <div className="flex items-center gap-2 border-t border-border pt-3">
                {selected.state === "allowed" ? (
                  <Button variant="danger" icon={WifiOff} disabled={!admin || !selected.exists} busy={busy === selected.id} onClick={() => void setBlocked(selected, true)}>
                    Block internet
                  </Button>
                ) : (
                  <>
                    <Button variant="primary" icon={ShieldCheck} disabled={!admin} busy={busy === selected.id} onClick={() => void setBlocked(selected, false)}>
                      Allow internet
                    </Button>
                    {selected.state === "partial" ? (
                      <Button variant="outline" icon={ShieldAlert} disabled={!admin} busy={busy === selected.id} onClick={() => void setBlocked(selected, true)}>
                        Block new files
                      </Button>
                    ) : null}
                  </>
                )}
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
