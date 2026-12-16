import { ClipboardCheck, FolderOpen, Plus, ScanText, ShieldCheck, Trash2, TriangleAlert, Undo2 } from "lucide-react";
import { useEffect, useState } from "react";

import { AppearancePanel } from "../components/Appearance";
import { Banner, Button, Code, IconButton, Panel, SevBadge, TextArea, TextInput } from "../components/ui";
import { api } from "../lib/ipc";
import { useApp } from "../lib/store";
import type { Hit } from "../lib/types";

export function Tools() {
  const status = useApp((s) => s.status);
  const toast = useApp((s) => s.toast);
  const fail = useApp((s) => s.fail);
  const confirm = useApp((s) => s.confirm);

  const [text, setText] = useState("");
  const [hits, setHits] = useState<Hit[] | null>(null);
  const [allow, setAllow] = useState<string[]>([]);
  const [domain, setDomain] = useState("");

  useEffect(() => {
    api.allowlistGet().then(setAllow).catch(() => {});
  }, []);

  const check = async () => {
    try {
      setHits(await api.checkText(text));
    } catch (err) {
      fail("Check failed", err);
    }
  };

  const add = async () => {
    const d = domain.trim();
    if (!d) return;
    try {
      setAllow(await api.allowlistAdd(d));
      setDomain("");
      toast({ kind: "ok", title: `Trusted ${d}` });
    } catch (err) {
      fail("Could not add the domain", err);
    }
  };

  const release = async () => {
    const ok = await confirm({
      title: "Put the blocked text back on the clipboard?",
      body: "Only do this if you wrote it yourself or it comes from documentation you trust. Websites that ask you to paste commands to “verify you are human” are always malware.",
      confirm: "Release it",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.releaseBlocked();
      toast({ kind: "warn", title: "Released to the clipboard", body: "It won't be blocked again." });
    } catch (err) {
      fail("Release failed", err);
    }
  };

  return (
    <div className="grid grid-cols-12 gap-5">
      <Panel className="col-span-12 xl:col-span-7" eyebrow="Analyzer" title="Is this command safe to run?" icon={ScanText}>
        <TextArea rows={6} placeholder="Paste a command a website or message asked you to run…" value={text} onChange={(e) => setText(e.target.value)} aria-label="Command to check" />
        <div className="mt-3 flex items-center gap-3">
          <Button variant="primary" icon={ScanText} disabled={!text.trim()} onClick={() => void check()}>
            Check
          </Button>
          <span className="text-[11.5px] text-muted-foreground">Checked locally. Nothing is run or sent anywhere.</span>
        </div>
        {hits ? (
          <div className="rise-in mt-4">
            {hits.length === 0 ? (
              <Banner tone="ok" title="No ClickFix patterns found">That doesn't prove it's safe — only run commands from sources you trust.</Banner>
            ) : (
              <div className="flex flex-col gap-2">
                <Banner tone="danger" title="Do not run this">It matches patterns used by paste-and-run malware.</Banner>
                {hits.map((h, i) => (
                  <div key={i} className="flex items-start gap-3 rounded-xl border border-border bg-fg/[0.02] px-3 py-2.5">
                    <SevBadge severity={h.severity} />
                    <div className="min-w-0">
                      <div className="font-mono text-[11px] text-muted-foreground">{h.rule}</div>
                      <div className="text-[12.5px]">{h.why}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : null}
      </Panel>

      <div className="col-span-12 flex flex-col gap-5 xl:col-span-5">
        <Panel eyebrow="Clipboard" title="Last blocked paste" icon={ClipboardCheck}>
          {status?.last_blocked ? (
            <>
              <Code>{status.last_blocked}</Code>
              <Button className="mt-3" variant="outline" icon={Undo2} onClick={() => void release()}>
                Put it back…
              </Button>
            </>
          ) : (
            <div className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
              <ShieldCheck className="size-4 text-ok" aria-hidden /> Nothing has been blocked.
            </div>
          )}
        </Panel>

        <Panel eyebrow="Allowlist" title="Trusted installer domains" icon={ShieldCheck}>
          <p className="text-[12px] text-muted-foreground">
            Download-and-run commands from these domains are not blocked (for example <span className="font-mono">get.scoop.sh</span>). Lure
            comments are blocked regardless.
          </p>
          <form
            className="mt-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void add();
            }}
          >
            <TextInput placeholder="get.scoop.sh" value={domain} onChange={(e) => setDomain(e.target.value)} aria-label="Domain to trust" />
            <Button type="submit" variant="subtle" icon={Plus} disabled={!domain.trim()}>
              Add
            </Button>
          </form>
          <ul className="mt-3 flex flex-col gap-1.5">
            {allow.map((d) => (
              <li key={d} className="flex items-center gap-2 rounded-lg border border-border bg-fg/[0.02] py-1 pr-1 pl-3">
                <span className="min-w-0 flex-1 truncate font-mono text-[12px]">{d}</span>
                <IconButton
                  label={`Remove ${d}`}
                  icon={Trash2}
                  onClick={() =>
                    api
                      .allowlistRemove(d)
                      .then(setAllow)
                      .catch((e) => fail("Could not remove the domain", e))
                  }
                />
              </li>
            ))}
            {allow.length === 0 ? (
              <li className="flex items-center gap-2 text-[12px] text-muted-foreground">
                <TriangleAlert className="size-3.5" aria-hidden /> No trusted domains.
              </li>
            ) : null}
          </ul>
        </Panel>

        <Panel eyebrow="Data" title="Logs, backups and quarantine" icon={FolderOpen}>
          <Code>{status?.data_dir ?? "…"}</Code>
          <Button className="mt-3" variant="subtle" icon={FolderOpen} onClick={() => api.openDataDir().catch((e) => fail("Could not open the folder", e))}>
            Open folder
          </Button>
        </Panel>
      </div>

      <AppearancePanel className="col-span-12" />
    </div>
  );
}
