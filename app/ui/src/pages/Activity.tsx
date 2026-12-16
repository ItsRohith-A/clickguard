import { Activity as ActivityIcon, ChevronRight, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

import { Button, Code, Empty, SearchInput, Segmented, SevBadge } from "../components/ui";
import { api } from "../lib/ipc";
import { cx, fmtDateTime, fmtTime, sevRank } from "../lib/format";
import { useApp } from "../lib/store";
import type { EventItem } from "../lib/types";

type Min = "all" | "medium" | "high";

/** Group events by calendar day for the timeline. */
function dayKey(iso: string) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "Unknown date" : d.toLocaleDateString([], { weekday: "long", month: "long", day: "numeric" });
}

export function Activity() {
  const fail = useApp((s) => s.fail);
  const [events, setEvents] = useState<EventItem[] | null>(null);
  const [min, setMin] = useState<Min>("all");
  const [source, setSource] = useState("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      setEvents(await api.recentEvents(500));
    } catch (err) {
      fail("Could not read the event log", err);
    } finally {
      setBusy(false);
    }
  }, [fail]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 10_000);
    return () => window.clearInterval(id);
  }, [load]);

  const sources = useMemo(() => ["all", ...new Set((events ?? []).map((e) => e.source))], [events]);
  const list = useMemo(() => {
    const s = q.trim().toLowerCase();
    const floor = min === "high" ? 2 : min === "medium" ? 1 : -1;
    return (events ?? []).filter(
      (e) =>
        sevRank(e.severity) >= floor &&
        (source === "all" || e.source === source) &&
        (!s || e.summary.toLowerCase().includes(s) || e.detail.toLowerCase().includes(s)),
    );
  }, [events, min, source, q]);

  const days = useMemo(() => {
    const m = new Map<string, Array<{ e: EventItem; i: number }>>();
    list.forEach((e, i) => {
      const k = dayKey(e.time);
      m.set(k, [...(m.get(k) ?? []), { e, i }]);
    });
    return [...m.entries()];
  }, [list]);

  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      <div className="glass flex flex-wrap items-center gap-3 px-4 py-3">
        <Segmented<Min>
          label="Minimum severity"
          value={min}
          onChange={setMin}
          options={[
            { value: "all", label: "All" },
            { value: "medium", label: "Medium+" },
            { value: "high", label: "High+" },
          ]}
        />
        <div className="flex flex-wrap gap-1" role="radiogroup" aria-label="Source">
          {sources.map((s) => (
            <button
              key={s}
              type="button"
              role="radio"
              aria-checked={source === s}
              onClick={() => setSource(s)}
              className={cx(
                "h-7 cursor-pointer rounded-lg px-2.5 font-mono text-[11px] uppercase transition-colors",
                source === s ? "bg-primary/12 text-primary ring-1 ring-primary/25" : "text-muted-foreground hover:bg-fg/[0.06]",
              )}
            >
              {s}
            </button>
          ))}
        </div>
        <SearchInput className="min-w-48 flex-1" placeholder="Search events…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search events" />
        <Button variant="subtle" icon={RefreshCw} busy={busy} onClick={() => void load()}>
          Refresh
        </Button>
      </div>

      <section className="glass min-h-0 flex-1 overflow-y-auto px-5 py-4">
        {events === null ? (
          <div className="space-y-2">
            {[0, 1, 2, 3, 4].map((i) => (
              <div key={i} className="skeleton h-12" />
            ))}
          </div>
        ) : list.length === 0 ? (
          <Empty icon={ActivityIcon} title="No events" body="Alerts, blocks, kills and clean-ups are recorded here." />
        ) : (
          days.map(([day, items]) => (
            <div key={day} className="mb-5">
              <div className="eyebrow sticky top-0 z-10 -mx-1 bg-card/80 px-1 py-1.5 backdrop-blur">{day}</div>
              <ol className="relative mt-2 ml-2 border-l border-border">
                {items.map(({ e, i }) => (
                  <li key={i} className="relative pb-2 pl-5">
                    <span
                      className={cx(
                        "absolute top-3.5 -left-[5px] size-[9px] rounded-full ring-4 ring-card",
                        e.severity === "Critical" ? "bg-sev-critical" : e.severity === "High" ? "bg-sev-high" : e.severity === "Medium" ? "bg-sev-medium" : "bg-sev-low",
                      )}
                      aria-hidden
                    />
                    <button
                      type="button"
                      onClick={() => setOpen(open === i ? null : i)}
                      aria-expanded={open === i}
                      className="flex w-full cursor-pointer items-center gap-3 rounded-lg px-2 py-2 text-left hover:bg-fg/[0.04]"
                    >
                      <span className="tabular w-16 shrink-0 font-mono text-[11px] text-muted-foreground" title={fmtDateTime(e.time)}>
                        {fmtTime(e.time)}
                      </span>
                      <span className="w-[86px] shrink-0">
                        <SevBadge severity={e.severity} />
                      </span>
                      <span className="w-20 shrink-0 font-mono text-[10.5px] text-muted-foreground uppercase">{e.source}</span>
                      <span className="min-w-0 flex-1 truncate text-[12.5px]">{e.summary}</span>
                      {e.detail ? <ChevronRight className={cx("size-4 shrink-0 text-muted-foreground transition-transform", open === i && "rotate-90")} aria-hidden /> : null}
                    </button>
                    {open === i && e.detail ? <Code className="fade-in mt-1 ml-2">{e.detail}</Code> : null}
                  </li>
                ))}
              </ol>
            </div>
          ))
        )}
      </section>
    </div>
  );
}
