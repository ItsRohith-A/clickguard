import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Info,
  Loader2,
  type LucideIcon,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { type ButtonHTMLAttributes, type ComponentProps, type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react";

import { cx } from "../lib/format";
import { useCountUp, useTick } from "../lib/motion";
import type { Severity } from "../lib/types";

// ---------------------------------------------------------------- buttons

type Variant = "primary" | "subtle" | "ghost" | "danger" | "outline";
type Size = "sm" | "md" | "lg";

const variants: Record<Variant, string> = {
  primary: "btn-primary font-semibold active:scale-[0.97]",
  subtle: "bg-fg/[0.06] text-foreground border border-fg/[0.08] hover:bg-fg/[0.1] active:scale-[0.98]",
  ghost: "text-muted-foreground hover:bg-fg/[0.07] hover:text-foreground active:scale-[0.97]",
  danger: "bg-danger text-danger-foreground font-semibold hover:brightness-110 active:scale-[0.98]",
  outline: "border border-border-strong text-foreground hover:bg-fg/[0.05] active:scale-[0.98]",
};
const sizes: Record<Size, string> = {
  sm: "h-7 px-2.5 text-[12px] gap-1.5 rounded-[var(--radius-ctl)]",
  md: "h-8 px-3 text-[12.5px] gap-1.5 rounded-[var(--radius-ctl)]",
  lg: "h-10 px-4 text-[13.5px] gap-2 rounded-[var(--radius-ctl)]",
};

export function Button({
  variant = "subtle",
  size = "md",
  icon: Icon,
  busy,
  className,
  children,
  disabled,
  ...props
}: ComponentProps<"button"> & { variant?: Variant; size?: Size; icon?: LucideIcon; busy?: boolean }) {
  return (
    <button
      type="button"
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      className={cx(
        "inline-flex shrink-0 cursor-pointer items-center justify-center whitespace-nowrap font-medium transition-[background-color,filter,transform,color,border-color,box-shadow] duration-200 ease-[var(--ease-out)]",
        "disabled:pointer-events-none disabled:opacity-45",
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    >
      {busy ? <Loader2 className="size-3.5 animate-spin" aria-hidden /> : Icon ? <Icon className="size-3.5" aria-hidden /> : null}
      {children}
    </button>
  );
}

/** Square icon button; `label` is the accessible name and the tooltip. */
export function IconButton({
  label,
  icon: Icon,
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string; icon: LucideIcon }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={cx(
        "inline-flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-[var(--radius-ctl)] text-muted-foreground transition-colors duration-150 hover:bg-fg/[0.07] hover:text-foreground disabled:pointer-events-none disabled:opacity-40",
        className,
      )}
      {...props}
    >
      <Icon className="size-4" aria-hidden />
    </button>
  );
}

// ---------------------------------------------------------------- switch

export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cx(
        "relative inline-flex h-[22px] w-[40px] shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-200 disabled:cursor-not-allowed disabled:opacity-45",
        checked ? "border-transparent bg-brand" : "border-border-strong bg-fg/[0.08]",
      )}
    >
      <span
        className={cx(
          "inline-block size-4 rounded-full bg-white shadow-sm transition-transform duration-200 ease-[cubic-bezier(0.22,1,0.36,1)]",
          checked ? "translate-x-[20px]" : "translate-x-[3px]",
        )}
      />
    </button>
  );
}

// ---------------------------------------------------------------- surfaces

export function Panel({
  title,
  eyebrow,
  icon: Icon,
  actions,
  className,
  bodyClassName,
  children,
}: {
  title?: ReactNode;
  eyebrow?: string;
  icon?: LucideIcon;
  actions?: ReactNode;
  className?: string;
  bodyClassName?: string;
  children: ReactNode;
}) {
  return (
    <section className={cx("glass flex min-w-0 flex-col", className)}>
      {title || actions ? (
        <header className="flex min-h-[60px] items-center gap-3 px-5 pt-4 pb-3">
          {Icon ? <IconChip icon={Icon} /> : null}
          <div className="min-w-0 flex-1">
            {/* `eyebrow` names the section; `title` then reads as its current state underneath. */}
            <h2 className="truncate text-[14px] font-semibold tracking-tight">{eyebrow ?? title}</h2>
            {eyebrow && title ? <div className="truncate text-[11.5px] text-muted-foreground">{title}</div> : null}
          </div>
          {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      <div className={cx("min-h-0 flex-1 px-5 pb-5", !(title || actions) && "pt-5", bodyClassName)}>{children}</div>
    </section>
  );
}

/** Small neutral square holding an icon (module / section marker). */
export function IconChip({ icon: Icon, className }: { icon: LucideIcon; className?: string }) {
  return (
    <span className={cx("grid size-7 shrink-0 place-items-center rounded-md border border-border bg-fg/[0.04] text-muted-foreground", className)}>
      <Icon className="size-3.5" aria-hidden />
    </span>
  );
}

// ---------------------------------------------------------------- severity

const SEV: Record<Severity, { icon: LucideIcon; cls: string; label: string }> = {
  Critical: { icon: AlertOctagon, cls: "text-sev-critical bg-sev-critical/12 ring-sev-critical/30", label: "Critical" },
  High: { icon: ShieldAlert, cls: "text-sev-high bg-sev-high/12 ring-sev-high/30", label: "High" },
  Medium: { icon: AlertTriangle, cls: "text-sev-medium bg-sev-medium/12 ring-sev-medium/30", label: "Medium" },
  Low: { icon: Info, cls: "text-sev-low bg-sev-low/12 ring-sev-low/25", label: "Low" },
};

/** Severity badge: icon + word, never colour alone. `null` shows a neutral "Clean". */
export function SevBadge({ severity, compact }: { severity: Severity | null; compact?: boolean }) {
  if (!severity) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-ok/10 px-1.5 py-0.5 text-[11px] font-semibold text-ok ring-1 ring-ok/25 ring-inset">
        <CheckCircle2 className="size-3" aria-hidden />
        {compact ? null : "Clean"}
        {compact ? <span className="sr-only">Clean</span> : null}
      </span>
    );
  }
  const s = SEV[severity];
  return (
    <span
      className={cx(
        "inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-semibold whitespace-nowrap ring-1 ring-inset",
        s.cls,
      )}
    >
      <s.icon className="size-3" aria-hidden />
      {s.label}
    </span>
  );
}

export function sevTextClass(s: Severity | null): string {
  switch (s) {
    case "Critical":
      return "text-sev-critical";
    case "High":
      return "text-sev-high";
    case "Medium":
      return "text-sev-medium";
    case "Low":
      return "text-sev-low";
    default:
      return "text-ok";
  }
}

// ---------------------------------------------------------------- data

/** Tiny area sparkline. */
export function Sparkline({ values, className, label }: { values: number[]; className?: string; label: string }) {
  const id = useId();
  const w = 120;
  const h = 36;
  if (values.length < 2) {
    return <div className={cx("h-9", className)} aria-hidden />;
  }
  const max = Math.max(1, ...values);
  const step = w / (values.length - 1);
  const pts = values.map((v, i) => [i * step, h - 3 - (v / max) * (h - 8)] as const);
  const line = pts.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${line} L${w},${h} L0,${h} Z`;
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className={cx("h-9 w-full", className)} role="img" aria-label={label}>
      <defs>
        <linearGradient id={`g${id}`} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="currentColor" stopOpacity="0.35" />
          <stop offset="1" stopColor="currentColor" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#g${id})`} />
      <path d={line} fill="none" stroke="currentColor" strokeWidth="1.6" vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
}

/**
 * A figure that counts up when it first appears and flashes the direction it moves later.
 * `higherIsBetter: false` for counts of problems (alerts, findings).
 */
export function CountUp({
  value,
  decimals = 0,
  higherIsBetter = true,
  className,
}: {
  value: number;
  decimals?: number;
  higherIsBetter?: boolean;
  className?: string;
}) {
  const shown = useCountUp(value);
  const tick = useTick(value, higherIsBetter);
  return (
    <span className={cx("tabular", tick, className)}>
      {shown.toLocaleString(undefined, { minimumFractionDigits: decimals, maximumFractionDigits: decimals })}
    </span>
  );
}

export function StatTile({
  label,
  value,
  sub,
  icon: Icon,
  tone = "primary",
  spark,
  onClick,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  icon: LucideIcon;
  tone?: "primary" | "critical" | "high" | "ok" | "violet";
  spark?: number[];
  onClick?: () => void;
}) {
  const toneCls = {
    primary: "text-primary",
    critical: "text-sev-critical",
    high: "text-sev-high",
    ok: "text-ok",
    violet: "text-info",
  }[tone];
  const sparkCls = {
    primary: "text-primary",
    critical: "text-sev-critical",
    high: "text-sev-high",
    ok: "text-ok",
    violet: "text-info",
  }[tone];
  const Comp = onClick ? "button" : "div";
  return (
    <Comp
      type={onClick ? "button" : undefined}
      onClick={onClick}
      className={cx(
        "glass group relative flex min-w-0 flex-col gap-2 overflow-hidden p-4 text-left",
        onClick && "lift cursor-pointer",
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[12px] font-medium text-muted-foreground">{label}</span>
        <span className={cx("grid size-7 shrink-0 place-items-center rounded-md border border-border bg-fg/[0.04]", toneCls)}>
          <Icon className="size-3.5" aria-hidden />
        </span>
      </div>
      <div className="tabular text-[24px] leading-none font-bold tracking-tight">
        {typeof value === "number" ? <CountUp value={value} higherIsBetter={tone === "ok" || tone === "primary"} /> : value}
      </div>
      {sub ? <div className="truncate text-[12px] text-muted-foreground">{sub}</div> : null}
      {spark ? <Sparkline values={spark} className={cx("-mx-1 -mb-1 opacity-80", sparkCls)} label={`${label} trend`} /> : null}
    </Comp>
  );
}

/** Circular score gauge. */
export function RingGauge({ value, size = 168, stroke = 12, children }: { value: number; size?: number; stroke?: number; children?: ReactNode }) {
  const id = useId();
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(100, value));
  return (
    <div className="relative grid place-items-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90" aria-hidden>
        <defs>
          <linearGradient id={`ring${id}`} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="var(--primary)" />
            <stop offset="1" stopColor="var(--brand-2)" />
          </linearGradient>
        </defs>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="currentColor" strokeWidth={stroke} className="text-fg/[0.07]" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={`url(#ring${id})`}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={c * (1 - v / 100)}
          style={{ transition: "stroke-dashoffset 900ms cubic-bezier(0.22,1,0.36,1)", filter: "drop-shadow(0 0 10px var(--glow-1))" }}
        />
      </svg>
      <div className="absolute inset-0 grid place-items-center">{children}</div>
    </div>
  );
}

/** Exon-style double-concentric segmented radial health gauge. */
export function SegmentedArcGauge({
  value,
  segments = 22,
  children,
}: {
  value: number;
  segments?: number;
  children?: ReactNode;
}) {
  const v = Math.max(0, Math.min(100, value));
  const activeCount = Math.round((v / 100) * segments);
  const startDeg = -84;
  const endDeg = 84;
  const step = segments > 1 ? (endDeg - startDeg) / (segments - 1) : 0;

  return (
    <div className="relative mx-auto flex h-[176px] w-[300px] flex-col items-center justify-center">
      <svg width="300" height="176" viewBox="0 0 300 176" aria-hidden>
        <g transform="translate(150, 142)">
          {Array.from({ length: segments }).map((_, i) => {
            const angle = startDeg + i * step;
            const on = i < activeCount;
            const fill = on
              ? v >= 70
                ? i > segments * 0.2 && i < segments * 0.65
                  ? "var(--brand-2)"
                  : "var(--primary)"
                : v >= 40
                  ? "var(--sev-medium)"
                  : "var(--sev-critical)"
              : "currentColor";
            return (
              <g key={i} transform={`rotate(${angle.toFixed(1)})`}>
                <rect
                  x="-4.5"
                  y="-124"
                  width="9"
                  height="21"
                  rx="4.2"
                  fill={fill}
                  className={on ? "transition-colors duration-300" : "text-fg/[0.08]"}
                  style={on ? { filter: "drop-shadow(0 0 6px color-mix(in oklab, var(--primary) 35%, transparent))" } : undefined}
                />
                <rect
                  x="-3.5"
                  y="-98"
                  width="7"
                  height="15"
                  rx="3.2"
                  fill={fill}
                  fillOpacity={on ? 0.78 : 1}
                  className={on ? "transition-colors duration-300" : "text-fg/[0.05]"}
                />
              </g>
            );
          })}
        </g>
      </svg>
      <div className="pointer-events-none absolute inset-x-0 bottom-7 flex flex-col items-center justify-center">{children}</div>
      <div className="pointer-events-none absolute inset-x-10 bottom-1.5 flex justify-between font-mono text-[11px] text-muted-foreground">
        <span>0</span>
        <span>100</span>
      </div>
    </div>
  );
}

/** 10-bar vertical segmented trust/security meter matching the Exon workloads table. */
export function SegScoreMeter({ score }: { score: number }) {
  const v = Math.max(0, Math.min(100, Math.round(score)));
  const bars = 10;
  const filled = Math.round((v / 100) * bars);
  const color = v >= 75 ? "bg-ok" : v >= 45 ? "bg-sev-medium" : "bg-sev-critical";
  return (
    <div className="inline-flex items-center gap-2">
      <div className="inline-flex gap-[2.5px]" aria-hidden>
        {Array.from({ length: bars }).map((_, i) => (
          <span key={i} className={cx("h-3 w-[3px] rounded-full", i < filled ? color : "bg-fg/[0.12]")} />
        ))}
      </div>
      <span className="tabular font-mono text-[12px] font-semibold text-foreground">{v}%</span>
    </div>
  );
}

// ---------------------------------------------------------------- inputs

export function SearchInput({ className, ...props }: ComponentProps<"input">) {
  return (
    <label className={cx("relative flex items-center", className)}>
      <Search className="pointer-events-none absolute left-2.5 size-4 text-muted-foreground" aria-hidden />
      <input
        type="search"
        autoComplete="off"
        spellCheck={false}
        className="selectable h-9 w-full rounded-[var(--radius-ctl)] border border-border-strong bg-input pr-3 pl-8 text-[13px] text-foreground outline-none transition-[border-color,box-shadow] placeholder:text-muted-foreground/70 focus:border-primary focus:ring-3 focus:ring-primary/15"
        {...props}
      />
    </label>
  );
}

export function TextArea({ className, ...props }: ComponentProps<"textarea">) {
  return (
    <textarea
      autoComplete="off"
      spellCheck={false}
      className={cx(
        "selectable w-full resize-none rounded-[min(var(--radius-ctl),14px)] border border-border-strong bg-input px-3 py-2.5 font-mono text-[12.5px] text-foreground outline-none transition-[border-color,box-shadow] placeholder:text-muted-foreground/60 focus:border-primary focus:ring-3 focus:ring-primary/15",
        className,
      )}
      {...props}
    />
  );
}

export function TextInput({ className, ...props }: ComponentProps<"input">) {
  return (
    <input
      autoComplete="off"
      spellCheck={false}
      className={cx(
        "selectable h-9 w-full rounded-[var(--radius-ctl)] border border-border-strong bg-input px-3 text-[13px] text-foreground outline-none transition-[border-color,box-shadow] placeholder:text-muted-foreground/70 focus:border-primary focus:ring-3 focus:ring-primary/15",
        className,
      )}
      {...props}
    />
  );
}

/** Segmented control / filter chips. The selected thumb slides between options. */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T;
  onChange: (v: T) => void;
  options: Array<{ value: T; label: string; count?: number }>;
  label: string;
}) {
  const wrap = useRef<HTMLDivElement>(null);
  const [thumb, setThumb] = useState<{ left: number; width: number } | null>(null);
  const counts = options.map((o) => o.count ?? "").join("|");
  useLayoutEffect(() => {
    const el = wrap.current?.querySelector<HTMLElement>('[aria-checked="true"]');
    setThumb(el ? { left: el.offsetLeft, width: el.offsetWidth } : null);
  }, [value, counts, options.length]);
  return (
    <div
      ref={wrap}
      role="radiogroup"
      aria-label={label}
      className="relative inline-flex shrink-0 gap-0.5 rounded-[var(--radius-ctl)] border border-border bg-fg/[0.03] p-0.5"
    >
      {thumb ? <span className="seg-thumb" style={{ transform: `translate3d(${thumb.left}px,0,0)`, width: thumb.width }} aria-hidden /> : null}
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "relative inline-flex h-6 cursor-pointer items-center gap-1.5 rounded-[var(--radius-ctl-inner)] px-2.5 text-[11.5px] font-medium transition-colors duration-200",
            value === o.value ? "text-foreground" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {o.label}
          {o.count !== undefined ? (
            <span className={cx("tabular font-mono text-[10.5px]", value === o.value ? "text-foreground/70" : "text-muted-foreground/70")}>
              {o.count}
            </span>
          ) : null}
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- feedback

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cx("size-4 animate-spin", className)} aria-hidden />;
}

export function ProgressBar({ value, indeterminate }: { value?: number; indeterminate?: boolean }) {
  return (
    <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-fg/[0.08]" role="progressbar" aria-valuenow={indeterminate ? undefined : value}>
      {indeterminate ? (
        <div className="progress-indeterminate absolute inset-y-0 w-2/5 rounded-full bg-brand" />
      ) : (
        <div className="h-full rounded-full bg-brand transition-[width] duration-500" style={{ width: `${value ?? 0}%` }} />
      )}
    </div>
  );
}

export function Empty({ icon: Icon, title, body, action }: { icon: LucideIcon; title: string; body?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
      <span className="grid size-10 place-items-center rounded-lg border border-border bg-fg/[0.04] text-muted-foreground">
        <Icon className="size-5" aria-hidden />
      </span>
      <div>
        <div className="text-[14px] font-semibold">{title}</div>
        {body ? <div className="mt-1 max-w-sm text-[12.5px] leading-relaxed text-muted-foreground">{body}</div> : null}
      </div>
      {action}
    </div>
  );
}

export function Banner({
  tone,
  title,
  children,
  action,
}: {
  tone: "danger" | "warn" | "info" | "ok";
  title: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
}) {
  const t = {
    danger: { cls: "border-sev-critical/35 bg-sev-critical/[0.08]", icon: AlertOctagon, ic: "text-sev-critical" },
    warn: { cls: "border-sev-medium/35 bg-sev-medium/[0.08]", icon: AlertTriangle, ic: "text-sev-medium" },
    info: { cls: "border-info/30 bg-info/[0.07]", icon: Info, ic: "text-info" },
    ok: { cls: "border-ok/30 bg-ok/[0.07]", icon: CheckCircle2, ic: "text-ok" },
  }[tone];
  return (
    <div className={cx("flex items-start gap-3 rounded-xl border px-4 py-3", t.cls)} role={tone === "danger" ? "alert" : "status"}>
      <t.icon className={cx("mt-0.5 size-4 shrink-0", t.ic)} aria-hidden />
      <div className="min-w-0 flex-1 text-[12.5px] leading-relaxed">
        <div className="font-semibold text-foreground">{title}</div>
        {children ? <div className="mt-0.5 text-muted-foreground">{children}</div> : null}
      </div>
      {action}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="rounded-md border border-border-strong bg-fg/[0.04] px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground">{children}</kbd>
  );
}

/** Mono, selectable block for paths / command lines / evidence. */
export function Code({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <pre
      className={cx(
        "selectable max-h-48 overflow-auto rounded-lg border border-border bg-fg/[0.035] px-3 py-2 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere] text-foreground/90",
        className,
      )}
    >
      {children}
    </pre>
  );
}

// ---------------------------------------------------------------- drawer

/** Right-side detail drawer. Esc or the backdrop closes it; focus moves into it. */
export function Drawer({ open, onClose, title, children }: { open: boolean; onClose: () => void; title: ReactNode; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end">
      <div className="fade-in absolute inset-0 bg-black/40 backdrop-blur-[2px]" onClick={onClose} aria-hidden />
      <div
        ref={ref}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        className="slide-in-right relative flex h-full w-[min(560px,92vw)] flex-col border-l border-border bg-popover shadow-[var(--elev-2)] outline-none"
      >
        <header className="flex items-center gap-3 border-b border-border px-5 py-4">
          <div className="min-w-0 flex-1">{title}</div>
          <IconButton label="Close" icon={X} onClick={onClose} />
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
      </div>
    </div>
  );
}
