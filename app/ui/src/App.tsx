import { useCallback, useEffect, useRef } from "react";

import { ApprovalDialog, CommandPalette, ConfirmDialog, Sidebar, ThemePanel, Toasts, TopBar } from "./components/Shell";
import { OnboardingWizard } from "./components/OnboardingWizard";
import { api } from "./lib/ipc";
import { useReveal } from "./lib/motion";
import { useApp } from "./lib/store";
import { Activity } from "./pages/Activity";
import { Apps } from "./pages/Apps";
import { Incidents } from "./pages/Incidents";
import { Network } from "./pages/Network";
import { Overview } from "./pages/Overview";
import { Persistence } from "./pages/Persistence";
import { Processes } from "./pages/Processes";
import { Protection } from "./pages/Protection";
import { Scan } from "./pages/Scan";
import { Secrets } from "./pages/Secrets";
import { Settings } from "./pages/Settings";
import { Tools } from "./pages/Tools";

const PAGES = {
  overview: Overview,
  incidents: Incidents,
  processes: Processes,
  network: Network,
  apps: Apps,
  secrets: Secrets,
  persistence: Persistence,
  scan: Scan,
  protection: Protection,
  activity: Activity,
  tools: Tools,
  settings: Settings,
} as const;

/** Pages that fill the viewport and scroll inside their own tables. */
const FULL_HEIGHT = new Set(["incidents", "processes", "network", "apps", "persistence", "activity"]);

export function App() {
  const page = useApp((s) => s.page);
  const refreshStatus = useApp((s) => s.refreshStatus);
  const refreshIncidents = useApp((s) => s.refreshIncidents);

  // Incidents feed the sidebar badge and the bell on every page.
  useEffect(() => {
    void refreshIncidents();
    const id = window.setInterval(() => void refreshIncidents(), 20_000);
    return () => window.clearInterval(id);
  }, [refreshIncidents]);

  useEffect(() => {
    void refreshStatus();
    let id = window.setInterval(() => void refreshStatus(), 3000);
    // Poll slower while the window is hidden in the tray.
    const onVis = () => {
      window.clearInterval(id);
      id = window.setInterval(() => void refreshStatus(), document.hidden ? 30_000 : 3000);
      if (!document.hidden) void refreshStatus();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [refreshStatus]);

  const handleAction = useCallback(async (raw: string | null) => {
    if (!raw) return;
    const act = raw.trim();
    if (act.startsWith("contain:")) {
      const id = act.slice("contain:".length).trim();
      if (!id) return;
      useApp.getState().setPage("incidents");
      useApp.getState().selectIncident(id);
      await useApp.getState().refreshIncidents();
      const ok = await useApp.getState().confirm({
        title: `Contain ${id}?`,
        body: "Triggered from a ClickGuard notification. ClickGuard will stop the offending process, apply firewall blocks and quarantine any user-folder executable.",
        confirm: "Contain now",
        danger: true,
      });
      if (ok) {
        try {
          await api.incidentContain(id);
          await useApp.getState().refreshIncidents();
          useApp.getState().toast({ kind: "ok", title: `${id} contained` });
        } catch (err) {
          useApp.getState().fail(`Could not contain ${id}`, err);
        }
      }
    } else if (act.startsWith("open:")) {
      const target = act.slice("open:".length).trim();
      if (Object.hasOwn(PAGES, target)) {
        useApp.getState().setPage(target as keyof typeof PAGES);
      }
    }
  }, []);

  useEffect(() => {
    void api.takePendingAction().then((act) => handleAction(act)).catch(() => {});
    if (!("__TAURI_INTERNALS__" in window)) return;
    let unlisten: (() => void) | undefined;
    void import("@tauri-apps/api/event").then(({ listen }) =>
      listen<string>("action-request", (ev) => {
        void handleAction(ev.payload);
      }).then((fn) => {
        unlisten = fn;
      }),
    );
    return () => {
      if (unlisten) unlisten();
    };
  }, [handleAction]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get("wizard") === "1") {
      useApp.getState().setWizardOpen(true);
      return;
    }
    if (!params.has("page")) {
      void api
        .appPrefsGet()
        .then((p) => {
          if (!p.onboarded) useApp.getState().setWizardOpen(true);
        })
        .catch(() => {});
    }
  }, []);

  const Page = PAGES[page];
  const full = FULL_HEIGHT.has(page);
  const pageRef = useRef<HTMLDivElement>(null);
  useReveal(pageRef, page);

  return (
    <div className="app-backdrop flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main className={full ? "min-h-0 flex-1 overflow-hidden p-7" : "min-h-0 flex-1 overflow-y-auto p-7"}>
          <div key={page} ref={pageRef} className="h-full">
            <Page />
          </div>
        </main>
      </div>
      <Toasts />
      <ConfirmDialog />
      <ApprovalDialog />
      <OnboardingWizard />
      <CommandPalette />
      <ThemePanel />
    </div>
  );
}
