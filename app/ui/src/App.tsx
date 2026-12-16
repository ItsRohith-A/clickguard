import { useEffect } from "react";

import { ApprovalDialog, CommandPalette, ConfirmDialog, Sidebar, ThemePanel, Toasts, TopBar } from "./components/Shell";
import { useApp } from "./lib/store";
import { Activity } from "./pages/Activity";
import { Incidents } from "./pages/Incidents";
import { Network } from "./pages/Network";
import { Overview } from "./pages/Overview";
import { Processes } from "./pages/Processes";
import { Protection } from "./pages/Protection";
import { Scan } from "./pages/Scan";
import { Secrets } from "./pages/Secrets";
import { Tools } from "./pages/Tools";

const PAGES = {
  incidents: Incidents,
  overview: Overview,
  processes: Processes,
  network: Network,
  secrets: Secrets,
  scan: Scan,
  protection: Protection,
  activity: Activity,
  tools: Tools,
} as const;

/** Pages that fill the viewport and scroll inside their own tables. */
const FULL_HEIGHT = new Set(["incidents", "processes", "network", "activity"]);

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

  const Page = PAGES[page];
  const full = FULL_HEIGHT.has(page);

  return (
    <div className="app-backdrop flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar />
        <main className={full ? "min-h-0 flex-1 overflow-hidden p-7" : "min-h-0 flex-1 overflow-y-auto p-7"}>
          <div key={page} className="rise-in h-full">
            <Page />
          </div>
        </main>
      </div>
      <Toasts />
      <ConfirmDialog />
      <ApprovalDialog />
      <CommandPalette />
      <ThemePanel />
    </div>
  );
}
