import { describe, expect, it } from "vitest";
import { useApp } from "./store";

describe("app store", () => {
  it("switches pages and investigates processes", () => {
    useApp.getState().setPage("secrets");
    expect(useApp.getState().page).toBe("secrets");

    useApp.getState().investigate("svchost.exe");
    expect(useApp.getState().page).toBe("processes");
    expect(useApp.getState().procQuery).toBe("svchost.exe");
  });

  it("adds and dismisses toasts and tracks vault edit targets", () => {
    useApp.setState({ toasts: [] });
    useApp.getState().toast({ kind: "ok", title: "Saved key" });
    const list = useApp.getState().toasts;
    expect(list.length).toBe(1);
    const id = list[0]!.id;
    useApp.getState().dismissToast(id);
    expect(useApp.getState().toasts.length).toBe(0);

    useApp.getState().setEditVaultTarget({ projectId: "abc", key: "STRIPE_SECRET_KEY" });
    expect(useApp.getState().editVaultTarget?.key).toBe("STRIPE_SECRET_KEY");
    useApp.getState().setEditVaultTarget(null);
    expect(useApp.getState().editVaultTarget).toBeNull();
  });
});
