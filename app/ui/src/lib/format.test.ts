import { describe, expect, it } from "vitest";
import { cx, fmtBytes, fmtUptime, isProtectedProgram, sevRank } from "./format";

describe("format utilities", () => {
  it("orders severity cleanly", () => {
    expect(sevRank(null)).toBe(-1);
    expect(sevRank("Low")).toBeLessThan(sevRank("Medium"));
    expect(sevRank("Medium")).toBeLessThan(sevRank("High"));
    expect(sevRank("High")).toBeLessThan(sevRank("Critical"));
  });

  it("formats byte sizes across units", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(2048)).toBe("2.0 KB");
    expect(fmtBytes(5 * 1024 * 1024)).toBe("5.0 MB");
  });

  it("formats uptimes over a day as days and hours", () => {
    const unixNow = Math.floor(Date.now() / 1000);
    expect(fmtUptime(unixNow - 90_000)).toMatch(/^1d 1h$/);
  });

  it("joins class names ignoring falsy entries", () => {
    expect(cx("a", false, null, undefined, "b")).toBe("a b");
  });

  it("protects Windows and Defender binaries from UI blocks", () => {
    expect(isProtectedProgram("C:\\Windows\\System32\\svchost.exe")).toBe(true);
    expect(isProtectedProgram("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe")).toBe(true);
    expect(isProtectedProgram("C:\\Users\\demo\\AppData\\Roaming\\svchost.exe")).toBe(false);
  });
});
