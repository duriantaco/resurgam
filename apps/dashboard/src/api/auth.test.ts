import { describe, expect, it, vi } from "vitest";
import { type BrowserTokenEnvironment, resolveLaunchToken } from "./auth";

const TOKEN = "A".repeat(43);

function environment(hash: string, search = "?view=graph") {
  const replaceState = vi.fn();
  const value: BrowserTokenEnvironment = {
    location: { hash, pathname: "/cases/native-demo", search },
    history: { replaceState, state: { retained: true } },
    document: { title: "Resurgam" },
  };
  return { value, replaceState };
}

describe("resolveLaunchToken", () => {
  it("consumes a 256-bit base64url fragment and scrubs it from history", () => {
    const browser = environment(`#token=${TOKEN}`);

    expect(resolveLaunchToken(browser.value)).toBe(TOKEN);
    expect(browser.replaceState).toHaveBeenCalledWith(
      { retained: true },
      "Resurgam",
      "/cases/native-demo?view=graph",
    );
  });

  it("rejects malformed tokens and still scrubs the fragment", () => {
    const browser = environment("#token=too-short");

    expect(resolveLaunchToken(browser.value)).toBeNull();
    expect(browser.replaceState).toHaveBeenCalledWith(
      { retained: true },
      "Resurgam",
      "/cases/native-demo?view=graph",
    );
  });

  it("does not accept authority from the query string", () => {
    const browser = environment("", `?token=${TOKEN}`);

    expect(resolveLaunchToken(browser.value)).toBeNull();
  });
});
