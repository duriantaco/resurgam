import { afterEach, describe, expect, it, vi } from "vitest";
import { type BrowserTokenEnvironment, resolveLaunchToken } from "./auth";

const TOKEN = "A".repeat(43);

function environment(
  hash: string,
  search = "?view=graph",
  storage?: BrowserTokenEnvironment["storage"],
) {
  const replaceState = vi.fn();
  const value: BrowserTokenEnvironment = {
    location: { hash, pathname: "/cases/native-demo", search },
    history: { replaceState, state: { retained: true } },
    document: { title: "Resurgam" },
    ...(storage === undefined ? {} : { storage }),
  };
  return { value, replaceState };
}

function memoryStorage() {
  const values = new Map<string, string>();
  return {
    getItem: vi.fn((key: string) => values.get(key) ?? null),
    setItem: vi.fn((key: string, value: string) => {
      values.set(key, value);
    }),
    removeItem: vi.fn((key: string) => {
      values.delete(key);
    }),
  };
}

afterEach(() => {
  vi.restoreAllMocks();
  window.sessionStorage.clear();
});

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

  it("restores a launch after a same-tab, same-case refresh without retaining URL secrets", () => {
    const storage = memoryStorage();
    const launch = environment(
      `#token=${TOKEN}`,
      "?case=native-demo&view=start&artifact=file-a",
      storage,
    );
    expect(resolveLaunchToken(launch.value)).toBe(TOKEN);
    const refresh = environment("", "?case=native-demo&view=overview&artifact=file-a", storage);

    expect(resolveLaunchToken(refresh.value)).toBe(TOKEN);
    expect(storage.setItem).toHaveBeenCalledOnce();
    expect(storage.setItem.mock.calls[0]?.[0]).toContain("native-demo");
    expect(launch.replaceState).toHaveBeenCalledWith(
      { retained: true },
      "Resurgam",
      "/cases/native-demo?case=native-demo&view=start&artifact=file-a",
    );
    expect(JSON.stringify(launch.replaceState.mock.calls)).not.toContain(TOKEN);
    expect(refresh.replaceState).not.toHaveBeenCalled();
  });

  it("does not reuse authority for another case or another tab session", () => {
    const firstTab = memoryStorage();
    resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=first-case", firstTab).value);

    expect(resolveLaunchToken(environment("", "?case=second-case", firstTab).value)).toBeNull();
    expect(
      resolveLaunchToken(environment("", "?case=first-case", memoryStorage()).value),
    ).toBeNull();
    expect(resolveLaunchToken(environment("", "?case=first-case", firstTab).value)).toBe(TOKEN);
  });

  it("replaces remembered authority when a new valid launch link is used", () => {
    const storage = memoryStorage();
    const replacement = "B".repeat(43);
    resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=demo", storage).value);
    resolveLaunchToken(environment(`#token=${replacement}`, "?case=demo", storage).value);

    expect(resolveLaunchToken(environment("", "?case=demo", storage).value)).toBe(replacement);
  });

  it.each(["#token=too-short", "#token=", `#token=${TOKEN}&token=${TOKEN}`])(
    "rejects %s and clears only that case's remembered authority",
    (fragment) => {
      const storage = memoryStorage();
      resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=demo", storage).value);
      resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=other-case", storage).value);
      const invalid = environment(fragment, "?case=demo", storage);

      expect(resolveLaunchToken(invalid.value)).toBeNull();
      expect(invalid.replaceState).toHaveBeenCalled();
      expect(storage.removeItem).toHaveBeenCalledOnce();
      expect(resolveLaunchToken(environment("", "?case=demo", storage).value)).toBeNull();
      expect(resolveLaunchToken(environment("", "?case=other-case", storage).value)).toBe(TOKEN);
    },
  );

  it("does not persist launch authority without a valid selected case", () => {
    const storage = memoryStorage();

    expect(
      resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=invalid%2Fcase", storage).value),
    ).toBe(TOKEN);
    expect(storage.setItem).not.toHaveBeenCalled();
    expect(resolveLaunchToken(environment("", "", storage).value)).toBeNull();
    expect(storage.getItem).not.toHaveBeenCalled();
  });

  it("keeps a fresh launch usable when all storage operations are blocked", () => {
    const blocked = () => {
      throw new DOMException("Storage blocked", "SecurityError");
    };
    const storage = {
      getItem: vi.fn(blocked),
      setItem: vi.fn(blocked),
      removeItem: vi.fn(blocked),
    };
    const launch = environment(`#token=${TOKEN}`, "?case=demo", storage);

    expect(resolveLaunchToken(launch.value)).toBe(TOKEN);
    expect(launch.replaceState).toHaveBeenCalled();
    expect(resolveLaunchToken(environment("", "?case=demo", storage).value)).toBeNull();
    expect(
      resolveLaunchToken(environment("#token=invalid", "?case=demo", storage).value),
    ).toBeNull();
  });

  it("handles a blocked sessionStorage getter without using localStorage", () => {
    vi.spyOn(window, "sessionStorage", "get").mockImplementation(() => {
      throw new DOMException("Storage blocked", "SecurityError");
    });
    const localStorage = vi.spyOn(window, "localStorage", "get");

    expect(resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=demo").value)).toBe(TOKEN);
    expect(resolveLaunchToken(environment("", "?case=demo").value)).toBeNull();
    expect(localStorage).not.toHaveBeenCalled();
  });

  it("uses the browser's sessionStorage by default and removes corrupted remembered tokens", () => {
    resolveLaunchToken(environment(`#token=${TOKEN}`, "?case=demo").value);
    expect(resolveLaunchToken(environment("", "?case=demo").value)).toBe(TOKEN);
    const key = window.sessionStorage.key(0);
    expect(key).not.toBeNull();
    window.sessionStorage.setItem(key ?? "", "corrupted");

    expect(resolveLaunchToken(environment("", "?case=demo").value)).toBeNull();
    expect(window.sessionStorage.getItem(key ?? "")).toBeNull();
  });
});
