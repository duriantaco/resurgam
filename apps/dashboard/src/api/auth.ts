import { resolveCaseSlug } from "../app/routes";

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/u;
const TOKEN_STORAGE_PREFIX = "resurgam.dashboard.launch-token.v1:";

type TokenStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export interface BrowserTokenEnvironment {
  readonly location: Pick<Location, "hash" | "pathname" | "search">;
  readonly history: Pick<History, "replaceState" | "state">;
  readonly document: Pick<Document, "title">;
  readonly storage?: TokenStorage | null;
}

/**
 * Consume a 256-bit base64url launch token from the URL fragment.
 *
 * Fragments are not sent in HTTP requests. The value is removed from browser
 * history immediately. Remember authority in this origin's tab sessionStorage,
 * scoped to the selected case, so a reload can resume the same local review.
 * No token is written to cookies, localStorage, query parameters, or history
 * state. If session storage is blocked, a fresh launch still works in memory.
 */
export function resolveLaunchToken(
  environment: BrowserTokenEnvironment = {
    location: window.location,
    history: window.history,
    document: window.document,
  },
): string | null {
  const fragment = environment.location.hash.startsWith("#")
    ? environment.location.hash.slice(1)
    : environment.location.hash;
  const parameters = new URLSearchParams(fragment);
  const tokens = parameters.getAll("token");
  if (fragment !== "") {
    environment.history.replaceState(
      environment.history.state,
      environment.document.title,
      `${environment.location.pathname}${environment.location.search}`,
    );
  }

  const caseSlug = resolveCaseSlug(environment.location.search);
  const storageKey = caseSlug === null ? null : `${TOKEN_STORAGE_PREFIX}${caseSlug}`;
  const storage = sessionStorageFor(environment);
  if (tokens.length > 0) {
    const token = tokens.length === 1 ? tokens[0] : undefined;
    if (token === undefined || !TOKEN_PATTERN.test(token)) {
      forgetToken(storage, storageKey);
      return null;
    }
    if (storageKey !== null) {
      try {
        storage?.setItem(storageKey, token);
      } catch {
        // Launch authority remains usable for this page when storage is blocked.
      }
    }
    return token;
  }

  if (storageKey === null) return null;
  try {
    const remembered = storage?.getItem(storageKey) ?? null;
    if (remembered !== null && TOKEN_PATTERN.test(remembered)) return remembered;
    if (remembered !== null) forgetToken(storage, storageKey);
  } catch {
    // Reading a saved review must not bypass a browser storage restriction.
  }
  return null;
}

function sessionStorageFor(environment: BrowserTokenEnvironment): TokenStorage | null {
  try {
    return environment.storage === undefined ? window.sessionStorage : environment.storage;
  } catch {
    return null;
  }
}

function forgetToken(storage: TokenStorage | null, key: string | null): void {
  if (key === null) return;
  try {
    storage?.removeItem(key);
  } catch {
    // Invalid explicit launch authority is rejected even when removal is blocked.
  }
}
