const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/u;

export interface BrowserTokenEnvironment {
  readonly location: Pick<Location, "hash" | "pathname" | "search">;
  readonly history: Pick<History, "replaceState" | "state">;
  readonly document: Pick<Document, "title">;
}

/**
 * Consume a 256-bit base64url launch token from the URL fragment.
 *
 * Fragments are not sent in HTTP requests. The value is removed from browser
 * history immediately and deliberately remains in memory only: reloading the
 * page requires a fresh launch rather than persisting authority in web storage.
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
  const token = new URLSearchParams(fragment).get("token");
  if (fragment !== "") {
    environment.history.replaceState(
      environment.history.state,
      environment.document.title,
      `${environment.location.pathname}${environment.location.search}`,
    );
  }
  return token !== null && TOKEN_PATTERN.test(token) ? token : null;
}
