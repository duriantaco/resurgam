import { useCallback, useEffect, useState } from "react";
import type { ApiClient } from "./client";
import { useApi } from "./context";

export type ResourceState<T> =
  | { readonly status: "loading"; readonly data: null; readonly error: null }
  | { readonly status: "success"; readonly data: T; readonly error: null }
  | { readonly status: "error"; readonly data: null; readonly error: Error };

type Loader<T> = (client: ApiClient, signal: AbortSignal) => Promise<T>;

export type ApiResource<T> = ResourceState<T> & {
  readonly reload: () => void;
};

export function useApiResource<T>(loader: Loader<T>, dependencyKey: string): ApiResource<T> {
  const client = useApi();
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<ResourceState<T>>({
    status: "loading",
    data: null,
    error: null,
  });

  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading", data: null, error: null });
    void loader(client, controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) {
          setState({ status: "success", data, error: null });
        }
      },
      (reason: unknown) => {
        if (!controller.signal.aborted) {
          setState({
            status: "error",
            data: null,
            error: reason instanceof Error ? reason : new Error("Unknown API error"),
          });
        }
      },
    );
    return () => controller.abort(`superseded:${dependencyKey}:${revision}`);
  }, [client, dependencyKey, loader, revision]);

  const reload = useCallback(() => setRevision((value) => value + 1), []);
  return { ...state, reload };
}
