import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, get } from "@/lib/api";

export interface Loaded<T> {
  data: T | undefined;
  error: ApiError | Error | undefined;
  loading: boolean;
  reload: () => void;
}

/** Load a GET endpoint; reload it on demand or, with `every`, on a timer. */
export function useApi<T>(path: string | null, every?: number): Loaded<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<ApiError | Error>();
  const [loading, setLoading] = useState(path !== null);
  const [tick, setTick] = useState(0);
  const last = useRef<string | null>(null);

  const reload = useCallback(() => setTick((n) => n + 1), []);

  useEffect(() => {
    if (path === null) {
      // Nothing is asked for any more: an old answer or error must not stay on screen.
      setData(undefined);
      setError(undefined);
      setLoading(false);
      last.current = null;
      return;
    }
    const controller = new AbortController();
    let timer: number | undefined;
    if (last.current !== path) {
      // A different address: do not show the old page's data under it.
      setData(undefined);
      setError(undefined);
      last.current = path;
    }
    setLoading(true);
    // With `every`, the next request is scheduled only after this one ends, so a slow
    // answer is never cut off by the next tick. A 4xx answer stops the polling.
    let again = Boolean(every);
    get<T>(path, controller.signal)
      .then((value) => {
        setData(value);
        setError(undefined);
      })
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        if (reason instanceof ApiError && reason.status >= 400 && reason.status < 500) again = false;
        setError(reason instanceof Error ? reason : new Error(String(reason)));
      })
      .finally(() => {
        if (controller.signal.aborted) return;
        setLoading(false);
        if (again) timer = window.setTimeout(reload, every);
      });
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [path, tick, every, reload]);

  return { data, error, loading, reload };
}
