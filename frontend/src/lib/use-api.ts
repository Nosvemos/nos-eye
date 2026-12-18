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
    if (path === null) return;
    const controller = new AbortController();
    if (last.current !== path) {
      // A different address: do not show the old page's data under it.
      setData(undefined);
      setError(undefined);
      last.current = path;
    }
    setLoading(true);
    get<T>(path, controller.signal)
      .then((value) => {
        setData(value);
        setError(undefined);
      })
      .catch((reason: unknown) => {
        if (controller.signal.aborted) return;
        setError(reason instanceof Error ? reason : new Error(String(reason)));
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [path, tick]);

  useEffect(() => {
    if (!every || path === null) return;
    const timer = window.setInterval(reload, every);
    return () => window.clearInterval(timer);
  }, [every, path, reload]);

  return { data, error, loading, reload };
}
