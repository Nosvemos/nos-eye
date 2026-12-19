import { createContext, useContext, type ReactNode } from "react";

import type { Session } from "@/lib/api";
import { useApi } from "@/lib/use-api";

interface SessionState {
  session: Session | undefined;
  /** Set while the last request for the session failed: the server may be gone. */
  error: Error | undefined;
  refresh: () => void;
}

const SessionContext = createContext<SessionState>({
  session: undefined,
  error: undefined,
  refresh: () => undefined,
});

export function SessionProvider({ children }: { children: ReactNode }) {
  // Polled so the sidebar knows when a scan starts or ends.
  const { data, error, reload } = useApi<Session>("/api/session", 4000);
  return <SessionContext value={{ session: data, error, refresh: reload }}>{children}</SessionContext>;
}

export function useSession(): SessionState {
  return useContext(SessionContext);
}
