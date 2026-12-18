import { createContext, useContext, type ReactNode } from "react";

import type { Session } from "@/lib/api";
import { useApi } from "@/lib/use-api";

interface SessionState {
  session: Session | undefined;
  refresh: () => void;
}

const SessionContext = createContext<SessionState>({ session: undefined, refresh: () => undefined });

export function SessionProvider({ children }: { children: ReactNode }) {
  // Polled so the sidebar knows when a scan starts or ends.
  const { data, reload } = useApi<Session>("/api/session", 4000);
  return <SessionContext value={{ session: data, refresh: reload }}>{children}</SessionContext>;
}

export function useSession(): SessionState {
  return useContext(SessionContext);
}
