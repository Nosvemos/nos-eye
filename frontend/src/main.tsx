import "./index.css";

import { setNonce } from "get-nonce";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";

import { Layout } from "@/components/layout";
import { RouteError } from "@/components/route-error";
import { TooltipProvider } from "@/components/ui/tooltip";
import { pageNonce } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { applyTheme } from "@/lib/theme";

// The page's Content-Security-Policy allows style elements only with this
// nonce; Radix's scroll lock adds one when a dialog opens.
setNonce(pageNonce());
applyTheme();

// Each page is its own chunk, loaded the first time it is opened.
const router = createBrowserRouter([
  {
    element: <Layout />,
    // A page that fails to load or to draw, for example when the server stopped.
    errorElement: <RouteError />,
    // Shown for the moment the first page's chunk is loading.
    hydrateFallbackElement: <div className="min-h-screen bg-background" />,
    children: [
      {
        index: true,
        lazy: async () => ({ Component: (await import("@/pages/cases")).CasesPage }),
      },
      {
        path: "cases/:caseId",
        lazy: async () => ({ Component: (await import("@/pages/case")).CasePage }),
      },
      {
        path: "cases/:caseId/runs/:runId",
        lazy: async () => ({ Component: (await import("@/pages/run")).RunPage }),
      },
      {
        path: "cases/:caseId/entities/:entityId",
        lazy: async () => ({ Component: (await import("@/pages/entity")).EntityPage }),
      },
      {
        path: "cases/:caseId/changes",
        lazy: async () => ({ Component: (await import("@/pages/changes")).ChangesPage }),
      },
      {
        path: "search",
        lazy: async () => ({ Component: (await import("@/pages/search")).SearchPage }),
      },
      {
        path: "dorks",
        lazy: async () => ({ Component: (await import("@/pages/dorks")).DorksPage }),
      },
      {
        path: "pivots",
        lazy: async () => ({ Component: (await import("@/pages/pivots")).PivotsPage }),
      },
      {
        path: "sources",
        lazy: async () => ({ Component: (await import("@/pages/sources")).SourcesPage }),
      },
      {
        path: "*",
        lazy: async () => ({ Component: (await import("@/pages/not-found")).NotFoundPage }),
      },
    ],
  },
]);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <SessionProvider>
      <TooltipProvider delayDuration={300}>
        <RouterProvider router={router} />
      </TooltipProvider>
    </SessionProvider>
  </StrictMode>,
);
