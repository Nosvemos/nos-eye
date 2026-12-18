import "./index.css";

import { setNonce } from "get-nonce";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router";

import { Layout } from "@/components/layout";
import { TooltipProvider } from "@/components/ui/tooltip";
import { pageNonce } from "@/lib/api";
import { SessionProvider } from "@/lib/session";
import { applyTheme } from "@/lib/theme";
import { CasePage } from "@/pages/case";
import { CasesPage } from "@/pages/cases";
import { ChangesPage } from "@/pages/changes";
import { EntityPage } from "@/pages/entity";
import { NotFoundPage } from "@/pages/not-found";
import { DorksPage } from "@/pages/dorks";
import { PivotsPage } from "@/pages/pivots";
import { RunPage } from "@/pages/run";
import { SearchPage } from "@/pages/search";
import { SourcesPage } from "@/pages/sources";

// The page's Content-Security-Policy allows style elements only with this
// nonce; Radix's scroll lock adds one when a dialog opens.
setNonce(pageNonce());
applyTheme();

const router = createBrowserRouter([
  {
    element: <Layout />,
    children: [
      { index: true, element: <CasesPage /> },
      { path: "cases/:caseId", element: <CasePage /> },
      { path: "cases/:caseId/runs/:runId", element: <RunPage /> },
      { path: "cases/:caseId/entities/:entityId", element: <EntityPage /> },
      { path: "cases/:caseId/changes", element: <ChangesPage /> },
      { path: "search", element: <SearchPage /> },
      { path: "dorks", element: <DorksPage /> },
      { path: "pivots", element: <PivotsPage /> },
      { path: "sources", element: <SourcesPage /> },
      { path: "*", element: <NotFoundPage /> },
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
