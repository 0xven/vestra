import "@fontsource-variable/figtree/index.css";
import React from "react";
import ReactDOM from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter } from "react-router";
import { Tooltip } from "@base-ui/react/tooltip";
import { MotionConfig } from "motion/react";
import App from "./App";
import "./styles.css";
// KLR-078 design layer, loaded after the base sheet so it wins on equal specificity.
import "./styles/foundation.css";
import "./styles/pages/home.css";
import "./styles/pages/compliance.css";
import "./styles/pages/trust-risk.css";
import "./styles/pages/program.css";
import "./styles/pages/workspace.css";
import "./styles/pages/calendar.css";
import "./styles/pages/soc2.css";
import "./styles/pages/system-description.css";
import "./styles/pages/monitors.css";
import "./styles/pages/incidents.css";
import "./styles/pages/regulatory-clocks.css";
import "./styles/pages/continuity.css";
import "./styles/pages/access-reviews.css";
import "./styles/pages/mvp-workflows.css";
import "./styles/pages/wave2-integrations.css";

// Dev-only design preview (`?preview=1`): serves every API call from in-memory
// sample data so pages can be reviewed without a backend or a password. The
// guard is statically false in production builds, so none of it ships.
if (import.meta.env.DEV) {
  const { startDesignPreviewIfRequested } = await import("./dev/designPreview");
  await startDesignPreviewIfRequested();
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 30_000, retry: 1, refetchOnWindowFocus: false },
  },
});

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <MotionConfig reducedMotion="user">
        <Tooltip.Provider delay={400}>
          <BrowserRouter>
            <App />
          </BrowserRouter>
        </Tooltip.Provider>
      </MotionConfig>
    </QueryClientProvider>
  </React.StrictMode>,
);
