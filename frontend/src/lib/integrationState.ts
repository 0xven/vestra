/**
 * What a directory entry can truthfully claim, derived from `/api/integrations`.
 *
 * The directory lists 85 connectors so it can be browsed. Only providers the
 * server declares have anything behind them, and only a real (non-demo) run
 * reaches `verified` or `check_failed`. Everything else is `directory`.
 */

import type { IntegrationProvider } from "./complianceApi";
import { PRODUCT_NAME } from "./brand";

export type ConnectorState = IntegrationProvider["state"] | "directory" | "checking";

export const CONNECTOR_STATE_LABELS: Record<ConnectorState, string> = {
  directory: "No connector",
  checking: "Checking",
  declared_only: "Declared, no check",
  registered: "Not configured",
  configured: "Configured, never run",
  check_failed: "Needs attention",
  verified: "Collecting evidence",
};

export const CONNECTOR_STATE_COPY: Record<ConnectorState, string> = {
  directory: `${PRODUCT_NAME} has no connector for this system yet. Nothing is collected from it.`,
  checking: `Asking the ${PRODUCT_NAME} API what this connector can do.`,
  declared_only: "A provider is declared on the server, but no check module is registered for it.",
  registered: "A check is registered on the server, but no credentials are stored for this workspace.",
  configured: "Credentials are stored. No real run has recorded evidence yet.",
  check_failed: "The last real run could not collect evidence. Review the stored credentials and the run's error.",
  verified: "The last real run reached the vendor and recorded evidence.",
};

export const CONNECTOR_STATUS: Record<ConnectorState, "connected" | "failing" | "draft" | "review"> = {
  directory: "draft", checking: "draft", declared_only: "draft", registered: "review",
  configured: "review", check_failed: "failing", verified: "connected",
};

export function connectorState(
  id: string,
  providers: IntegrationProvider[] | undefined,
): { state: ConnectorState; provider: IntegrationProvider | null } {
  if (!providers) return { state: "checking", provider: null };
  const provider = providers.find(item => item.id === id) ?? null;
  return { state: provider ? provider.state : "directory", provider };
}
