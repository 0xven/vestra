/**
 * Typed client for Vestra's Model Context Protocol (MCP) management API:
 * - GET  /api/v1/mcp/catalog
 * - GET  /api/v1/mcp/tokens
 * - POST /api/v1/mcp/tokens
 * - POST /api/v1/mcp/tokens/{token_id}/revoke
 * - POST /api/v1/mcp/playground
 *
 * Kept in its own domain module to protect the entry bundle budget while
 * strictly validating every response boundary with Zod.
 */

import { z } from "zod";
import { request } from "./appApi";

export const MCP_SCOPES = ["read_only", "compliance_ops"] as const;
export const MCP_TOKEN_STATUSES = ["active", "revoked", "expired"] as const;
export const MCP_PLAYGROUND_METHODS = [
  "tools/call",
  "tools/list",
  "resources/read",
  "prompts/get",
] as const;

const mcpScopeSchema = z.enum(MCP_SCOPES);
const mcpTokenStatusSchema = z.enum(MCP_TOKEN_STATUSES);

const mcpServerInfoSchema = z.object({
  name: z.string().min(1).max(120),
  version: z.string().min(1).max(60),
});

const mcpScopeOptionSchema = z.object({
  id: mcpScopeSchema,
  label: z.string().min(1).max(80),
  description: z.string().max(600),
});

const mcpToolAnnotationsSchema = z.object({
  title: z.string().max(160).optional(),
  readOnlyHint: z.boolean().optional(),
  destructiveHint: z.boolean().optional(),
  idempotentHint: z.boolean().optional(),
  openWorldHint: z.boolean().optional(),
});

const mcpToolSchema = z.object({
  name: z.string().min(1).max(120),
  description: z.string().max(1000),
  inputSchema: z.record(z.string(), z.unknown()),
  required_scope: mcpScopeSchema,
  example_args: z.record(z.string(), z.unknown()).optional(),
  annotations: mcpToolAnnotationsSchema.optional(),
});

const mcpResourceTemplateSchema = z.object({
  uriTemplate: z.string().min(1).max(240),
  name: z.string().min(1).max(160),
  description: z.string().max(1000),
  mimeType: z.string().min(1).max(120).optional(),
});

const mcpResourceSchema = z.object({
  uri: z.string().min(1).max(240),
  name: z.string().min(1).max(160),
  description: z.string().max(1000),
  mimeType: z.string().min(1).max(120),
});

const mcpPromptArgumentSchema = z.object({
  name: z.string().min(1).max(120),
  description: z.string().max(600),
  required: z.boolean(),
});

const mcpPromptSchema = z.object({
  name: z.string().min(1).max(120),
  description: z.string().max(1000),
  arguments: z.array(mcpPromptArgumentSchema).max(20),
});

const mcpClientJsonConfigSchema = z.object({
  label: z.string().min(1).max(120),
  transport: z.string().min(1).max(60),
  config: z.record(z.string(), z.unknown()),
});

const mcpClientHttpConfigSchema = z.object({
  label: z.string().min(1).max(120),
  transport: z.string().min(1).max(60),
  endpoint_url: z.string().min(1).max(500),
  curl: z.string().min(1).max(4000),
});

const mcpClientConfigsSchema = z.object({
  claude_desktop: mcpClientJsonConfigSchema,
  claude_code: mcpClientJsonConfigSchema.optional(),
  vscode: mcpClientJsonConfigSchema.optional(),
  cursor: mcpClientJsonConfigSchema,
  antigravity: mcpClientJsonConfigSchema,
  http: mcpClientHttpConfigSchema,
});

const mcpCatalogResponseSchema = z.object({
  protocol_version: z.string().min(1).max(40),
  server_info: mcpServerInfoSchema,
  endpoint_url: z.string().min(1).max(500),
  scopes: z.array(mcpScopeOptionSchema).max(10),
  tools: z.array(mcpToolSchema).max(200),
  resources: z.array(mcpResourceSchema).max(100),
  resource_templates: z.array(mcpResourceTemplateSchema).max(100).optional(),
  prompts: z.array(mcpPromptSchema).max(100),
  client_configs: mcpClientConfigsSchema,
});

const mcpTokenSchema = z.object({
  id: z.string().min(1).max(120),
  org_id: z.string().min(1).max(120),
  name: z.string().min(1).max(160),
  token_prefix: z.string().min(1).max(32),
  scope: mcpScopeSchema,
  status: mcpTokenStatusSchema,
  expires_at: z.string().min(1).max(80),
  last_used_at: z.string().max(80).nullable(),
  revoked_at: z.string().max(80).nullable(),
  created_by_user_id: z.string().max(80).nullable(),
  created_by_name: z.string().max(160),
  created_at: z.string().min(1).max(80),
});

const mcpTokensListResponseSchema = z.object({
  tokens: z.array(mcpTokenSchema).max(500),
});

const mcpCreateTokenResponseSchema = z.object({
  token: mcpTokenSchema,
  raw_token: z.string().min(1).max(256),
});

const mcpRevokeTokenResponseSchema = z.object({
  token: mcpTokenSchema,
});

const mcpJsonRpcErrorSchema = z.object({
  code: z.number().int(),
  message: z.string().max(2000),
  data: z.unknown().optional(),
});

const mcpPlaygroundResponseSchema = z.object({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.string(), z.number(), z.null()]).optional(),
  result: z.unknown().optional(),
  error: mcpJsonRpcErrorSchema.optional(),
});

export type McpScope = z.infer<typeof mcpScopeSchema>;
export type McpTokenStatus = z.infer<typeof mcpTokenStatusSchema>;
export type McpPlaygroundMethod = (typeof MCP_PLAYGROUND_METHODS)[number];
export type McpClientKey = keyof z.infer<typeof mcpClientConfigsSchema>;
export type McpScopeOption = z.infer<typeof mcpScopeOptionSchema>;
export type McpToolAnnotations = z.infer<typeof mcpToolAnnotationsSchema>;
export type McpToolSpec = z.infer<typeof mcpToolSchema>;
export type McpResourceSpec = z.infer<typeof mcpResourceSchema>;
export type McpResourceTemplateSpec = z.infer<typeof mcpResourceTemplateSchema>;
export type McpPromptSpec = z.infer<typeof mcpPromptSchema>;
export type McpCatalogResponse = z.infer<typeof mcpCatalogResponseSchema>;
export type McpToken = z.infer<typeof mcpTokenSchema>;
export type McpTokensListResponse = z.infer<typeof mcpTokensListResponseSchema>;
export type CreateMcpTokenResponse = z.infer<typeof mcpCreateTokenResponseSchema>;
export type RevokeMcpTokenResponse = z.infer<typeof mcpRevokeTokenResponseSchema>;
export type McpJsonRpcError = z.infer<typeof mcpJsonRpcErrorSchema>;
export type McpPlaygroundResponse = z.infer<typeof mcpPlaygroundResponseSchema>;

export interface CreateMcpTokenBody {
  name: string;
  scope?: McpScope;
  expires_days?: number;
}

export interface RunMcpPlaygroundBody {
  method: McpPlaygroundMethod;
  params?: Record<string, unknown>;
  scope?: McpScope;
  id?: string | number;
}

export const MCP_SCOPE_LABEL: Record<McpScope, string> = {
  read_only: "Read-only",
  compliance_ops: "Compliance Ops",
};

export const mcpQueryKeys = Object.freeze({
  catalog: ["app", "mcp", "catalog"] as const,
  tokens: ["app", "mcp", "tokens"] as const,
});

export function formatMcpTimestamp(value: string | null | undefined): string {
  if (!value) return "Never";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? value
    : parsed.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "numeric",
        minute: "2-digit",
      });
}

export const fetchMcpCatalog = () =>
  request("/mcp/catalog", "GET", mcpCatalogResponseSchema);

export const fetchMcpTokens = () =>
  request("/mcp/tokens", "GET", mcpTokensListResponseSchema);

export const createMcpToken = (body: CreateMcpTokenBody) =>
  request("/mcp/tokens", "POST", mcpCreateTokenResponseSchema, body);

export const revokeMcpToken = (tokenId: string) =>
  request(
    `/mcp/tokens/${encodeURIComponent(tokenId)}/revoke`,
    "POST",
    mcpRevokeTokenResponseSchema,
    {},
  );

export const runMcpPlayground = (body: RunMcpPlaygroundBody) =>
  request("/mcp/playground", "POST", mcpPlaygroundResponseSchema, body);
