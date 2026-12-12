"""Product branding constants for Vestra.

User-facing product copy, exports, calendar feeds, OpenAPI metadata, MCP
serverInfo, alerts, and remediation tickets read from this module. Internal
infrastructure identifiers (database role, environment variables, session
cookies, and CLI entrypoints) stay stable and are intentionally not defined
here.
"""

PRODUCT_NAME = "Vestra"
PRODUCT_SLUG = "vestra"
PRODUCT_TAGLINE = "Continuous compliance and trust"
ICAL_PRODID = "-//Vestra//Compliance calendar//EN"
MCP_SERVER_NAME = "vestra-compliance"
MCP_SERVER_VERSION = "2.0.0"
