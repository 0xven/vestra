"""Small dependency-free loader for this project's intentionally simple YAML config."""

import copy
import ipaddress
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import urlsplit, urlunsplit

# `- key: value` starts a mapping item in a list. A key is a plain identifier
# followed by a colon and a space (or the line end), so a list of URLs such as
# `- https://example.test` still parses as scalars.
_LIST_MAPPING_ITEM = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*:(\s|$)")


class ConfigError(ValueError):
    """The configuration, or an environment override of it, is unusable."""


def resolve_connector_passphrase(config: Dict[str, Any]) -> str:
    """The pgcrypto passphrase for per-org connector credentials (sub-project
    3b), read from the environment variable config.yaml's
    storage.connector_secret_key_env_var names - never a literal in
    config.yaml, matching every other secret in this file."""
    env_var = str(config.get("storage", {}).get("connector_secret_key_env_var", "NULLEXPERT_CONNECTOR_SECRET_KEY"))
    return os.environ.get(env_var, "")


DEFAULT_POSTGRES_DSN = "postgresql://nullexpert:nullexpert@127.0.0.1:7777/nullexpert"
DEFAULT_POSTGRES_APP_DSN = "postgresql://nullexpert_app:nullexpert_app_dev_password@127.0.0.1:7777/nullexpert"
DEFAULT_API_ALLOWED_NETWORKS = ["127.0.0.1/32", "::1/128"]
ENVIRONMENTS = ("development", "production")
SMTP_SECURITY_MODES = ("starttls", "ssl", "none")

DEFAULT_CONFIG: Dict[str, Any] = {
    # "production" turns on the startup checks and the hardened behavior in
    # src/production.py and src/dashboard/app.py. NULLEXPERT_ENV overrides it.
    "environment": "development",
    "storage": {
        "postgres_dsn": DEFAULT_POSTGRES_DSN,
        "postgres_app_dsn": DEFAULT_POSTGRES_APP_DSN,
        "connector_secret_key_env_var": "NULLEXPERT_CONNECTOR_SECRET_KEY",
        # Files attached to evidence documents (src/appstore/file_store.py).
        # A relative path is resolved against the project root.
        "files_dir": "data/files",
    },
    "dashboard": {
        "host": "127.0.0.1",
        "port": 5001,
        # The address people reach the app at (https://compliance.example.com,
        # no trailing slash). Reset and digest links are built from it, never
        # from a request header. Empty in development.
        "public_url": "",
        # Client addresses allowed to use /api. The default is this machine
        # only; a deployment behind a reverse proxy lists the proxy's network.
        "api_allowed_networks": list(DEFAULT_API_ALLOWED_NETWORKS),
    },
    # Keyed by provider id so any number of standards-compliant OIDC providers
    # (Entra ID, Okta, and others) can be declared without new code. Empty by
    # default: no SSO button renders until a provider is configured.
    "sso": {},
    "checks": {
        "entra_mfa_coverage": {"interval_hours": 24, "stale_after_hours": 48},
    },
}


def _strip_comment(line: str) -> str:
    """The line without a trailing `# comment`.

    A `#` inside a quoted value is part of the value. A quote only opens a
    quoted string where a value starts (after `key:`, `- ` or at the line
    start), so an apostrophe in plain text such as `key: don't` never hides a
    later comment.
    """
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            before = line[:index].rstrip()
            if not before or before.endswith(":") or before.endswith("-"):
                quote = char
        elif char == "#":
            return line[:index]
        index += 1
    return line


def _scalar(value: str) -> Any:
    value = value.strip()
    if not value:
        return {}
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    try:
        return float(value) if "." in value else int(value)
    except ValueError:
        return value


def parse_simple_yaml(text: str) -> Dict[str, Any]:
    """Parse mappings, scalar lists, and lists of flat mappings (an SSO
    provider's `role_mapping.rules`) used by config.example.yaml.

    This is deliberately not a general YAML parser. It avoids a runtime package for
    a local MVP and rejects malformed indentation instead of guessing.
    """
    tokens: List[Any] = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        content = _strip_comment(raw_line).rstrip()
        if not content.strip():
            continue
        indent = len(content) - len(content.lstrip(" "))
        if indent % 2:
            raise ValueError("Config line %d must use two-space indentation" % number)
        tokens.append((indent, content.strip(), number))

    def parse_block(index: int, indent: int) -> Any:
        if index >= len(tokens):
            return {}, index
        is_list = tokens[index][1].startswith("- ")
        container: Any = [] if is_list else {}
        while index < len(tokens):
            current_indent, stripped, number = tokens[index]
            if current_indent < indent:
                break
            if current_indent > indent:
                raise ValueError("Unexpected indentation on config line %d" % number)
            if is_list:
                if not stripped.startswith("- "):
                    break
                item = stripped[2:].strip()
                if not _LIST_MAPPING_ITEM.match(item):
                    container.append(_scalar(item))
                    index += 1
                    continue
                # A mapping item (`- group: "X"` then `role: admin` two spaces
                # deeper): the first key sits on the dash line, the rest follow.
                key, raw_value = item.split(":", 1)
                index += 1
                entry: Dict[str, Any] = {}
                child_indent = indent + 2
                if raw_value.strip():
                    entry[key.strip()] = _scalar(raw_value)
                elif index < len(tokens) and tokens[index][0] > child_indent:
                    entry[key.strip()], index = parse_block(index, tokens[index][0])
                else:
                    entry[key.strip()] = {}
                if index < len(tokens) and tokens[index][0] == child_indent and not tokens[index][1].startswith("- "):
                    rest, index = parse_block(index, child_indent)
                    entry.update(rest)
                container.append(entry)
                continue
            if stripped.startswith("- ") or ":" not in stripped:
                raise ValueError("Malformed config line %d" % number)
            key, raw_value = stripped.split(":", 1)
            index += 1
            if raw_value.strip():
                container[key.strip()] = _scalar(raw_value)
            elif index < len(tokens) and tokens[index][0] > indent:
                child, index = parse_block(index, tokens[index][0])
                container[key.strip()] = child
            else:
                container[key.strip()] = {}
        return container, index

    if not tokens:
        return {}
    result, final_index = parse_block(0, tokens[0][0])
    if final_index != len(tokens) or not isinstance(result, dict):
        raise ValueError("Config root must be a mapping")
    return result


def _deep_merge(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _env(env: Mapping[str, str], name: str) -> Optional[str]:
    """An environment value, or None when it is unset or only whitespace."""
    value = env.get(name)
    if value is None:
        return None
    value = value.strip()
    return value or None


def _env_port(env: Mapping[str, str], name: str) -> Optional[int]:
    raw = _env(env, name)
    if raw is None:
        return None
    if not (raw.isascii() and raw.isdigit()) or not 1 <= int(raw) <= 65535:
        raise ConfigError("%s must be a port number between 1 and 65535" % name)
    return int(raw)


def parse_networks(value: Any, source: str = "dashboard.api_allowed_networks") -> List[Any]:
    """Network objects for a comma-separated string or a list of CIDRs."""
    if isinstance(value, str):
        items: List[Any] = value.split(",")
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ConfigError("%s must be a list of CIDR ranges" % source)
    networks = []
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            raise ConfigError(
                "%s has an entry that is not an IP address or CIDR range: %r" % (source, text[:60])
            ) from None
    if not networks:
        raise ConfigError("%s must name at least one network" % source)
    return networks


def allowed_networks(config: Mapping[str, Any]) -> List[Any]:
    """The client networks the API accepts, from `dashboard.api_allowed_networks`."""
    dashboard = config.get("dashboard") or {}
    return parse_networks(dashboard.get("api_allowed_networks", DEFAULT_API_ALLOWED_NETWORKS))


def client_allowed(config: Mapping[str, Any], address: Any) -> bool:
    """Whether a client address is inside `dashboard.api_allowed_networks`.

    An IPv4 address that arrives as IPv4-mapped IPv6 (::ffff:127.0.0.1) is
    matched as the IPv4 address it stands for. Anything unparseable is refused.
    """
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    try:
        networks = allowed_networks(config)
    except ConfigError:
        return False
    return any(ip.version == network.version and ip in network for network in networks)


def environment_of(config: Mapping[str, Any]) -> str:
    return str(config.get("environment") or "development").strip().lower()


def is_production(config: Mapping[str, Any]) -> bool:
    return environment_of(config) == "production"


def public_base_url(config: Mapping[str, Any]) -> str:
    """Where people reach this app, for links in emails.

    `dashboard.public_url` when set. In development, `http://<host>:<port>` of
    the local server. Never taken from a request header.
    """
    dashboard = config.get("dashboard") or {}
    configured = str(dashboard.get("public_url") or "").strip().rstrip("/")
    if configured:
        return configured
    host = str(dashboard.get("host") or "127.0.0.1")
    if host in ("0.0.0.0", "::", ""):
        host = "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    return "http://%s:%s" % (host, dashboard.get("port") or 5001)


def apply_env_overrides(config: Dict[str, Any], env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Applies the NULLEXPERT_* environment overrides in place and returns `config`.

    An override wins over config.yaml when it is set and not empty. A value
    that cannot be used raises `ConfigError` rather than being ignored, so a
    typo never silently leaves a deployment in development mode.
    """
    env = os.environ if env is None else env
    storage = config.setdefault("storage", {})
    dashboard = config.setdefault("dashboard", {})

    environment = _env(env, "NULLEXPERT_ENV")
    if environment is not None:
        config["environment"] = environment
    config["environment"] = environment_of(config)
    if config["environment"] not in ENVIRONMENTS:
        raise ConfigError("NULLEXPERT_ENV (or environment in config.yaml) must be one of: %s" % ", ".join(ENVIRONMENTS))

    for variable, key in (
        ("NULLEXPERT_DATABASE_URL", "postgres_dsn"),
        ("NULLEXPERT_APP_DATABASE_URL", "postgres_app_dsn"),
        ("NULLEXPERT_FILES_DIR", "files_dir"),
    ):
        value = _env(env, variable)
        if value is not None:
            storage[key] = value

    public_url = _env(env, "NULLEXPERT_PUBLIC_URL")
    if public_url is not None:
        dashboard["public_url"] = public_url
    if dashboard.get("public_url"):
        dashboard["public_url"] = str(dashboard["public_url"]).strip().rstrip("/")
    host = _env(env, "NULLEXPERT_HOST")
    if host is not None:
        dashboard["host"] = host
    port = _env_port(env, "NULLEXPERT_PORT")
    if port is not None:
        dashboard["port"] = port
    networks = _env(env, "NULLEXPERT_API_ALLOWED_NETWORKS")
    if networks is not None:
        dashboard["api_allowed_networks"] = [text.strip() for text in networks.split(",") if text.strip()]
    # Validate whatever won (YAML or environment) now, not on the first request.
    allowed_networks(config)

    smtp_values = {
        "host": _env(env, "NULLEXPERT_SMTP_HOST"),
        "port": _env_port(env, "NULLEXPERT_SMTP_PORT"),
        "username": _env(env, "NULLEXPERT_SMTP_USERNAME"),
        "from_address": _env(env, "NULLEXPERT_SMTP_FROM"),
        "security": _env(env, "NULLEXPERT_SMTP_SECURITY"),
    }
    if smtp_values["security"] is not None:
        smtp_values["security"] = smtp_values["security"].lower()
        if smtp_values["security"] not in SMTP_SECURITY_MODES:
            raise ConfigError("NULLEXPERT_SMTP_SECURITY must be one of: %s" % ", ".join(SMTP_SECURITY_MODES))
    present = {key: value for key, value in smtp_values.items() if value is not None}
    if present:
        smtp = config.get("smtp")
        if not isinstance(smtp, dict):
            smtp = {}
            config["smtp"] = smtp
        smtp.update(present)
    configured_security = (config.get("smtp") or {}).get("security")
    if configured_security is not None and str(configured_security).lower() not in SMTP_SECURITY_MODES:
        raise ConfigError("smtp.security must be one of: %s" % ", ".join(SMTP_SECURITY_MODES))
    return config


def mask_dsn(dsn: Any) -> str:
    """A connection string that is safe to print: the password is replaced.

    Handles the URL form (including a `password=` query parameter) and the
    key=value form.
    """
    text = str(dsn)
    if "://" in text:
        parts = urlsplit(text)
        netloc = parts.netloc
        if "@" in netloc:
            userinfo, _, hostport = netloc.rpartition("@")
            if ":" in userinfo:
                userinfo = userinfo.split(":", 1)[0] + ":***"
            netloc = userinfo + "@" + hostport
        query = re.sub(r"(?i)(^|&)(password=)[^&]*", r"\1\2***", parts.query)
        return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return re.sub(r"(?i)\bpassword\s*=\s*('(?:[^'\\]|\\.)*'|\S+)", "password=***", text)


def load_config(path: Optional[str] = None, env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """config.yaml over the defaults, then the NULLEXPERT_* environment over both."""
    env = os.environ if env is None else env
    config_path = Path(path or _env(env, "NULLEXPERT_CONFIG") or "config/config.yaml")
    config = copy.deepcopy(DEFAULT_CONFIG)
    if config_path.exists():
        config = _deep_merge(config, parse_simple_yaml(config_path.read_text(encoding="utf-8")))
    return apply_env_overrides(config, env)
