#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

required_files='AGENTS.md
CLAUDE.md
docs/ai/README.md
docs/ai/PROTOCOL.md
docs/ai/PROJECT_CONTEXT.md
docs/ai/REPOSITORY_MAP.md
docs/ai/CURRENT_STATE.md
docs/ai/DECISIONS.md
docs/ai/LAST_SESSION.md
docs/ai/SESSION_LOG.md'

missing=0
old_ifs=$IFS
IFS='
'
for relative_path in $required_files; do
  if [ ! -s "$project_root/$relative_path" ]; then
    printf 'Missing or empty: %s\n' "$relative_path" >&2
    missing=1
  fi
done
IFS=$old_ifs

if [ "$missing" -ne 0 ]; then
  exit 1
fi

last_session_lines=$(wc -l < "$project_root/docs/ai/LAST_SESSION.md")
current_state_lines=$(wc -l < "$project_root/docs/ai/CURRENT_STATE.md")
session_entries=$(grep -c '^## ' "$project_root/docs/ai/SESSION_LOG.md" || true)

if [ "$last_session_lines" -gt 80 ]; then
  printf 'LAST_SESSION.md exceeds 80 lines: %s\n' "$last_session_lines" >&2
  exit 1
fi

if [ "$current_state_lines" -gt 200 ]; then
  printf 'CURRENT_STATE.md exceeds 200 lines: %s\n' "$current_state_lines" >&2
  exit 1
fi

if [ "$session_entries" -gt 30 ]; then
  printf 'SESSION_LOG.md exceeds 30 entries: %s\n' "$session_entries" >&2
  exit 1
fi

if ! grep -Fq '@AGENTS.md' "$project_root/CLAUDE.md"; then
  printf 'CLAUDE.md must import @AGENTS.md\n' >&2
  exit 1
fi

if ! grep -Fq 'docs/ai/LAST_SESSION.md' "$project_root/AGENTS.md"; then
  printf 'AGENTS.md must require the latest handoff file\n' >&2
  exit 1
fi

printf 'NullExpert AI context is present and within size limits.\n'

