# Claude Code project instructions

@AGENTS.md

`AGENTS.md` is the canonical shared instruction file for this project. If the
import above is not expanded by the current Claude environment, read
`AGENTS.md` and every mandatory context file listed there before doing work.
Follow the same closeout protocol before returning a final response.


## Workflow rules

When a step doesn't need my input, keep going. Put status notes in the same message as your next action. Stop and ask only when you can't continue without me, or before anything destructive: deleting data, force-pushing, or changing anything outside this repository.

Follow "Model and cost discipline" in AGENTS.md: Haiku for routine and
predictable tasks, Sonnet for feature work, Opus only when necessary. Set the
model on every sub-agent you start.
