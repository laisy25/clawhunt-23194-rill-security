# RILL model trial protocol

- Task: RILL security patching (ClawHunt order #23194 prototype).
- Model: DeepSeek V4.1 Flash agent (deepseek-v4.1-flash-agent), isolated subagent.
- Date: 2026-12-29 (Asia/Shanghai).
- Inputs: trial/instruction.md and trial/workspace only (starter code, SPEC,
  SECURITY_ADVISORY, public tests, examples). The reference solution, hidden
  tests, verifier and this order's bid materials are outside the workspace and
  the agent is instructed not to read them.
- Isolation: instruction-level; no OS sandbox. The transcript and final
  workspace are preserved under trial/.
- Grading: the same hidden verifier used for the task, run on the final
  workspace. The raw result is preserved without editing.
