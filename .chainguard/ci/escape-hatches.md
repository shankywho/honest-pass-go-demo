# honest-pass Escape-Hatch Advisory Check (E01)

Advisory (non-blocking) check that flags **newly added** type/lint suppressions without failing the required PR summary:

- **JS/TS:** `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `eslint-disable`, `as any`
- **Python:** `# type: ignore`, `# noqa`, `# pylint: disable`
- **Go:** `//nolint`

Pre-existing suppressions on unchanged lines are never flagged.
