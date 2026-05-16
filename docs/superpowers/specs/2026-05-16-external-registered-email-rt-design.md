# External Registered Email RT Backfill Design

## Goal

Add a separate WebUI action for already-registered iCloud/OpenAI email accounts that are not yet in the local inventory. The operator pastes one email per line, clicks `外部已注册邮箱补 RT`, and the system attempts Codex OAuth refresh-token capture with the shared password `zdl6630441..`. Successful accounts are added to the local database inventory with their refresh token.

## Non-Goals

- Do not change the existing `选中补 RT`, `选中跑 PAY-ONLY`, CPA push, export, validation, or delete behavior.
- Do not auto-push successful external accounts to CPA.
- Do not accept comma-separated, space-separated, or mixed pasted formats. The input is strictly one email per non-empty line.
- Do not leave failed password attempts as empty inventory rows.

## UI

In the run configuration area, add a multi-line field labeled for external registered emails. It is persisted in `localStorage` and is independent from selection state.

In the account inventory toolbar, add `外部已注册邮箱补 RT`. The button is enabled only when:

- the external email field contains at least one valid non-empty line;
- the pipeline is not already running;
- the inventory toolbar is not busy.

Clicking the button parses the textarea by lines only. Each non-empty line is trimmed and lowercased. Duplicate emails are removed while preserving order. If any non-empty line is not a valid email, the frontend shows an error and does not start. The confirmation dialog displays the count and the first few emails.

## Backend Flow

Add a dedicated external RT-only start payload instead of overloading selected inventory RT:

- `external_rt_only: true`
- `external_rt_emails: list[str]`
- `external_rt_password: "zdl6630441.."` by default

`runner.build_cmd()` passes dedicated CLI flags to `pipeline.py`. Existing `rt_only` and `target_emails` behavior remains unchanged.

`pipeline.py` adds an external-RT batch path. For each email:

1. Validate and normalize the email.
2. If a DB row already exists and already has `refresh_token`, skip it.
3. Build a temporary email account with password `zdl6630441..`.
4. Reuse the existing OAuth RT capture flow and mail/OTP/proxy configuration.
5. On success, upsert the local `registered_accounts` row with email, password, refresh token, timestamp, and email identity fields.
6. On password failure, record an OAuth status failure and continue to the next email without creating an account row.
7. On other failures, record OAuth status and continue.

## Data Model

Add a DB helper to upsert external email accounts by email:

- If the email already exists, update the newest row with password and refresh token.
- If the email does not exist, insert a new email-signup account row with no session/access/device fields unless the OAuth flow returns them in the future.

This keeps the inventory source of truth as SQLite and lets the existing inventory summary display successful external accounts immediately after refresh.

## Error Handling

Password mismatch is classified separately as `invalid_password` when the protocol or browser RT flow reports a password verification failure. It is treated as a skip, not a fatal batch failure.

Invalid input format is blocked before backend start. Backend still validates and rejects empty or oversized external batches.

## Tests

Add focused coverage for:

- frontend line-only parser: valid lines, blank lines, duplicates, invalid comma-separated input;
- external RT payload builder leaves selected RT-only payload unchanged;
- runner command generation for external RT flags;
- pipeline external success creates or updates an inventory account;
- password failure skips without inserting an empty account;
- existing selected `rt_only` behavior remains unchanged.

