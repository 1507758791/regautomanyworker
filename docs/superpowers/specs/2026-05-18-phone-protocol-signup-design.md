# Phone Protocol Signup Design

## Goal

Add a true phone-first registration path that works when the run form uses
`signup_method=phone` and `register_mode=protocol`. The new path must avoid
Camoufox/Playwright for account creation, reuse the existing HeroSMS settings,
and return the same inventory identity fields as the current browser phone
signup path.

## Current State

The project already supports:

- Browser phone signup in `CTF-reg/browser_register.py::browser_register_phone`.
- Protocol email signup in `CTF-reg/auth_flow.py::AuthFlow.run_register`.
- Protocol add-phone handling through `_add_phone_send`,
  `_phone_otp_validate`, and the card-side handler installer.
- WebUI and runner fields for `register_mode`, `signup_method`, and HeroSMS
  runtime configuration.

The frontend currently forces `signup_method=phone` back to
`register_mode=browser`, so users cannot request phone signup with protocol
mode. The protocol register path also always creates an email mailbox first.

## User-Facing Behavior

When a user selects phone signup and protocol mode:

1. The WebUI sends `signup_method=phone` and `register_mode=protocol`.
2. The runner sets `WEBUI_SIGNUP_METHOD=phone`, `WEBUI_REG_MODE=protocol`, and
   HeroSMS-related environment variables.
3. The registration subprocess runs `AuthFlow.run_register`.
4. `AuthFlow.run_register` dispatches to a new phone protocol registration
   branch.
5. The resulting registered account is stored as a phone identity with optional
   bound email metadata.

Browser phone signup remains available and keeps its existing behavior.

## Architecture

### Frontend

Update the run form so phone signup no longer disables protocol mode:

- `webui/frontend/src/views/Run.vue`
  - Remove the disabled state on the protocol radio option for phone signup.
  - Stop watchers and wizard answer application from forcing
    `register_mode="browser"` when signup is phone.
  - Update the phone signup copy from "Camoufox" to wording that covers both
    browser and protocol operation.

- `webui/frontend/src/views/runFormPayload.ts`
  - Preserve `register_mode` for phone signup.
  - Continue normalizing HeroSMS fields.
  - Continue clearing email add-phone manual pool rows for phone signup.

### Runner and Config

The backend already accepts both fields. Keep that interface and verify:

- `webui/backend/runner.py`
  - Preserve `WEBUI_REG_MODE=protocol` for phone signup.
  - Continue passing HeroSMS configuration through the child environment.
  - Do not enable email add-phone usms8/manual-pool settings for phone signup.

- `webui/backend/config_health.py`
  - Treat phone signup as supported for browser and protocol modes.
  - Keep requiring a HeroSMS API key. Manual phone-number mode is outside this
    feature.

### Protocol Registration

Add a phone-first branch inside `CTF-reg/auth_flow.py`:

- `AuthFlow.run_register(mail_provider)` checks
  `self.config.signup.method == "phone"` and dispatches to
  `run_phone_register(mail_provider)`.
- `run_phone_register` imports `HeroSmsProvider`, acquires a number, and builds
  the phone identity result fields up front.
- It initializes the same OAuth/auth/sentinel session as email protocol
  registration.
- It submits the phone identity to `authorize/continue` with a phone username
  kind and signup hint.
- It sets the configured registration password.
- It sends the phone OTP, polls HeroSMS, validates the OTP, and retries or
  replaces the number within `replacement_limit`.
- It completes `about-you`, follows redirects, and collects session/access
  token and optional refresh token using the same finalization logic as email
  protocol registration.

The branch should reuse existing helpers where possible:

- `_add_phone_send`, `_phone_otp_resend`, `_phone_otp_validate` for phone OTP
  style requests.
- Existing redirect/session/OAuth helpers for final credential collection.
- Existing result field names used by `browser_register_phone`.

If implementation discovers that phone signup uses an endpoint shape different
from add-phone, introduce narrow helpers named for phone signup and cover them
with the same unit-test surface.

### Browser Path Reference

The existing browser phone signup path is the reference state machine for the
new protocol path. Protocol implementation should mirror its sequence and
failure semantics, then replace each DOM action with the corresponding HTTP
request:

- Open signup entry and choose phone signup maps to `authorize/continue` with a
  phone identity.
- Fill phone number and continue maps to the phone send endpoint.
- Wait for HeroSMS OTP, submit code, retry rejected codes, and replace numbers
  mirrors the browser loop in `browser_register_phone`.
- Optional email binding mirrors `_submit_email_otp_if_needed`.
- About-you completion and credential collection mirror the existing protocol
  registration finalization.

If a protocol request does not advance to the same state as the browser path,
use browser traces/HAR and `AUTH_HTTP_TRACE` or `AUTH_TRACE_DUMP` output to map
the missing request before adding fallbacks.

### Result Shape

The protocol phone result must include:

- `email`: bound email when configured, otherwise `phone-<digits>@phone.local`.
- `password`: configured registration password.
- `signup_method`: `phone`.
- `account_identifier_type`: `phone`.
- `account_identifier`: phone number.
- `bound_email`: mailbox email if `bind_email_after_phone=true`, otherwise
  empty.
- `phone_number`, `phone_activation_id`, `phone_country_id`,
  `phone_country_label`.
- Existing token fields: `session_token`, `access_token`, `device_id`,
  `csrf_token`, `id_token`, `refresh_token`, `cookie_header`.

`AuthResult.to_dict()` needs to carry these extra identity fields for protocol
phone signup.

## Error Handling

- HeroSMS acquisition failures are fatal and should fail before creating a
  mailbox.
- If phone OTP never arrives, request resend where the protocol allows it.
- If OpenAI rejects a phone number or never reaches phone OTP verification,
  cancel or mark the activation through HeroSMS and try a replacement number
  until `replacement_limit` is exhausted.
- On success, call `hero.finish(activation)`.
- On terminal failure, call `hero.cancel(activation)` for the active activation
  best-effort.
- Do not save half-created phone accounts without a valid session or access
  token.

## Testing

Use TDD with focused tests:

- Frontend payload test: phone signup preserves `register_mode="protocol"`.
- Frontend view logic test or payload-adjacent test: wizard-applied phone signup
  does not force browser mode.
- Runner API test: phone+protocol sets child env to
  `WEBUI_SIGNUP_METHOD=phone` and `WEBUI_REG_MODE=protocol`.
- AuthFlow unit test: `signup.method=phone` dispatches to the phone protocol
  path.
- AuthFlow unit test: successful phone protocol registration returns the same
  identity fields as browser phone registration.
- AuthFlow unit test: HeroSMS activation is cancelled on failure and finished
  on success.
- Config health test: phone+protocol with HeroSMS config is accepted.

## Non-Goals

- Do not refactor the existing Camoufox phone signup path.
- Do not add new SMS providers.
- Do not change pay-only or external RT behavior.
- Do not change email protocol signup except for small shared helper extraction
  needed by the new branch.
