# Phone Protocol Signup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a true phone-first registration path for `signup_method=phone` with `register_mode=protocol`.

**Architecture:** Keep the browser phone signup path intact. Let `AuthFlow.run_register()` dispatch to a new protocol phone branch, mirror the browser phone state machine through HTTP helpers, and return the same inventory identity fields. Preserve WebUI and runner payloads so phone signup can choose either browser or protocol mode.

**Tech Stack:** Python `pytest`, FastAPI runner tests, Vue/Vitest payload tests, existing `curl_cffi` HTTP session helpers, existing `HeroSmsProvider`.

---

### File Structure

- Modify `webui/frontend/src/views/runFormPayload.ts` to preserve protocol mode for phone signup.
- Modify `webui/frontend/src/views/Run.vue` to unlock the protocol radio and stop forcing browser mode.
- Modify `webui/frontend/src/tests/runFormPayload.test.ts` to lock payload behavior.
- Modify `webui/tests/test_run.py` to lock child environment behavior.
- Modify `webui/tests/test_config_health.py` to lock phone+protocol health behavior.
- Modify `webui/tests/test_auth_flow_protocol.py` to cover phone protocol dispatch, result fields, and HeroSMS finish/cancel semantics.
- Modify `CTF-reg/auth_flow.py` to add phone identity fields and the protocol phone registration branch.
- Modify `webui/backend/config_health.py` to keep phone signup mode checks independent from browser/protocol choice.

### Task 1: Frontend Payload Allows Phone Protocol

**Files:**
- Modify: `webui/frontend/src/views/runFormPayload.ts`
- Modify: `webui/frontend/src/tests/runFormPayload.test.ts`

- [ ] **Step 1: Write the failing Vitest expectation**

Change the existing phone signup payload test to expect protocol preservation:

```ts
expect(payload.register_mode).toBe("protocol");
```

- [ ] **Step 2: Run the focused Vitest test**

Run: `cd webui/frontend && pnpm vitest run src/tests/runFormPayload.test.ts`
Expected: FAIL because `buildRunStartPayload()` still forces `register_mode` to `browser`.

- [ ] **Step 3: Implement the minimal payload change**

Remove this line from the phone signup branch:

```ts
payload.register_mode = "browser";
```

- [ ] **Step 4: Verify Vitest passes**

Run: `cd webui/frontend && pnpm vitest run src/tests/runFormPayload.test.ts`
Expected: PASS.

### Task 2: Run UI Stops Forcing Browser Mode

**Files:**
- Modify: `webui/frontend/src/views/Run.vue`

- [ ] **Step 1: Remove protocol disabled behavior**

Remove `disabled` styling and the disabled input binding from the protocol radio:

```vue
<label class="reg-mode-opt" :class="{ active: form.register_mode === 'protocol' }">
  <input type="radio" value="protocol" v-model="form.register_mode" />
</label>
```

- [ ] **Step 2: Remove browser-forcing watchers**

Delete the startup and watcher assignments that force phone signup to browser:

```ts
if (form.value.signup_method === "phone") form.value.register_mode = "browser";
if (v === "phone") form.value.register_mode = "browser";
```

- [ ] **Step 3: Preserve wizard-applied mode**

In `applyPhoneSignupAnswer`, stop forcing browser mode. Keep the answer's current run form mode unless the wizard later gains an explicit register mode field:

```ts
form.value.signup_method = "phone";
```

- [ ] **Step 4: Run frontend tests**

Run: `cd webui/frontend && pnpm vitest run`
Expected: PASS.

### Task 3: Runner and Health Accept Phone Protocol

**Files:**
- Modify: `webui/tests/test_run.py`
- Modify: `webui/tests/test_config_health.py`
- Modify: `webui/backend/config_health.py`

- [ ] **Step 1: Add runner env assertion**

Add a test posting `register_mode="protocol"` with `signup_method="phone"` and assert:

```py
assert captured["env"]["WEBUI_REG_MODE"] == "protocol"
assert captured["env"]["WEBUI_SIGNUP_METHOD"] == "phone"
```

- [ ] **Step 2: Run the focused runner test**

Run: `cd webui && pytest tests/test_run.py::test_run_start_phone_protocol_signup_sets_protocol_env -q`
Expected: FAIL only if runner normalizes phone signup back to browser.

- [ ] **Step 3: Add health assertion**

Add a test using `register_mode="protocol"`, `signup_method="phone"`, and `hero_sms_api_key="hero-key"` that asserts health `ok is True`.

- [ ] **Step 4: Run health test**

Run: `cd webui && pytest tests/test_config_health.py::test_config_health_phone_protocol_signup_ok_with_herosms -q`
Expected: PASS after `config_health.py` treats phone signup as supported for both register modes.

### Task 4: AuthResult Carries Phone Identity

**Files:**
- Modify: `CTF-reg/auth_flow.py`
- Modify: `webui/tests/test_auth_flow_protocol.py`

- [ ] **Step 1: Write failing AuthResult test**

Add a test that sets phone fields on `AuthResult` and asserts `to_dict()` includes:

```py
assert data["signup_method"] == "phone"
assert data["account_identifier_type"] == "phone"
assert data["phone_number"] == "+447700900123"
```

- [ ] **Step 2: Run focused test**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_auth_result_serializes_phone_identity_fields -q`
Expected: FAIL with missing keys.

- [ ] **Step 3: Add fields to AuthResult**

Add identity attributes with empty defaults and include them in `to_dict()`.

- [ ] **Step 4: Verify focused test passes**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_auth_result_serializes_phone_identity_fields -q`
Expected: PASS.

### Task 5: AuthFlow Dispatches Phone Signup

**Files:**
- Modify: `CTF-reg/auth_flow.py`
- Modify: `webui/tests/test_auth_flow_protocol.py`

- [ ] **Step 1: Write failing dispatch test**

Build an `AuthFlow` shell with `config.signup.method="phone"`, monkeypatch `run_phone_register`, call `run_register`, and assert the phone branch was called.

- [ ] **Step 2: Run focused test**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_run_register_dispatches_phone_protocol_signup -q`
Expected: FAIL because `run_register()` still creates a mailbox first.

- [ ] **Step 3: Add dispatch**

At the start of `run_register()` add:

```py
if str(getattr(getattr(self.config, "signup", None), "method", "email")).strip().lower() == "phone":
    return self.run_phone_register(mail_provider)
```

- [ ] **Step 4: Verify focused test passes**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_run_register_dispatches_phone_protocol_signup -q`
Expected: PASS.

### Task 6: Implement Minimal Phone Protocol Success Path

**Files:**
- Modify: `CTF-reg/auth_flow.py`
- Modify: `webui/tests/test_auth_flow_protocol.py`

- [ ] **Step 1: Write failing success-path test**

Monkeypatch `HeroSmsProvider`, OAuth setup helpers, `authorize_continue`, `register_password`, `_add_phone_send`, `_phone_otp_validate`, `create_account`, redirect/session helpers, and assert `run_phone_register()` returns phone identity fields and calls `hero.finish()`.

- [ ] **Step 2: Run focused test**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_phone_protocol_signup_returns_phone_identity_and_finishes_activation -q`
Expected: FAIL because `run_phone_register()` is not implemented.

- [ ] **Step 3: Implement minimal branch**

Implement `run_phone_register()` with this sequence:

```py
activation = hero.acquire_number()
self._populate_phone_identity(activation, bound_email)
self.check_proxy()
csrf_token = self.get_csrf_token()
auth_url = self.get_auth_url(csrf_token)
device_id = self.auth_oauth_init(auth_url)
sentinel = self.get_sentinel_token(device_id)
self.authorize_continue_phone_signup(activation.phone_number, sentinel)
self.register_password(self.result.email)
self._add_phone_send(activation.phone_number)
code = hero.wait_for_code(activation)
otp_resp = self._phone_otp_validate(code)
continue_url = self._normalize_continue_url(self._extract_continue_url_from_step(otp_resp))
continue_url = self._protocol_complete_about_you_if_needed(continue_url, stage="手机号协议注册")
if not continue_url:
    continue_url = self.create_account()
self._finalize_register_continue_url(continue_url, mail_provider)
hero.finish(activation)
```

Extract a `_finalize_register_continue_url(continue_url, mail_provider)` helper from the existing email register tail so the phone branch and email branch share credential collection.

- [ ] **Step 4: Verify focused test passes**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_phone_protocol_signup_returns_phone_identity_and_finishes_activation -q`
Expected: PASS.

### Task 7: Phone Protocol Failure Cancels Activation

**Files:**
- Modify: `CTF-reg/auth_flow.py`
- Modify: `webui/tests/test_auth_flow_protocol.py`

- [ ] **Step 1: Write failing cancellation test**

Make `_phone_otp_validate` raise `RuntimeError("bad code")` and assert the active activation is cancelled.

- [ ] **Step 2: Run focused test**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_phone_protocol_signup_cancels_activation_on_failure -q`
Expected: FAIL if cancellation is missing.

- [ ] **Step 3: Add best-effort cancellation**

Wrap the branch in `try/except`; call `hero.cancel(activation)` when an activation exists and the branch has not completed.

- [ ] **Step 4: Verify focused test passes**

Run: `cd webui && pytest tests/test_auth_flow_protocol.py::test_phone_protocol_signup_cancels_activation_on_failure -q`
Expected: PASS.

### Task 8: Full Verification

**Files:**
- Verify all modified areas.

- [ ] **Step 1: Run backend focused tests**

Run:

```bash
cd webui && pytest tests/test_auth_flow_protocol.py tests/test_run.py tests/test_config_health.py -q
```

Expected: PASS.

- [ ] **Step 2: Run frontend tests**

Run:

```bash
cd webui/frontend && pnpm vitest run
```

Expected: PASS.

- [ ] **Step 3: Review diff**

Run: `git diff -- CTF-reg/auth_flow.py webui/backend/config_health.py webui/tests/test_auth_flow_protocol.py webui/tests/test_run.py webui/tests/test_config_health.py webui/frontend/src/views/runFormPayload.ts webui/frontend/src/views/Run.vue webui/frontend/src/tests/runFormPayload.test.ts`
Expected: Only phone protocol signup changes.
