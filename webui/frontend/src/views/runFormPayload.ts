export interface RunFormPayload {
  mode: string;
  payment_method: string;
  paypal: boolean;
  paypal_link_only: boolean;
  paypal_open_link: boolean;
  gopay: boolean;
  pay_only: boolean;
  register_only: boolean;
  batch: number;
  workers: number;
  self_dealer: number;
  count: number;
  register_mode: "browser" | "protocol";
  signup_method: "email" | "phone";
  registration_password: string;
  hero_sms_api_key: string;
  hero_sms_country_id: number | string;
  hero_sms_country_label: string;
  hero_sms_max_price: number | string | null;
  hero_sms_preferred_price: number | string | null;
  phone_code_wait_seconds: number | string;
  phone_code_timeout_windows: number | string;
  phone_code_poll_interval_seconds: number | string;
  phone_code_poll_rounds: number | string;
  phone_resend_attempts: number | string;
  phone_replacement_limit: number | string;
  phone_manual_number: string;
  manual_phone_otp_text: string;
  usms8_num: number | string;
  usms8_expiry: number | string;
  usms8_prefix: string;
  manual_login_email: string;
  manual_login_password: string;
  external_rt_emails: string;
  paypal_checkout_sms_text: string;
  paypal_checkout_card_pool_text: string;
  paypal_checkout_card_use_limit: number | string;
  // Selected inventory actions append these flags without changing the base run form.
  target_emails?: string[];
  rt_only?: boolean;
  rt_email_only?: boolean;
  access_token_only?: boolean;
  external_rt_only?: boolean;
  external_rt_password?: string;
}

export interface ParsedExternalRtEmails {
  emails: string[];
  invalidLines: { line: number; text: string }[];
}

function numberOrDefault(value: number | string | null | undefined, fallback: number): number {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function optionalPrice(value: number | string | null | undefined): number | null {
  const raw = String(value ?? "").trim();
  if (!raw) return null;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function isFreeMode(mode: string): boolean {
  return mode === "free_register" || mode === "free_backfill_rt";
}

function isDualBackupFlow(payload: RunFormPayload): boolean {
  return String(payload.payment_method || "both").trim().toLowerCase() === "both";
}

export function createDefaultRunForm(overrides: Partial<RunFormPayload> = {}): RunFormPayload {
  return {
    mode: "single",
    payment_method: "both",
    paypal: true,
    paypal_link_only: true,
    paypal_open_link: true,
    gopay: false,
    pay_only: false,
    register_only: false,
    batch: 5,
    workers: 3,
    self_dealer: 4,
    count: 0,
    register_mode: "browser",
    signup_method: "email",
    registration_password: "zdl6630441..",
    hero_sms_api_key: "",
    hero_sms_country_id: 16,
    hero_sms_country_label: "United Kingdom",
    hero_sms_max_price: null,
    hero_sms_preferred_price: null,
    phone_code_wait_seconds: 60,
    phone_code_timeout_windows: 2,
    phone_code_poll_interval_seconds: 5,
    phone_code_poll_rounds: 4,
    phone_resend_attempts: 4,
    phone_replacement_limit: 3,
    phone_manual_number: "",
    manual_phone_otp_text: "",
    usms8_num: 2,
    usms8_expiry: 1,
    usms8_prefix: "1581",
    manual_login_email: "",
    manual_login_password: "",
    external_rt_emails: "",
    paypal_checkout_sms_text: "",
    paypal_checkout_card_pool_text: "",
    paypal_checkout_card_use_limit: 1,
    ...overrides,
  };
}

export function buildRunStartPayload(form: RunFormPayload): RunFormPayload {
  const payload = { ...form };
  if (isFreeMode(payload.mode)) {
    // Free flows never enter payment or pay-only; clear stale UI state from prior modes.
    payload.paypal = false;
    payload.paypal_link_only = false;
    payload.paypal_open_link = false;
    payload.gopay = false;
    payload.pay_only = false;
    payload.register_only = false;
    payload.manual_login_email = "";
    payload.manual_login_password = "";
  }
  payload.signup_method = payload.signup_method === "phone" ? "phone" : "email";
  payload.paypal_link_only = Boolean(
    payload.paypal
    && !payload.gopay
    && !payload.pay_only
    && !payload.register_only
    && !isFreeMode(payload.mode)
    && isDualBackupFlow(payload)
  );
  if (payload.paypal_link_only) {
    payload.paypal_open_link = true;
    payload.register_mode = "protocol";
    payload.signup_method = "email";
    payload.manual_phone_otp_text = "";
  } else {
    payload.paypal_open_link = false;
  }
  payload.registration_password = String(payload.registration_password || "").trim() || "zdl6630441..";
  if (payload.signup_method === "phone") {
    payload.hero_sms_country_id = numberOrDefault(payload.hero_sms_country_id, 16);
    payload.hero_sms_country_label = String(payload.hero_sms_country_label || "United Kingdom").trim();
    payload.hero_sms_max_price = optionalPrice(payload.hero_sms_max_price);
    payload.hero_sms_preferred_price = optionalPrice(payload.hero_sms_preferred_price);
    payload.phone_code_wait_seconds = numberOrDefault(payload.phone_code_wait_seconds, 60);
    payload.phone_code_timeout_windows = numberOrDefault(payload.phone_code_timeout_windows, 2);
    payload.phone_code_poll_interval_seconds = numberOrDefault(payload.phone_code_poll_interval_seconds, 5);
    payload.phone_code_poll_rounds = numberOrDefault(payload.phone_code_poll_rounds, 4);
    payload.phone_resend_attempts = numberOrDefault(payload.phone_resend_attempts, 4);
    payload.phone_replacement_limit = numberOrDefault(payload.phone_replacement_limit, 3);
    payload.phone_manual_number = String(payload.phone_manual_number || "").trim();
    payload.manual_phone_otp_text = "";
  } else {
    payload.hero_sms_api_key = "";
    payload.hero_sms_max_price = null;
    payload.hero_sms_preferred_price = null;
    payload.phone_manual_number = "";
    // Email add-phone may use this DB-backed manual pool before falling back to usms8.
    payload.manual_phone_otp_text = String(payload.manual_phone_otp_text || "").trim();
  }
  // Protocol email can hit add-phone at the end; keep the usms8 buy/create
  // knobs normalized. A literal "*" is preserved as the random-prefix marker.
  payload.usms8_num = numberOrDefault(payload.usms8_num, 2);
  payload.usms8_expiry = numberOrDefault(payload.usms8_expiry, 1);
  payload.usms8_prefix = String(payload.usms8_prefix || "1581").trim() || "1581";
  if (!payload.pay_only) {
    payload.manual_login_email = "";
    payload.manual_login_password = "";
  }
  if (payload.paypal_link_only) {
    // Dual-backup hosted checkout flows need these pools later when Camoufox opens PayPal.
    payload.paypal_checkout_sms_text = String(payload.paypal_checkout_sms_text || "").trim();
    payload.paypal_checkout_card_pool_text = String(payload.paypal_checkout_card_pool_text || "").trim();
    payload.paypal_checkout_card_use_limit = numberOrDefault(payload.paypal_checkout_card_use_limit, 1);
  } else {
    // PayPal-only, GoPay, free, and other non-dual-backup starts must stay untouched.
    delete (payload as Partial<RunFormPayload>).paypal_checkout_sms_text;
    delete (payload as Partial<RunFormPayload>).paypal_checkout_card_pool_text;
    delete (payload as Partial<RunFormPayload>).paypal_checkout_card_use_limit;
  }
  delete (payload as Partial<RunFormPayload>).external_rt_emails;
  return payload;
}

export function buildSelectedPayOnlyPayload(form: RunFormPayload, targetEmails: string[]) {
  const payload = buildRunStartPayload({
    ...form,
    payment_method: "both",
    paypal: true,
    paypal_link_only: true,
    paypal_open_link: true,
    gopay: false,
    pay_only: true,
    register_only: false,
  });
  return {
    mode: "single",
    payment_method: payload.payment_method,
    paypal: true,
    paypal_link_only: true,
    paypal_open_link: true,
    gopay: false,
    pay_only: true,
    register_only: false,
    register_mode: "protocol",
    target_emails: targetEmails,
    paypal_checkout_sms_text: String(form.paypal_checkout_sms_text || "").trim(),
    paypal_checkout_card_pool_text: String(form.paypal_checkout_card_pool_text || "").trim(),
    paypal_checkout_card_use_limit: numberOrDefault(form.paypal_checkout_card_use_limit, 1),
  };
}

export function buildSelectedRtOnlyPayload(form: RunFormPayload, targetEmails: string[]) {
  if (isDualBackupFlow(form)) {
    return {
      mode: "single",
      payment_method: "both",
      paypal: false,
      gopay: false,
      pay_only: false,
      register_only: false,
      rt_only: true,
      rt_email_only: true,
      register_mode: "protocol",
      signup_method: "email",
      target_emails: targetEmails,
    };
  }
  const payload = buildRunStartPayload({
    ...form,
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
  });
  return {
    mode: "single",
    payment_method: payload.payment_method,
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
    rt_only: true,
    register_mode: payload.register_mode || "browser",
    target_emails: targetEmails,
    // Selected RT-only uses the same email add-phone path as normal RT capture.
    // Keep the usms8 knobs explicit so the backend does not fall back to num=2.
    usms8_num: payload.usms8_num,
    usms8_expiry: payload.usms8_expiry,
    usms8_prefix: payload.usms8_prefix,
    manual_phone_otp_text: payload.manual_phone_otp_text,
  };
}

export function buildSelectedNoPhoneRtOnlyPayload(form: RunFormPayload, targetEmails: string[]) {
  const payload = buildRunStartPayload({
    ...form,
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
    signup_method: "email",
  });
  return {
    mode: "single",
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
    rt_only: true,
    rt_email_only: true,
    register_mode: payload.register_mode || "browser",
    signup_method: "email",
    target_emails: targetEmails,
  };
}

export function buildSelectedAccessTokenOnlyPayload(form: RunFormPayload, targetEmails: string[]) {
  // Keep this action isolated from pay-only/RT payloads: it only asks the backend to log in.
  return {
    mode: "single",
    payment_method: form.payment_method,
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
    access_token_only: true,
    target_emails: targetEmails,
  };
}

export function assertSelectedAccessTokenOnlyPreview(cmd: unknown) {
  // The preview is a last guard against stale backends silently turning this into register/pay.
  const parts = Array.isArray(cmd)
    ? cmd.map((item) => String(item))
    : String(cmd || "").split(/\s+/).filter(Boolean);
  const hasAccessTokenFlag = parts.includes("--access-token-only");
  const targetIndex = parts.indexOf("--target-emails");
  const hasTargets = targetIndex >= 0 && Boolean(String(parts[targetIndex + 1] || "").trim());
  if (!hasAccessTokenFlag || !hasTargets) {
    throw new Error("accessToken 补取预览异常：后端未进入 access-token-only 模式，请刷新/重启 WebUI 后重试");
  }
  const forbidden = [
    "--paypal",
    "--paypal-link-only",
    "--paypal-open-link",
    "--gopay",
    "--pay-only",
    "--rt-only",
    "--register-only",
    "--external-rt-only",
  ];
  const hit = forbidden.find((flag) => parts.includes(flag));
  if (hit) {
    throw new Error(`accessToken 补取预览异常：命令包含 ${hit}`);
  }
}

export function parseExternalRtEmails(text: string): ParsedExternalRtEmails {
  const seen = new Set<string>();
  const emails: string[] = [];
  const invalidLines: ParsedExternalRtEmails["invalidLines"] = [];
  const emailPattern = /^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/;
  const allowedDomains = new Set(["icloud.com", "me.com", "mac.com"]);
  for (const [index, raw] of String(text || "").split(/\r?\n/).entries()) {
    const value = raw.trim().toLowerCase();
    if (!value) continue;
    const domain = value.split("@").pop() || "";
    if (!emailPattern.test(value) || !allowedDomains.has(domain)) {
      invalidLines.push({ line: index + 1, text: raw.trim() });
      continue;
    }
    if (!seen.has(value)) {
      seen.add(value);
      emails.push(value);
    }
  }
  return { emails, invalidLines };
}

export function buildExternalRtOnlyPayload(form: RunFormPayload, externalEmailText: string) {
  const payload = buildRunStartPayload({
    ...form,
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
  });
  return {
    mode: "single",
    paypal: false,
    gopay: false,
    pay_only: false,
    register_only: false,
    rt_only: false,
    external_rt_only: true,
    external_rt_emails: externalEmailText,
    external_rt_password: "zdl6630441..",
    register_mode: payload.register_mode || "browser",
    signup_method: "email",
    registration_password: "zdl6630441..",
    usms8_num: payload.usms8_num,
    usms8_expiry: payload.usms8_expiry,
    usms8_prefix: payload.usms8_prefix,
    manual_phone_otp_text: payload.manual_phone_otp_text,
  };
}
