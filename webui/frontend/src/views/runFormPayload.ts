export interface RunFormPayload {
  mode: string;
  paypal: boolean;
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
  manual_login_email: string;
  manual_login_password: string;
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

export function createDefaultRunForm(overrides: Partial<RunFormPayload> = {}): RunFormPayload {
  return {
    mode: "single",
    paypal: true,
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
    manual_login_email: "",
    manual_login_password: "",
    ...overrides,
  };
}

export function buildRunStartPayload(form: RunFormPayload): RunFormPayload {
  const payload = { ...form };
  if (isFreeMode(payload.mode)) {
    // Free flows never enter payment or pay-only; clear stale UI state from prior modes.
    payload.paypal = false;
    payload.gopay = false;
    payload.pay_only = false;
    payload.register_only = false;
    payload.manual_login_email = "";
    payload.manual_login_password = "";
  }
  payload.signup_method = payload.signup_method === "phone" ? "phone" : "email";
  payload.registration_password = String(payload.registration_password || "").trim() || "zdl6630441..";
  if (payload.signup_method === "phone") {
    payload.register_mode = "browser";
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
  } else {
    payload.hero_sms_api_key = "";
    payload.hero_sms_max_price = null;
    payload.hero_sms_preferred_price = null;
    payload.phone_manual_number = "";
  }
  if (!payload.pay_only) {
    payload.manual_login_email = "";
    payload.manual_login_password = "";
  }
  return payload;
}
