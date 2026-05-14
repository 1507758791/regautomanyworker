import { describe, expect, it } from "vitest";
import { buildRunStartPayload, createDefaultRunForm } from "../views/runFormPayload";

describe("run form payload", () => {
  it("defaults to register plus pay instead of pay-only", () => {
    const form = createDefaultRunForm();

    expect(form.pay_only).toBe(false);
    expect(form.register_only).toBe(false);
    expect(form.signup_method).toBe("email");
    expect(form.registration_password).toBe("zdl6630441..");
    expect(form.hero_sms_country_id).toBe(16);
    expect(form.hero_sms_country_label).toBe("United Kingdom");
    expect(form.manual_login_email).toBe("");
  });

  it("drops stale manual-login fields for register plus pay", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      pay_only: false,
      manual_login_email: "05great-common@icloud.com",
      manual_login_password: "secret",
    });

    expect(payload.pay_only).toBe(false);
    expect(payload.manual_login_email).toBe("");
    expect(payload.manual_login_password).toBe("");
  });

  it("keeps manual-login fields for pay-only", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      pay_only: true,
      manual_login_email: "05great-common@icloud.com",
      manual_login_password: "secret",
    });

    expect(payload.manual_login_email).toBe("05great-common@icloud.com");
    expect(payload.manual_login_password).toBe("secret");
  });

  it("forces free-register to ignore stale payment and pay-only switches", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      mode: "free_register",
      paypal: true,
      gopay: true,
      pay_only: true,
      register_only: true,
      signup_method: "phone",
      hero_sms_api_key: "hero-key",
      manual_login_email: "stale@example.com",
      manual_login_password: "secret",
    });

    expect(payload.mode).toBe("free_register");
    expect(payload.paypal).toBe(false);
    expect(payload.gopay).toBe(false);
    expect(payload.pay_only).toBe(false);
    expect(payload.register_only).toBe(false);
    expect(payload.signup_method).toBe("phone");
    expect(payload.hero_sms_api_key).toBe("hero-key");
    expect(payload.manual_login_email).toBe("");
    expect(payload.manual_login_password).toBe("");
  });

  it("normalizes phone signup settings for the Camoufox branch", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      register_mode: "protocol",
      signup_method: "phone",
      hero_sms_api_key: "hero-key",
      hero_sms_country_id: "16",
      hero_sms_country_label: "United Kingdom",
      hero_sms_max_price: "0.12",
      hero_sms_preferred_price: "",
      phone_code_wait_seconds: "90",
      phone_manual_number: "+441111111111",
    });

    expect(payload.register_mode).toBe("browser");
    expect(payload.signup_method).toBe("phone");
    expect(payload.hero_sms_api_key).toBe("hero-key");
    expect(payload.hero_sms_country_id).toBe(16);
    expect(payload.hero_sms_max_price).toBe(0.12);
    expect(payload.hero_sms_preferred_price).toBeNull();
    expect(payload.phone_code_wait_seconds).toBe(90);
    expect(payload.phone_manual_number).toBe("+441111111111");
  });

  it("keeps registration password configurable", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      registration_password: " custom-pass ",
    });

    expect(payload.registration_password).toBe("custom-pass");
  });

  it("drops stale HeroSMS secrets when the email signup branch is selected", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      signup_method: "email",
      hero_sms_api_key: "stale-key",
      hero_sms_max_price: "0.12",
      phone_manual_number: "+441111111111",
    });

    expect(payload.signup_method).toBe("email");
    expect(payload.hero_sms_api_key).toBe("");
    expect(payload.hero_sms_max_price).toBeNull();
    expect(payload.phone_manual_number).toBe("");
  });
});
