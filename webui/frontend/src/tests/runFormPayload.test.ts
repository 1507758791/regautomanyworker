import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  buildExternalRtOnlyPayload,
  buildRunStartPayload,
  assertSelectedAccessTokenOnlyPreview,
  buildSelectedAccessTokenOnlyPayload,
  buildSelectedPayOnlyPayload,
  buildSelectedNoPhoneRtOnlyPayload,
  buildSelectedRtOnlyPayload,
  createDefaultRunForm,
  parseExternalRtEmails,
} from "../views/runFormPayload";

describe("run form payload", () => {
  it("does not disable protocol mode for phone signup in the run view", () => {
    const source = readFileSync(resolve(process.cwd(), "src/views/Run.vue"), "utf-8");
    const protocolRadio = source.match(/<input[^>]+value="protocol"[^>]*>/)?.[0] || "";

    expect(protocolRadio).not.toContain("disabled");
    expect(source).not.toContain("disabled: form.signup_method === 'phone'");
    expect(source).not.toContain(":disabled=\"form.signup_method === 'phone'\"");
  });

  it("labels paid inventory rows as paid instead of consumed", () => {
    const source = readFileSync(resolve(process.cwd(), "src/views/Run.vue"), "utf-8");

    expect(source).toContain("已支付");
    expect(source).not.toContain("已消耗");
  });

  it("defaults to register plus pay instead of pay-only", () => {
    const form = createDefaultRunForm();

    expect(form.pay_only).toBe(false);
    expect(form.register_only).toBe(false);
    expect(form.payment_method).toBe("both");
    expect(form.paypal_link_only).toBe(true);
    expect(form.paypal_open_link).toBe(true);
    expect(form.signup_method).toBe("email");
    expect(form.registration_password).toBe("zdl6630441..");
    expect(form.hero_sms_country_id).toBe(16);
    expect(form.hero_sms_country_label).toBe("United Kingdom");
    expect(form.usms8_num).toBe(2);
    expect(form.usms8_expiry).toBe(1);
    expect(form.usms8_prefix).toBe("1581");
    expect(form.manual_login_email).toBe("");
    expect(form.paypal_checkout_sms_text).toBe("");
    expect(form.paypal_checkout_card_pool_text).toBe("");
    expect(form.paypal_checkout_card_use_limit).toBe(1);
  });

  it("sends PayPal checkout SMS and card pool text with dual-backup starts", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      payment_method: "both",
      paypal: true,
      gopay: false,
      paypal_checkout_sms_text: " +19432874284----https://sms.example/code ",
      paypal_checkout_card_pool_text: " NUMBER : 4418382436842835\nCVV/CVC : 447 ",
      paypal_checkout_card_use_limit: "3",
    });

    expect(payload.paypal_link_only).toBe(true);
    expect(payload.paypal_checkout_sms_text).toBe("+19432874284----https://sms.example/code");
    expect(payload.paypal_checkout_card_pool_text).toBe("NUMBER : 4418382436842835\nCVV/CVC : 447");
    expect(payload.paypal_checkout_card_use_limit).toBe(3);
  });

  it("does not send PayPal checkout SMS and card pool text outside dual-backup starts", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      payment_method: "paypal",
      paypal: true,
      gopay: false,
      paypal_checkout_sms_text: "+19432874284----https://sms.example/code",
      paypal_checkout_card_pool_text: "NUMBER : 4418382436842835",
      paypal_checkout_card_use_limit: 5,
    });

    expect(payload.paypal_link_only).toBe(false);
    expect(payload).not.toHaveProperty("paypal_checkout_sms_text");
    expect(payload).not.toHaveProperty("paypal_checkout_card_pool_text");
    expect(payload).not.toHaveProperty("paypal_checkout_card_use_limit");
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

  it("does not send external RT textarea text with normal starts", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      external_rt_emails: "outside@icloud.com",
    });

    expect(payload).not.toHaveProperty("external_rt_emails");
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

  it("normalizes phone signup settings and preserves protocol mode", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      paypal: false,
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

    expect(payload.register_mode).toBe("protocol");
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

  it("forces dual backup to protocol email and drops phone OTP pool", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      payment_method: "both",
      paypal: true,
      gopay: false,
      pay_only: false,
      register_only: false,
      register_mode: "browser",
      signup_method: "phone",
      hero_sms_api_key: "hero-key",
      manual_phone_otp_text: "3522567485|http://sms.example/a",
    });

    expect(payload.paypal_link_only).toBe(true);
    expect(payload.paypal_open_link).toBe(true);
    expect(payload.register_mode).toBe("protocol");
    expect(payload.signup_method).toBe("email");
    expect(payload.hero_sms_api_key).toBe("");
    expect(payload.manual_phone_otp_text).toBe("");
  });

  it("keeps PayPal-only out of the dual-backup checkout-link flow", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      payment_method: "paypal",
      paypal: true,
      gopay: false,
      pay_only: false,
      register_only: false,
      register_mode: "browser",
      signup_method: "phone",
      hero_sms_api_key: "hero-key",
    });

    expect(payload.paypal_link_only).toBe(false);
    expect(payload.paypal_open_link).toBe(false);
    expect(payload.register_mode).toBe("browser");
    expect(payload.signup_method).toBe("phone");
    expect(payload.hero_sms_api_key).toBe("hero-key");
  });

  it("keeps usms8 settings for protocol email add-phone", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      paypal: false,
      register_mode: "protocol",
      signup_method: "email",
      usms8_num: "4",
      usms8_expiry: "2",
      usms8_prefix: "1581,1821",
    });

    expect(payload.usms8_num).toBe(4);
    expect(payload.usms8_expiry).toBe(2);
    expect(payload.usms8_prefix).toBe("1581,1821");
  });

  it("keeps manual phone OTP rows for protocol email add-phone", () => {
    const rows = "3522567485|http://sms.example/a\n3105988996|http://sms.example/b";
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      paypal: false,
      register_mode: "protocol",
      signup_method: "email",
      manual_phone_otp_text: `\n${rows}\n`,
    });

    expect(payload.manual_phone_otp_text).toBe(rows);
  });

  it("clears manual phone OTP rows for phone signup", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      signup_method: "phone",
      manual_phone_otp_text: "3522567485|http://sms.example/a",
    });

    expect(payload.manual_phone_otp_text).toBe("");
  });

  it("preserves star as usms8 random-prefix marker", () => {
    const payload = buildRunStartPayload({
      ...createDefaultRunForm(),
      register_mode: "protocol",
      signup_method: "email",
      usms8_prefix: "*",
    });

    expect(payload.usms8_prefix).toBe("*");
  });

  it("passes usms8 settings to selected rt-only payload", () => {
    const payload = buildSelectedRtOnlyPayload({
      ...createDefaultRunForm(),
      payment_method: "paypal",
      register_mode: "protocol",
      signup_method: "email",
      usms8_num: "1",
      usms8_expiry: "1",
      usms8_prefix: "1263",
    }, ["old@example.com"]);

    expect(payload.rt_only).toBe(true);
    expect(payload.target_emails).toEqual(["old@example.com"]);
    expect(payload.usms8_num).toBe(1);
    expect(payload.usms8_expiry).toBe(1);
    expect(payload.usms8_prefix).toBe("1263");
  });

  it("uses email-only selected rt-only in dual-backup mode", () => {
    const payload = buildSelectedRtOnlyPayload({
      ...createDefaultRunForm(),
      payment_method: "both",
      paypal: true,
      register_mode: "browser",
      signup_method: "email",
      manual_phone_otp_text: "3522567485|http://sms.example/a",
      usms8_num: "4",
      usms8_expiry: "2",
      usms8_prefix: "1581,1821",
    }, ["old@example.com"]);

    expect(payload).toMatchObject({
      mode: "single",
      payment_method: "both",
      rt_only: true,
      rt_email_only: true,
      register_mode: "protocol",
      signup_method: "email",
      target_emails: ["old@example.com"],
    });
    expect(payload).not.toHaveProperty("manual_phone_otp_text");
    expect(payload).not.toHaveProperty("usms8_num");
    expect(payload).not.toHaveProperty("usms8_expiry");
    expect(payload).not.toHaveProperty("usms8_prefix");
  });

  it("builds selected pay-only payload with checkout SMS and card pool text", () => {
    const payload = buildSelectedPayOnlyPayload({
      ...createDefaultRunForm(),
      payment_method: "both",
      paypal: true,
      paypal_link_only: true,
      paypal_open_link: true,
      paypal_checkout_sms_text: "+19432874284----https://sms.example/code",
      paypal_checkout_card_pool_text: "NUMBER : 4418382436842835\nEXPIRY : 06/2028\nCVV/CVC : 447",
      paypal_checkout_card_use_limit: 4,
    }, ["selected@example.com"]);

    expect(payload).toMatchObject({
      mode: "single",
      payment_method: "both",
      paypal: true,
      paypal_link_only: true,
      paypal_open_link: true,
      pay_only: true,
      register_only: false,
      register_mode: "protocol",
      target_emails: ["selected@example.com"],
      paypal_checkout_sms_text: "+19432874284----https://sms.example/code",
      paypal_checkout_card_pool_text: "NUMBER : 4418382436842835\nEXPIRY : 06/2028\nCVV/CVC : 447",
      paypal_checkout_card_use_limit: 4,
    });
  });

  it("builds selected no-phone rt-only payload without phone provider fields", () => {
    const payload = buildSelectedNoPhoneRtOnlyPayload({
      ...createDefaultRunForm(),
      register_mode: "protocol",
      signup_method: "email",
      manual_phone_otp_text: "3522567485|http://sms.example/a",
      usms8_num: "4",
      usms8_expiry: "2",
      usms8_prefix: "1581,1821",
    }, ["old@example.com"]);

    expect(payload).toMatchObject({
      mode: "single",
      rt_only: true,
      rt_email_only: true,
      target_emails: ["old@example.com"],
      register_mode: "protocol",
    });
    expect(payload).not.toHaveProperty("manual_phone_otp_text");
    expect(payload).not.toHaveProperty("usms8_num");
    expect(payload).not.toHaveProperty("usms8_expiry");
    expect(payload).not.toHaveProperty("usms8_prefix");
  });

  it("builds selected access-token-only payload without payment or RT flags", () => {
    const payload = buildSelectedAccessTokenOnlyPayload({
      ...createDefaultRunForm(),
      payment_method: "both",
      paypal: true,
      gopay: true,
      pay_only: true,
      register_only: true,
      rt_only: true,
    }, ["old@example.com"]);

    expect(payload).toMatchObject({
      mode: "single",
      payment_method: "both",
      paypal: false,
      gopay: false,
      pay_only: false,
      register_only: false,
      access_token_only: true,
      target_emails: ["old@example.com"],
    });
    expect(payload).not.toHaveProperty("rt_only");
    expect(payload).not.toHaveProperty("rt_email_only");
    expect(payload).not.toHaveProperty("manual_phone_otp_text");
    expect(payload).not.toHaveProperty("usms8_num");
  });

  it("rejects preview commands that are not isolated access-token-only starts", () => {
    expect(() => assertSelectedAccessTokenOnlyPreview([
      "python",
      "pipeline.py",
      "--paypal-link-only",
      "--paypal-open-link",
    ])).toThrow(/accessToken/);

    expect(() => assertSelectedAccessTokenOnlyPreview([
      "python",
      "pipeline.py",
      "--access-token-only",
      "--target-emails",
      "old@example.com",
      "--paypal",
    ])).toThrow(/--paypal/);

    expect(() => assertSelectedAccessTokenOnlyPreview([
      "python",
      "pipeline.py",
      "--access-token-only",
      "--target-emails",
      "old@example.com",
    ])).not.toThrow();
  });

  it("parses external RT emails as one email per line", () => {
    const parsed = parseExternalRtEmails(`
      First@iCloud.com

      second@icloud.com
      first@icloud.com
    `);

    expect(parsed.invalidLines).toEqual([]);
    expect(parsed.emails).toEqual(["first@icloud.com", "second@icloud.com"]);
  });

  it("rejects comma-separated external RT emails", () => {
    const parsed = parseExternalRtEmails("first@icloud.com,second@icloud.com");

    expect(parsed.emails).toEqual([]);
    expect(parsed.invalidLines).toEqual([
      { line: 1, text: "first@icloud.com,second@icloud.com" },
    ]);
  });

  it("rejects non-iCloud external RT emails", () => {
    const parsed = parseExternalRtEmails("person@outlook.com\nalias@me.com");

    expect(parsed.emails).toEqual(["alias@me.com"]);
    expect(parsed.invalidLines).toEqual([
      { line: 1, text: "person@outlook.com" },
    ]);
  });

  it("builds external rt-only payload without changing selected rt-only behavior", () => {
    const form = {
      ...createDefaultRunForm(),
      register_mode: "protocol" as const,
      signup_method: "email" as const,
      usms8_num: "3",
      usms8_expiry: "2",
      usms8_prefix: "1581",
    };

    const external = buildExternalRtOnlyPayload(form, "outside@icloud.com");
    const selected = buildSelectedRtOnlyPayload(form, ["inside@icloud.com"]);

    expect(external).toMatchObject({
      mode: "single",
      external_rt_only: true,
      external_rt_emails: "outside@icloud.com",
      external_rt_password: "zdl6630441..",
      rt_only: false,
    });
    expect(selected).toMatchObject({
      rt_only: true,
      target_emails: ["inside@icloud.com"],
    });
    expect(selected).not.toHaveProperty("external_rt_only");
  });

  it("can send external rt-only textarea text for backend line parsing", () => {
    const payload = buildExternalRtOnlyPayload(
      createDefaultRunForm(),
      "First@iCloud.com\nsecond@icloud.com",
    );

    expect(payload.external_rt_only).toBe(true);
    expect(payload.external_rt_emails).toBe("First@iCloud.com\nsecond@icloud.com");
  });

  it("passes manual phone OTP rows to external rt-only payload", () => {
    const payload = buildExternalRtOnlyPayload({
      ...createDefaultRunForm(),
      register_mode: "protocol",
      signup_method: "email",
      manual_phone_otp_text: "3522567485|http://sms.example/a",
    }, "outside@icloud.com");

    expect(payload.manual_phone_otp_text).toBe("3522567485|http://sms.example/a");
  });
});
