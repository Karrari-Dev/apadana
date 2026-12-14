import { describe, expect, it } from "vitest";
import {
  brandFieldIssues,
  hasBrandIssues,
  hasPlainTextIssue,
  isValidAppUrl,
  isValidChannelUrl,
  isValidSupportContact,
} from "@/lib/sub-brand-validate";

describe("hasPlainTextIssue", () => {
  it("allows ordinary names and welcome text", () => {
    expect(hasPlainTextIssue("Apadana")).toBe(false);
    expect(hasPlainTextIssue("Hello\ncustomer", true)).toBe(false);
  });

  it("rejects markup and control characters", () => {
    expect(hasPlainTextIssue("Hi <b>there</b>")).toBe(true);
    expect(hasPlainTextIssue("A & B")).toBe(true);
    expect(hasPlainTextIssue("one\ntwo")).toBe(true);
  });
});

describe("isValidSupportContact", () => {
  it("allows empty, @username, and t.me links", () => {
    expect(isValidSupportContact("")).toBe(true);
    expect(isValidSupportContact("@shop_support")).toBe(true);
    expect(isValidSupportContact("https://t.me/shop_support")).toBe(true);
  });

  it("rejects other hosts", () => {
    expect(isValidSupportContact("https://evil.test/x")).toBe(false);
  });
});

describe("isValidChannelUrl", () => {
  it("allows empty and t.me links, not a bare username", () => {
    expect(isValidChannelUrl("")).toBe(true);
    expect(isValidChannelUrl("https://t.me/shop_channel")).toBe(true);
    expect(isValidChannelUrl("t.me/shop_channel")).toBe(true);
    expect(isValidChannelUrl("@shop_channel")).toBe(false);
    expect(isValidChannelUrl("shop_channel")).toBe(false);
  });
});

describe("isValidAppUrl", () => {
  it("allows empty or https store links", () => {
    expect(isValidAppUrl("")).toBe(true);
    expect(isValidAppUrl("https://play.google.com/store/apps/details?id=x")).toBe(true);
    expect(isValidAppUrl("http://example.test/app")).toBe(false);
  });
});

describe("brandFieldIssues", () => {
  it("returns no issues for a valid row", () => {
    const issues = brandFieldIssues({
      name: "Shop",
      welcome_text: "Welcome",
      support_contact: "@shop_support",
      channel_url: "https://t.me/shop_news",
    });
    expect(hasBrandIssues(issues)).toBe(false);
  });

  it("flags each invalid field", () => {
    const issues = brandFieldIssues({
      name: "Hi <x>",
      welcome_text: "ok",
      support_contact: "https://evil.test",
      channel_url: "@news",
    });
    expect(issues.name).toBe(true);
    expect(issues.welcome).toBeUndefined();
    expect(issues.support).toBe(true);
    expect(issues.channel).toBe(true);
  });
});
