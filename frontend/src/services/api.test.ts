// Unit tests for the URL query helper and the time formatter.
import { describe, expect, it } from "vitest";
import { qs } from "./api";
import { fmt } from "../components/ui";

describe("qs", () => {
  it("drops empty values and encodes", () => expect(qs({ a: "x y", b: "", c: null, d: 0 })).toBe("?a=x+y&d=0"));
  it("returns empty string for no params", () => expect(qs({})).toBe(""));
});
describe("fmt", () => {
  it("renders UTC and handles missing", () => { expect(fmt("2026-12-09T10:15:21Z")).toBe("2026-12-09 10:15:21 UTC"); expect(fmt(null)).toBe("—"); });
});
