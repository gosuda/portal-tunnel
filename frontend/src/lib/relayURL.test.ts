import { describe, expect, it } from "vitest";

import vectors from "../../../shared/tunnel/vectors.json";
import { normalizeRelayURL, normalizeRelayURLList } from "../../../shared/tunnel/relay-url";

describe("normalizeRelayURL", () => {
  it("matches the shared relay vectors", () => {
    for (const row of vectors.relayURL) {
      if (row.valid) {
        expect(normalizeRelayURL(row.input), row.input).toBe(row.expected);
      } else {
        expect(() => normalizeRelayURL(row.input), row.input).toThrow();
      }
    }
  });

  it("canonicalizes and deduplicates comma-separated relay lists", () => {
    expect(
      normalizeRelayURLList(
        "https://relay.example.com/, relay.example.com/relay,https://other.example.com"
      )
    ).toBe("https://relay.example.com,https://other.example.com");
  });
});
