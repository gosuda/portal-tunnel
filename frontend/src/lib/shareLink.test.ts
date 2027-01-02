import { describe, expect, it } from "vitest";

import { classifyShareInput } from "../../../shared/tunnel/share-input";
import { formatToken } from "../../../shared/tunnel/shell";
import vectors from "../../../shared/tunnel/vectors.json";

describe("classifyShareInput", () => {
  it("matches shared shareInput and shellToken vectors", () => {
    for (const row of vectors.shareInput) {
      expect(classifyShareInput(row.input)).toEqual({
        kind: row.kind,
        target: row.target,
        path: row.path,
      });
    }
    for (const row of vectors.shellToken) {
      expect(formatToken(row.value, "unix")).toBe(row.unix);
      expect(formatToken(row.value, "windows")).toBe(row.windows);
    }
  });

  it("treats bare ports and host:port as port shares", () => {
    expect(classifyShareInput("3000")).toMatchObject({
      kind: "port",
      target: "3000",
    });
    expect(classifyShareInput("localhost:8080")).toMatchObject({
      kind: "port",
      target: "localhost:8080",
    });
  });

  it("preserves http(s) URL schemes, paths, and queries", () => {
    expect(classifyShareInput("http://localhost:3000/x")).toMatchObject({
      kind: "url",
      target: "http://localhost:3000/x",
    });
    expect(classifyShareInput("https://example.com")).toMatchObject({
      kind: "url",
      target: "https://example.com/",
    });
    expect(classifyShareInput("https://localhost:8443/app")).toMatchObject({
      kind: "url",
      target: "https://localhost:8443/app",
    });
  });

  it("treats relative paths and HTML entry files as file shares", () => {
    expect(classifyShareInput("index.html")).toMatchObject({
      kind: "file",
      path: "index.html",
    });
    expect(classifyShareInput("./dist")).toMatchObject({
      kind: "file",
      path: "./dist",
    });
  });

  it("resolves file:// URLs to filesystem paths", () => {
    expect(classifyShareInput("file:///Users/me/site/main.html")).toMatchObject({
      kind: "file",
      path: "/Users/me/site/main.html",
    });
    expect(
      classifyShareInput("file:///C:/Users/me/site/main.html")
    ).toMatchObject({
      kind: "file",
      path: "C:/Users/me/site/main.html",
    });
  });

  it("treats Windows, UNC, and absolute POSIX paths as file shares", () => {
    expect(classifyShareInput("C:\\Users\\me\\site\\main.html")).toMatchObject({
      kind: "file",
      path: "C:\\Users\\me\\site\\main.html",
    });
    expect(classifyShareInput("\\\\host\\share\\index.html")).toMatchObject({
      kind: "file",
      path: "\\\\host\\share\\index.html",
    });
    expect(classifyShareInput("/Users/me/site")).toMatchObject({
      kind: "file",
      path: "/Users/me/site",
    });
  });

  it("treats empty input as a port share", () => {
    expect(classifyShareInput("   ")).toMatchObject({ kind: "port", target: "" });
  });
});
