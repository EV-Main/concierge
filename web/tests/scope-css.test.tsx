// scripts/scope-css.mjs, which turns a Tailwind build into the sheet an element inserts.
import { describe, expect, it } from "vitest";

import { scopeCss } from "../scripts/scope-css.mjs";

const TAG = "mfe-concierge-account";
const TAILWIND = "@layer theme{:root{--spacing:4px}}\n@layer evmfe-scope{.p-4{padding:16px !important}}";

/** What the sheet says inside `@layer reamfe`. */
function layer(hostContent: boolean): string {
  const [, inside] = scopeCss(TAILWIND, TAG, "reamfe", { hostContent }).split("@layer reamfe{\n");
  if (inside === undefined) throw new Error("the sheet has no reamfe layer");
  return inside;
}

/** The nodes each reset rule selects: the argument of its leading `:where(…)`, before anything else in the layer. */
function resetScopes(sheet: string): string[] {
  const reset = sheet.slice(0, sheet.indexOf("@layer theme"));
  return reset
    .trim()
    .split("\n")
    .flatMap((rule) => rule.slice(0, rule.indexOf("{")).split(/,(?=:where)/))
    .map((selector) => selector.replace(/(?:::(?:before|after))$/, "").replace(/:where\((?:ul,ol|h1,h2,h3,h4|a|button,input,select,textarea|img,svg)\)$/, ""));
}

describe("the reset of an element's own nodes", () => {
  it("opens the reamfe layer, ahead of everything Tailwind emitted", () => {
    const sheet = layer(false);

    expect(sheet.startsWith(`:where(${TAG} *){box-sizing:border-box;margin:0;padding:0;`)).toBe(true);
    expect(sheet.indexOf("@layer theme")).toBeGreaterThan(sheet.indexOf(":where(img,svg)"));
  });

  it("skips what the host renders into its section, in every rule", () => {
    const scopes = resetScopes(layer(true));

    expect(scopes).toHaveLength(8);
    expect(new Set(scopes)).toEqual(new Set([`:where(${TAG} *:not([data-ev-host-section] *))`]));
  });

  it("covers every node under the tag of an element that holds no host content", () => {
    const sheet = layer(false);
    const scopes = resetScopes(sheet);

    expect(scopes).toHaveLength(8);
    expect(new Set(scopes)).toEqual(new Set([`:where(${TAG} *)`]));
    expect(sheet).not.toContain("data-ev-host-section");
  });
});
