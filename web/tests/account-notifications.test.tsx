// <mfe-concierge-account> on the Notifications tab, through what a host and a reader see:
// its attributes, its events and the controls by role and name.
import { act } from "react";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { invest, plane, serviceArb, type Plane } from "./fixtures/plane";

const TAG = "mfe-concierge-account";

let identity: Plane;
let element: HTMLElement | null = null;

beforeAll(async () => {
  await import("../src/entries/account");
});

beforeEach(() => {
  identity = plane();
  document.cookie = "ev_csrf=token";
  vi.stubGlobal("fetch", (input: string, init?: RequestInit) => identity.fetch(input, init));
});

afterEach(() => {
  act(() => element?.remove());
  element = null;
  vi.unstubAllGlobals();
});

function mount(attributes: Record<string, string> = {}, before?: (host: HTMLElement) => void): void {
  const host = document.createElement(TAG);
  host.setAttribute("data-section", "notifications");
  for (const [name, value] of Object.entries(attributes)) host.setAttribute(name, value);
  before?.(host);
  element = host;
  act(() => {
    document.body.appendChild(host);
  });
}

/** Lets the element's requests answer and React commit, until `check` passes. */
async function until<T>(check: () => T): Promise<T> {
  return vi.waitFor(async () => {
    await act(async () => {
      await Promise.resolve();
    });
    return check();
  });
}

function found<T extends Element>(selector: string): T {
  const node = element?.querySelector<T>(selector);
  if (!node) throw new Error(`nothing matches ${selector}`);
  return node;
}

const control = (name: string) => found<HTMLButtonElement>(`button[aria-label="${name}"]`);
const switchState = (name: string) => {
  const node = found<HTMLButtonElement>(`[role="switch"][aria-label="${name}"]`);
  return { checked: node.getAttribute("aria-checked") === "true", disabled: node.disabled };
};
const headings = () => [...(element?.querySelectorAll("h2") ?? [])].map((h) => h.textContent);
const links = () => [...(element?.querySelectorAll("a") ?? [])].map((a) => [a.textContent, a.getAttribute("href")]);
const press = (name: string) => act(() => control(name).click());
const shown = () => until(() => control("Service-Arb: In the app"));

describe("product sections", () => {
  it("shows the platform and one section per product of the reader", async () => {
    mount();

    await shown();

    expect(headings()).toEqual(["Platform", "Service-Arb", "EV Invest"]);
  });

  it("says so, and shows no product section, to a member of nothing", async () => {
    identity = plane([]);

    mount();
    await until(() => expect(element?.textContent).toContain("You have not joined a product yet."));

    expect(headings()).toEqual(["Platform"]);
  });

  it("says nothing about products to a non-member whose host fills the section", async () => {
    identity = plane([]);
    let section: HTMLElement | null = null;

    mount({ "data-product-scope": "sa" }, (host) => host.addEventListener("ev:product-section", (event) => (section = (event as CustomEvent<{ container: HTMLElement | null }>).detail.container)));
    // The skeleton goes once the products have answered: only then is silence a verdict.
    await until(() => {
      expect(section).not.toBeNull();
      control("Email notifications");
      expect(element?.querySelector('[role="status"]')).toBeNull();
    });

    expect(element?.textContent).not.toContain("You have not joined a product yet.");
    expect(headings()).toEqual(["Platform"]);
  });

  it("locks a required topic on, with its reason", async () => {
    mount();
    await shown();

    const follow = control("Following: SA terms");

    expect(follow.disabled).toBe(true);
    expect(follow.getAttribute("aria-pressed")).toBe("true");
    expect(switchState("Email copy for SA terms")).toEqual({ checked: true, disabled: true });
    expect(element?.textContent).toContain("Required: Members must be told");
  });
});

describe("the account-wide email switch", () => {
  it("shows every product's email as off by the account and locked, and gives it back", async () => {
    mount();
    await shown();
    await until(() => control("Email notifications"));

    await press("Email notifications");
    await until(() => expect(switchState("Service-Arb: Email")).toEqual({ checked: false, disabled: true }));
    expect(switchState("EV Invest: Email")).toEqual({ checked: false, disabled: true });
    expect(element?.textContent).toContain("Off for your whole account.");

    await press("Email notifications");
    await until(() => expect(switchState("Service-Arb: Email")).toEqual({ checked: true, disabled: false }));
  });
});

describe("a change of a product's setting", () => {
  it("shows at once, before the plane answers, and stays when it agrees", async () => {
    let answer = () => {};
    identity.hold = new Promise((resolve) => {
      answer = resolve;
    });
    mount();
    await shown();

    await press("Service-Arb: Telegram");

    expect(switchState("Service-Arb: Telegram").checked).toBe(true);
    expect(identity.writes).toEqual([["/notifications/products/channel", { scope: "sa", channel: "telegram", enabled: true }]]);
    await act(async () => {
      answer();
      await identity.hold;
    });
    await until(() => expect(switchState("Service-Arb: Telegram").checked).toBe(true));
    expect(element?.querySelector('[role="alert"]')).toBeNull();
  });

  it("is rolled back with a message when the plane refuses it", async () => {
    mount();
    await shown();
    identity.refuse = { status: 500, error: "internal" };

    await press("Follow: SA alerts");

    await until(() => expect(found('[role="alert"]').textContent).toBe("That change was not saved. Try again."));
    expect(control("Follow: SA alerts").getAttribute("aria-pressed")).toBe("false");
  });

  it("takes the section away when the refusal says the membership is gone", async () => {
    mount();
    await shown();
    identity.products = [invest()];
    identity.refuse = { status: 400, error: "unknown_scope" };

    await press("Service-Arb: Telegram");

    await until(() => expect(headings()).toEqual(["Platform", "EV Invest"]));
  });
});

describe("a product's own settings link", () => {
  it("leads to the URL the plane built, and a product with none has no link", async () => {
    mount();

    await shown();

    expect(links()).toEqual([["More settings in Service-Arb", "https://sa.evinvest.test/cabinet/settings/notifications"]]);
  });

  it("is left to the host for the product whose section the host fills", async () => {
    mount({ "data-product-scope": "sa" });

    await until(() => control("EV Invest: In the app"));

    expect(links()).toEqual([]);
  });
});

describe("the host's own section", () => {
  type Detail = { scope: string; container: HTMLElement | null };

  function listen(): { details: Detail[]; prepare: (host: HTMLElement) => void } {
    const details: Detail[] = [];
    return { details, prepare: (host) => host.addEventListener("ev:product-section", (event) => details.push((event as CustomEvent<Detail>).detail)) };
  }

  it("is handed an empty node shown first, in place of the generated section", async () => {
    const { details, prepare } = listen();

    mount({ "data-product-scope": "sa" }, prepare);
    await until(() => control("EV Invest: In the app"));

    const [first] = details;
    expect(details).toHaveLength(1);
    expect(first?.scope).toBe("sa");
    expect(first?.container?.childNodes).toHaveLength(0);
    expect(first?.container?.parentElement?.firstElementChild).toBe(first?.container);
    expect(headings()).toEqual(["Platform", "EV Invest"]);
  });

  it("is taken back with null when the reader leaves the tab", async () => {
    const { details, prepare } = listen();
    mount({ "data-product-scope": "sa" }, prepare);
    await until(() => control("EV Invest: In the app"));

    act(() => element?.setAttribute("data-section", "profile"));

    expect(details.map((d) => d.container === null)).toEqual([false, true]);
  });

  it("is absent for a host that names no scope", async () => {
    const { details, prepare } = listen();

    mount({}, prepare);
    await shown();

    expect(details).toEqual([]);
    expect(headings()).toEqual(["Platform", "Service-Arb", "EV Invest"]);
  });

  it.each(["", "SA", "sa/../x", "<b>"])("is absent for the scope %j, which is no scope id", async (scope) => {
    const { details, prepare } = listen();

    mount({ "data-product-scope": scope }, prepare);
    await shown();

    expect(details).toEqual([]);
  });

  it("is shown first on a scope's host too, above the link to the platform", async () => {
    const { details, prepare } = listen();

    mount({ "data-product-scope": "sa", "data-origin": "https://evinvest.test" }, prepare);
    await until(() => found('a[href="https://evinvest.test/account?section=notifications"]'));

    expect(details[0]?.container?.parentElement?.firstElementChild).toBe(details[0]?.container);
    expect(element?.querySelector('[role="switch"]')).toBeNull();
  });
});

describe("the account tab bar", () => {
  const NAMES = ["Profile", "Security", "Connections", "Notifications"];
  const tabs = () => [...(element?.querySelectorAll<HTMLElement>('[role="tab"]') ?? [])];
  const tab = (name: string) => {
    const node = tabs().find((one) => one.textContent === name);
    if (!node) throw new Error(`no tab named ${name}`);
    return node;
  };
  const selected = () => tabs().filter((one) => one.getAttribute("aria-selected") === "true").map((one) => one.textContent);
  const tabIndexes = () => tabs().map((one) => [one.textContent, one.getAttribute("tabindex")]);
  const onlyInTabOrder = (name: string) => NAMES.map((one) => [one, one === name ? "0" : "-1"]);

  it.each([
    ["ArrowRight", "Security", "Connections"],
    ["ArrowLeft", "Connections", "Security"],
    ["ArrowRight", "Notifications", "Profile"],
    ["ArrowLeft", "Profile", "Notifications"],
    ["Home", "Connections", "Profile"],
    ["End", "Security", "Notifications"],
  ])("moves the focus on %s from %s to %s and selects nothing", async (key, from, to) => {
    mount();
    await shown();
    act(() => tab(from).focus());

    act(() => {
      tab(from).dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
    });

    expect(document.activeElement).toBe(tab(to));
    expect(selected()).toEqual(["Notifications"]);
    expect(tabIndexes()).toEqual(onlyInTabOrder("Notifications"));
  });

  it.each(NAMES)("puts only the active tab, %s, in the Tab order", async (name) => {
    mount();
    await shown();

    act(() => element?.setAttribute("data-section", name.toLowerCase()));

    expect(tabIndexes()).toEqual(onlyInTabOrder(name));
  });
});

describe("the card that leads to the platform from a scope's host", () => {
  const LINK = 'a[href="https://evinvest.test/account?section=notifications"]';
  const panel = () => found('[role="tabpanel"]:not([hidden])').textContent;

  it("is about the platform's notifications under a host's own section", async () => {
    mount({ "data-origin": "https://evinvest.test", "data-product-scope": "sa" });

    await until(() => found(LINK));

    expect(panel()).toBe(
      "Platform notificationsThe switches for your whole account and the notifications of the platform itself are managed on evinvest.ltd.Open on evinvest.ltd",
    );
  });

  it("speaks for all notifications when the host fills no section", async () => {
    mount({ "data-origin": "https://evinvest.test" });

    await until(() => found(LINK));

    expect(panel()).toBe("NotificationsThese settings are managed on evinvest.ltd, where your account lives.Open on evinvest.ltd");
  });
});
