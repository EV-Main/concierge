import { useEffect, useRef } from "react";

// Cloudflare Turnstile, explicitly rendered. The plane checks the token on its own side and
// refuses a credential request without one, so a widget that fails to load leaves the form
// disabled rather than sending it bare. The site key must list every scope host the dialog
// is mounted on, or the widget errors there.

interface TurnstileApi {
  render(el: HTMLElement, options: Record<string, unknown>): string;
  reset(id: string): void;
  remove(id: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

const SCRIPT = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
let loading: Promise<TurnstileApi> | null = null;

type Policy = { createScriptURL(url: string): unknown };
const POLICY = Symbol.for("concierge.turnstile.policy");

// A host enforcing Trusted Types takes no string as `script.src`: this policy hands out Turnstile's one URL. One per
// page, though every element bundle carries this module: a second `createPolicy` of the name would throw.
const shared = globalThis as { trustedTypes?: { createPolicy(name: string, rules: { createScriptURL(url: string): string }): Policy }; [POLICY]?: Policy };
shared[POLICY] ??= shared.trustedTypes?.createPolicy("concierge-turnstile", {
  createScriptURL: (url) => {
    if (url !== SCRIPT) throw new TypeError(`concierge-turnstile: ${url} is not Turnstile's script`);
    return url;
  },
});

function loadTurnstile(): Promise<TurnstileApi> {
  loading ??= new Promise((resolve, reject) => {
    if (window.turnstile) return resolve(window.turnstile);
    const script = document.createElement("script");
    script.src = (shared[POLICY]?.createScriptURL(SCRIPT) as string | undefined) ?? SCRIPT;
    script.async = true;
    script.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new Error("turnstile did not load")));
    script.onerror = () => {
      loading = null;
      reject(new Error("turnstile did not load"));
    };
    document.head.appendChild(script);
  });
  return loading;
}

/** `onToken(null)` means there is none to send — expired, failed, or not yet solved. */
export function Turnstile({ sitekey, onToken, generation, onUnavailable }: { sitekey: string | null; onToken: (token: string | null) => void; generation: number; onUnavailable: () => void }) {
  const host = useRef<HTMLDivElement>(null);
  const widget = useRef<string | null>(null);
  const callbacks = useRef({ onToken, onUnavailable });
  useEffect(() => {
    callbacks.current = { onToken, onUnavailable };
  });

  useEffect(() => {
    let cancelled = false;
    let api: TurnstileApi | null = null;
    if (!sitekey) {
      callbacks.current.onUnavailable();
      return;
    }
    loadTurnstile().then(
      (loaded) => {
        if (cancelled || !host.current) return;
        api = loaded;
        widget.current = loaded.render(host.current, {
          sitekey,
          callback: (token: string) => callbacks.current.onToken(token),
          "expired-callback": () => callbacks.current.onToken(null),
          "error-callback": () => callbacks.current.onToken(null),
          theme: "dark",
          size: "flexible",
          appearance: "always",
        });
      },
      () => {
        if (!cancelled) callbacks.current.onUnavailable();
      },
    );
    return () => {
      cancelled = true;
      if (api && widget.current) api.remove(widget.current);
      widget.current = null;
    };
  }, [sitekey]);

  useEffect(() => {
    if (generation === 0 || !widget.current) return;
    callbacks.current.onToken(null);
    window.turnstile?.reset(widget.current);
  }, [generation]);

  return <div ref={host} className="mx-0.5 mt-3 min-h-16.25 [&_iframe]:block" />;
}
