import { defineConfig, type Plugin } from "vitest/config";

// The element entries import two modules that scripts/build.mjs makes up per bundle.
// Tests render English and need no stylesheet, so both are empty here.
function virtualModules(): Plugin {
  const modules: Record<string, string> = {
    "virtual:mfe/css": 'export default "";',
    "virtual:mfe/messages": "export default {};",
  };
  return {
    name: "mfe-virtual-stubs",
    resolveId: (id) => (id in modules ? `\0${id}` : undefined),
    load: (id) => modules[id.slice(1)],
  };
}

const ORIGIN = "http://localhost:3000";

export default defineConfig({
  plugins: [virtualModules()],
  esbuild: { jsx: "automatic" },
  define: {
    __EV_BUILD__: JSON.stringify({ publicOrigin: ORIGIN, allowOriginOverride: true, turnstileSiteKey: null, saPanelUrl: null }),
  },
  test: {
    include: ["tests/**/*.test.tsx"],
    environment: "jsdom",
    // The platform page: the elements act on a session only when the page's origin is the plane's.
    environmentOptions: { jsdom: { url: `${ORIGIN}/account` } },
    setupFiles: ["./tests/setup.ts"],
  },
});
