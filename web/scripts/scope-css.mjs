// Turns one Tailwind build into the stylesheet an element inserts into a host page.
//
// The element renders in the host's LIGHT DOM, under the host's preflight. The contract
// (@evinvest/mfe) puts remote styles in the `reamfe` layer, below every layer of the host,
// so the host always wins on its own elements. Taken alone that also lets the host's
// preflight (`* { padding: 0 }`, `button { font: inherit }`, in `base`) beat every utility
// of ours on OUR elements — the account chip answered that with a hand-placed `!` on each
// such class. These bundles carry whole forms, so the rule is applied mechanically:
//
//   - utilities are compiled `important` and nested under `:where(<tag>)`: an important
//     declaration in the lowest layer beats every normal one above it, and the nesting
//     keeps it off the host's own elements, which also use `.p-4`;
//   - inside the element, a node marked `[data-ev-host-section]` holds the host's own
//     content (the account page's product section), and utilities skip what is in it: an
//     important `.p-4` would otherwise beat the host's `md:p-6` there;
//   - everything else Tailwind emits (theme variables, the kit's tokens and keyframes)
//     stays normal inside `reamfe`, so the host's own copy wins as before;
//   - a small reset of the element's own nodes opens the layer, so the layout holds on a host
//     without a preflight (content-box sizing and the browser's list padding push the
//     switches over the card's edge). It is normal and has no specificity: any rule of the
//     host or of the kit wins over it;
//   - `@property` registrations are hoisted to the top level, where they are valid.
//
// Utilities arrive in the marker layer `evmfe-scope` (see styles/mfe.css); a build without
// it is a broken template and throws.

const MARKER = "evmfe-scope";
const HOST_CONTENT = "[data-ev-host-section]";

/** Top-level statements of `css`: `{ prelude, body }` for blocks, `{ text }` for the rest. */
function topLevel(css) {
  const items = [];
  let start = 0;
  let depth = 0;
  let open = -1;
  for (let i = 0; i < css.length; i++) {
    const c = css[i];
    if (c === '"' || c === "'") {
      const end = css.indexOf(c, i + 1);
      i = end === -1 ? css.length : end;
    } else if (c === "/" && css[i + 1] === "*") {
      const end = css.indexOf("*/", i + 2);
      i = end === -1 ? css.length : end + 1;
    } else if (c === "{") {
      if (depth === 0) open = i;
      depth++;
    } else if (c === "}") {
      depth--;
      if (depth === 0) {
        items.push({ prelude: css.slice(start, open).trim(), body: css.slice(open + 1, i) });
        start = i + 1;
      }
    } else if (c === ";" && depth === 0) {
      items.push({ text: css.slice(start, i + 1).trim() });
      start = i + 1;
    }
  }
  if (depth !== 0) throw new Error("scope-css: unbalanced braces in the Tailwind output");
  const tail = css.slice(start).trim();
  if (tail) items.push({ text: tail });
  return items;
}

/** A selector list: in one, `&` would tie only the first selector. Commas inside `:is()` are fine. */
function isList(selector) {
  let bare = selector.replace(/\\./g, "");
  while (/\([^()]*\)/.test(bare)) bare = bare.replace(/\([^()]*\)/g, "");
  return bare.includes(",");
}

/** Each utility tied to the element that carries its class, so the scope can test that element. */
function compounded(utilities) {
  return topLevel(utilities)
    .map((item) => {
      if (item.prelude?.startsWith("@")) return `${item.prelude}{${compounded(item.body)}}`;
      // A type selector stays in front (`a.x`): `&` may follow it, not precede it.
      const [, type, rest] = /^([a-z][a-z0-9]*)?([.:].*)$/s.exec(item.prelude ?? "") ?? [];
      if (!rest || isList(rest)) throw new Error(`scope-css: expected a class rule among the utilities, got ${item.text ?? item.prelude}`);
      return `${type ?? ""}&${rest}{${item.body}}`;
    })
    .join("\n");
}

/** The part of Tailwind's preflight the kit's components are laid out against, for `nodes` only. */
const reset = (nodes) => `:where(${nodes}){box-sizing:border-box;margin:0;padding:0;border:0 solid}
:where(${nodes})::before,:where(${nodes})::after{box-sizing:border-box}
:where(${nodes}):where(ul,ol){list-style:none}
:where(${nodes}):where(h1,h2,h3,h4){font-size:inherit;font-weight:inherit}
:where(${nodes}):where(a){color:inherit;text-decoration:inherit}
:where(${nodes}):where(button,input,select,textarea){font:inherit;letter-spacing:inherit;color:inherit;border-radius:0;background-color:transparent}
:where(${nodes}):where(img,svg){display:block;vertical-align:middle}`;

/**
 * @param {string} css   Tailwind output for one element.
 * @param {string} tag   The element's tag; utilities apply inside it only.
 * @param {string} layer The host-contract layer (`REMOTE_LAYER` of @evinvest/mfe).
 * @param {{ hostContent: boolean }} options The element holds a `[data-ev-host-section]`; without
 *   one the plain, shorter selectors do.
 */
export function scopeCss(css, tag, layer, { hostContent }) {
  const hoisted = [];
  const rest = [];
  let utilities = null;
  for (const item of topLevel(css)) {
    if ("text" in item) {
      rest.push(item.text);
    } else if (item.prelude === `@layer ${MARKER}`) {
      utilities = item.body;
    } else if (item.prelude.startsWith("@property")) {
      hoisted.push(`${item.prelude}{${item.body}}`);
    } else {
      rest.push(`${item.prelude}{${item.body}}`);
    }
  }
  if (utilities === null) throw new Error(`scope-css: no @layer ${MARKER} block — styles/mfe.css lost its utilities import`);
  const nodes = hostContent ? `${tag} *:not(${HOST_CONTENT} *)` : `${tag} *`;
  const [scope, rules] = hostContent ? [nodes, compounded(utilities)] : [tag, utilities];
  return `${hoisted.join("\n")}\n@layer ${layer}{\n${reset(nodes)}\n${rest.join("\n")}\n:where(${scope}){\n${rules}\n}\n}\n`;
}
