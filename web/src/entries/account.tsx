// <mfe-concierge-account> — the account page (profile, security, notifications) a host
// mounts on its own `/account`. Moved from the banking cabinet's profile and settings.
//
// On the platform origin it reads and changes everything itself. On a scope host it shows
// who is signed in (the session is the one read allowed cross-origin) and links every
// action on the session to the platform's /account (ORG-RESTRUCTURE-PLAN §3.9 F).
// Attributes: `data-section` (`profile` | `security` | `connections` | `notifications`; the
// element writes it back when the reader switches tabs), `data-product-scope` (the scope id
// of a product cabinet that fills its own section on the Notifications tab; absent, no such
// section), `data-origin` (dev and stand builds only).
// Events (bubbling, composed): `ev:section` (`{ section }`) when the reader switches tabs;
// `ev:product-section` (`{ scope, container }`) with an empty node to render that section
// into, and with `container: null` when the node is gone;
// `ev:navigate` (cancelable, `{ href }`) for a plain same-origin
// link click; `signout` when the reader signs out — on the platform after the platform
// session has ended, elsewhere for the host to end its own — after which the page goes to
// the platform's sign-out confirmation (shared/element/host-sign-out.ts).
import css from "virtual:mfe/css";

import { defineElement } from "../shared/element/define-element";
import { dispatchSection } from "../shared/element/events";
import { AccountView, productScopeOf, sectionOf } from "../views/account";

const SECTION_ATTR = "data-section";
const PRODUCT_SCOPE_ATTR = "data-product-scope";

defineElement({
  tag: "mfe-concierge-account",
  css,
  observed: [SECTION_ATTR, PRODUCT_SCOPE_ATTR],
  render(host) {
    return (
      <AccountView
        section={sectionOf(host.getAttribute(SECTION_ATTR))}
        productScope={productScopeOf(host.getAttribute(PRODUCT_SCOPE_ATTR))}
        onSection={(next) => {
          host.setAttribute(SECTION_ATTR, next);
          dispatchSection(host, next);
        }}
      />
    );
  },
});
