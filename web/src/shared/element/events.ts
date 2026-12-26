// The element events beyond @evinvest/mfe's three. `ev:close` is a dialog's "dismissed by
// the user", as @evinvest/concierge's CLOSE_EVENT spells it on the host side; `ev:reauthenticated`
// is its REAUTHENTICATED_EVENT, `ev:stepup-proof` its STEPUP_PROOF_EVENT and `ev:section` its
// SECTION_EVENT and `ev:product-section` its PRODUCT_SECTION_EVENT. All bubble and are
// composed, like the events of @evinvest/mfe.

import type { AccountSection } from "../config/origin";

export const CLOSE_EVENT = "ev:close";

/** Fired only after the plane has answered the proof, so `ev_access` already carries the new `auth_time`. */
export const REAUTHENTICATED_EVENT = "ev:reauthenticated";

/** The proof for the host's backend, opaque to the host; `expiresAt` in unix seconds. */
export const STEPUP_PROOF_EVENT = "ev:stepup-proof";

/** The reader switched the account page's tab; the host keeps it in its URL. */
export const SECTION_EVENT = "ev:section";

/** The place for the host's own product section on the Notifications tab opened or closed. */
export const PRODUCT_SECTION_EVENT = "ev:product-section";

/**
 * Between this plane's own elements on one page, never for the host: dispatched on
 * `document` once the account's second factors changed, so another element showing them re-reads.
 */
export const SECOND_FACTORS_CHANGED = "concierge:second-factors-changed";

export interface ProductSectionDetail {
  /** The scope the host named in `data-product-scope`. */
  scope: string;
  /** An empty node of the element for the host to render into; null once it is gone. */
  container: HTMLElement | null;
}

export interface StepupProofDetail {
  proof: string;
  expiresAt: number;
}

function dispatch<T>(source: EventTarget, type: string, detail: T): void {
  source.dispatchEvent(new CustomEvent<T>(type, { bubbles: true, composed: true, detail }));
}

export function dispatchClose(source: EventTarget): void {
  dispatch(source, CLOSE_EVENT, null);
}

export function dispatchReauthenticated(source: EventTarget): void {
  dispatch(source, REAUTHENTICATED_EVENT, null);
}

export function dispatchSection(source: EventTarget, section: AccountSection): void {
  dispatch(source, SECTION_EVENT, { section });
}

export function dispatchProductSection(source: EventTarget, detail: ProductSectionDetail): void {
  dispatch(source, PRODUCT_SECTION_EVENT, detail);
}

export function dispatchStepupProof(source: EventTarget, detail: StepupProofDetail): void {
  dispatch(source, STEPUP_PROOF_EVENT, detail);
}
