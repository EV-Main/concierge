// The account page's tabs. The element shows the one in its `data-section` and announces a
// switch, so a host can keep the tab in its URL and a link can open a given one.

export const ACCOUNT_SECTIONS = ['profile', 'security', 'connections', 'notifications'] as const;

export type AccountSection = (typeof ACCOUNT_SECTIONS)[number];

/** The reader switched tabs. Bubbles, `composed`; the detail is `{ section }`. */
export const SECTION_EVENT = 'ev:section';

/**
 * The place for the host's own product section on the Notifications tab opened or closed.
 * Bubbles, `composed`; the detail is {@link ProductSectionDetail}. Fired only for a host
 * that names its scope in `data-product-scope`.
 */
export const PRODUCT_SECTION_EVENT = 'ev:product-section';

export interface ProductSectionDetail {
  /** The scope the host named. */
  scope: string;
  /** An empty node inside the element for the host to render into; null once it is gone. */
  container: HTMLElement | null;
}
