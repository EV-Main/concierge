import { API_VERSION, NAVIGATE_EVENT, SIGNOUT_EVENT } from '@evinvest/mfe';
import { navigateListener, RemoteElement, type NavigateHandler } from '@evinvest/mfe/react';
import type { ReactNode } from 'react';

import { ACCOUNT_SECTIONS, ACCOUNT_TAG, PRODUCT_SECTION_EVENT, SECTION_EVENT, type AccountSection } from '../index';
import { signOutListener, type SignOutHandler } from './sign-out-listener';

/** The host's own product section, shown first on the Notifications tab. */
export interface ProductSection {
  /** The host's scope id, e.g. `sa`; the element shows no section of its own for it. */
  scope: string;
  /**
   * The node to render the section into (`createPortal`), or null once it is
   * gone: the reader left the tab, or the element was removed.
   */
  onContainer: (container: HTMLElement | null) => void;
}

function containerOf(detail: unknown): HTMLElement | null {
  const container = (detail as { container?: unknown } | null)?.container;
  return container instanceof HTMLElement ? container : null;
}

export interface AccountPageProps {
  /** Bundle URL from the concierge registry (`conciergeEntry(entries, 'account')`). */
  scriptUrl: string;
  /** The tab shown; absent, the first. Give it from the host's URL so a link opens that tab. */
  section?: AccountSection;
  /** The reader switched tabs; write it back to the host's URL. */
  onSection?: (section: AccountSection) => void;
  /** Fill the host's own section on the Notifications tab; absent, the tab has no such section. */
  productSection?: ProductSection;
  onNavigate?: NavigateHandler;
  /** Sign out was picked; end the host's own session. Awaited when it returns a promise. */
  onSignOut?: SignOutHandler;
  /**
   * After `onSignOut`, also end the evinvest.ltd session by navigating to
   * concierge's confirm page (`platformSignOutHref`). Default true: the host's
   * sign-out alone leaves the platform session, which signs the next person at
   * this browser back in silently. Pass false only when the host ends the
   * platform session another way, and say why in a comment at the call site.
   */
  platformSignOut?: boolean;
  minApiVersion?: number;
  className?: string;
  fallback?: ReactNode;
}

/**
 * The concierge account page — profile, security, notifications — for the
 * host's `/account` route. The element reads and writes everything itself on
 * evinvest.ltd; the host only routes its links, keeps the tab and hears sign-out.
 */
export function AccountPage({
  scriptUrl,
  section,
  onSection,
  productSection,
  onNavigate,
  onSignOut,
  platformSignOut = true,
  minApiVersion = API_VERSION,
  className,
  fallback = null,
}: AccountPageProps) {
  return (
    <RemoteElement
      tag={ACCOUNT_TAG}
      scriptUrl={scriptUrl}
      minApiVersion={minApiVersion}
      {...(className === undefined ? {} : { className })}
      attributes={{ 'data-section': section, 'data-product-scope': productSection?.scope }}
      events={{
        [SECTION_EVENT]: event => {
          const next = ACCOUNT_SECTIONS.find(s => s === (event.detail as { section?: unknown } | null)?.section);
          if (next) onSection?.(next); // a detail from a bundle the host does not build: an unknown tab is dropped, as navigateListener drops a bad href
        },
        [PRODUCT_SECTION_EVENT]: event => productSection?.onContainer(containerOf(event.detail)),
        [NAVIGATE_EVENT]: navigateListener(onNavigate),
        [SIGNOUT_EVENT]: signOutListener(onSignOut, platformSignOut),
      }}
      fallback={fallback}
    />
  );
}
