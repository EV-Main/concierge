import { useLayoutEffect, useRef } from "react";

import { useElement } from "../../../shared/element/element-context";
import { dispatchProductSection } from "../../../shared/element/events";

/**
 * The section the host fills with its own content: an empty node handed over by
 * `ev:product-section`, and taken back with `container: null` when the tab closes. The
 * element never renders into it. `data-ev-host-section` also keeps the element's utilities
 * off the host's markup (scripts/scope-css.mjs).
 */
export function HostProductSection({ scope }: { scope: string }) {
  const { host } = useElement();
  const node = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    dispatchProductSection(host, { scope, container: node.current });
    return () => dispatchProductSection(host, { scope, container: null });
  }, [host, scope]);

  return <div ref={node} data-ev-host-section={scope} className="w-full min-w-0 empty:hidden" />;
}
