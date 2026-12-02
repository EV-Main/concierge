import { useT } from "@evinvest/i18n/react";
import { Skeleton } from "@evinvest/uikit";
import { useEffect, useState } from "react";

import { useElement } from "../../../shared/element/element-context";
import { readMethods, type SignInMethods } from "../api/methods-api";
import { GithubConnection } from "./github-connection";

/** The provider accounts platform apps act through. Platform pages only. */
export function ConnectionRows() {
  const t = useT();
  const { api } = useElement();
  const [methods, setMethods] = useState<SignInMethods | null | undefined>(undefined);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let live = true;
    void readMethods(api).then((answer) => {
      if (live) setMethods(answer.ok ? answer.body : null);
    });
    return () => {
      live = false;
    };
  }, [api, revision]);

  if (methods === undefined) return <Skeleton className="my-3 h-10 w-full" />;
  if (methods === null) return <p className="m-0 py-3 text-xs text-ink-soft">{t("account.unavailable", "This could not be loaded. Try again in a moment.")}</p>;
  return <GithubConnection methods={methods} onChanged={() => setRevision((r) => r + 1)} />;
}
