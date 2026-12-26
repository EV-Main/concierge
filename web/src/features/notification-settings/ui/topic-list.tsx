import { useT } from "@evinvest/i18n/react";
import { ListRow, ListRows, Switch, Toggle } from "@evinvest/uikit";
import { useId } from "react";

import type { TopicSubscription } from "../api/topic";

export interface TopicListProps {
  topics: readonly TopicSubscription[];
  /** Email reaches the reader at all; off, the copy of an ordinary topic is off and locked. */
  emailLive: boolean;
  disabled?: boolean;
  onChange: (topic: string, subscribed: boolean, emailEnabled: boolean) => void;
}

/** Follow and email copy per topic. A required topic is delivered whatever the switches say, so it is shown on. */
export function TopicList({ topics, ...rest }: TopicListProps) {
  return (
    <ListRows>
      {topics.map((topic) => (
        <TopicRow key={topic.topic} topic={topic} {...rest} />
      ))}
    </ListRows>
  );
}

function TopicRow({ topic, emailLive, disabled = false, onChange }: { topic: TopicSubscription } & Omit<TopicListProps, "topics">) {
  const t = useT();
  const reasonId = useId();
  const required = topic.requiredReason !== null;
  const following = required || topic.subscribed;
  const describedBy = required ? { "aria-describedby": reasonId } : {};
  // Topic label, description and reason are server copy, rendered verbatim.
  const description = required ? (
    <>
      {topic.description}
      <span id={reasonId} className="block pt-0.5">
        {topic.requiredReason ? t("notif.requiredBecause", "Required: {reason}", { reason: topic.requiredReason }) : t("notif.required", "Required, so it cannot be turned off.")}
      </span>
    </>
  ) : (
    topic.description
  );
  return (
    <ListRow label={topic.label} description={description} className="flex-wrap">
      <div className="flex shrink-0 items-center gap-3">
        {/* A pressed/unpressed pair: "Following" is a state the reader is in, and aria-pressed says so. */}
        <Toggle
          variant="outline"
          size="xs"
          pressed={following}
          disabled={disabled || required}
          onPressedChange={(pressed) => onChange(topic.topic, pressed, topic.emailEnabled)}
          aria-label={following ? t("notif.a11y.following", "Following: {topic}", { topic: topic.label }) : t("notif.a11y.follow", "Follow: {topic}", { topic: topic.label })}
          {...describedBy}
          className="px-3 text-xs"
        >
          {following ? t("notif.following", "Following") : t("notif.follow", "Follow")}
        </Toggle>
        <Switch
          checked={required || (topic.subscribed && topic.emailEnabled && emailLive)}
          disabled={disabled || required || !topic.subscribed || !emailLive}
          onCheckedChange={(on) => onChange(topic.topic, true, on)}
          aria-label={t("notif.a11y.emailCopyFor", "Email copy for {topic}", { topic: topic.label })}
          {...describedBy}
        />
      </div>
    </ListRow>
  );
}
