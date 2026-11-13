import { useRead } from "@/lib/hooks";
import { Select, Stack, Text, type SelectProps } from "@mantine/core";
import type { Types } from "cicada_client";

/** The rule an onboarding key is bound to. */
export interface TrustedIssuerRule {
  issuer_id: string;
  rule_id: string;
}

export interface TrustedIssuerRuleSelectorProps {
  value: TrustedIssuerRule;
  onChange: (value: TrustedIssuerRule) => void;
  /** The key being edited: its own binding is not "taken". */
  onboardingKeyId?: string;
  issuerError?: React.ReactNode;
  ruleError?: React.ReactNode;
  /** View only: the rule shows, neither select opens. */
  disabled?: boolean;
  /** Passed to both selects (widths, portal props). */
  selectProps?: Omit<
    SelectProps,
    "data" | "value" | "onChange" | "label" | "error" | "disabled"
  >;
}

/** Pick the trusted issuer rule an onboarding key is bound to, from
 * the rules of every issuer in force (`ListTrustedIssuerRules`: ids
 * and names only). A rule another key is bound to cannot be picked,
 * one disabled can (it takes no token meanwhile). The other key is
 * named where the client sees it. */
export default function TrustedIssuerRuleSelector({
  value,
  onChange,
  onboardingKeyId,
  issuerError,
  ruleError,
  disabled,
  selectProps,
}: TrustedIssuerRuleSelectorProps) {
  const {
    data: rules,
    isPending,
    isError,
  } = useRead("ListTrustedIssuerRules", {});
  const issuers = new Map<string, Types.TrustedIssuerRuleItem>();
  for (const rule of rules ?? []) {
    if (!issuers.has(rule.issuer_id)) issuers.set(rule.issuer_id, rule);
  }
  const issuerOptions = [...issuers.values()].map((rule) => ({
    value: rule.issuer_id,
    label: `${rule.issuer_name} (${rule.issuer_id})${rule.issuer_enabled ? "" : " · disabled"}`,
  }));
  const ruleOptions = (rules ?? [])
    .filter((rule) => rule.issuer_id === value.issuer_id)
    .map((rule) => {
      // A rule binds one key at most: a bound rule is taken, unless
      // the key edited is the one bound. A key out of the client's
      // sight comes without its id: never the key edited.
      const own =
        !!onboardingKeyId && rule.onboarding_key_id === onboardingKeyId;
      const taken = !!rule.bound && !own;
      return {
        value: rule.rule_id,
        label:
          `${rule.rule_name} (${rule.rule_id})` +
          (rule.rule_enabled ? "" : " · disabled") +
          (taken
            ? rule.onboarding_key_name
              ? ` · bound to ${rule.onboarding_key_name}`
              : " · bound"
            : ""),
        disabled: taken,
      };
    });
  if (!isPending && !isError && issuerOptions.length === 0) {
    return (
      <Text size="sm" c="dimmed">
        No trusted issuer rules yet: a trusted issuer (its rules decide which
        platform tokens are accepted) has to be configured first.
      </Text>
    );
  }
  return (
    <Stack gap="xs">
      <Select
        {...selectProps}
        label="Trusted issuer"
        placeholder={isPending ? "Loading…" : "Pick the issuer"}
        data={issuerOptions}
        value={value.issuer_id || null}
        onChange={(issuer_id) =>
          onChange({ issuer_id: issuer_id ?? "", rule_id: "" })
        }
        error={
          isError ? "The trusted issuers could not be listed" : issuerError
        }
        disabled={disabled}
        searchable
      />
      <Select
        {...selectProps}
        label="Rule"
        description="The rule whose platform tokens onboard with this key."
        placeholder={
          value.issuer_id ? "Pick the rule" : "Pick the issuer first"
        }
        data={ruleOptions}
        value={value.rule_id || null}
        onChange={(rule_id) =>
          onChange({ issuer_id: value.issuer_id, rule_id: rule_id ?? "" })
        }
        error={ruleError}
        disabled={disabled || !value.issuer_id}
        searchable
      />
    </Stack>
  );
}
