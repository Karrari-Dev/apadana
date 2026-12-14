"use client";

import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./users.module.css";
import {
  DropdownMenuCheckboxItem,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
} from "@/components/ui/dropdown-menu";
import { keepFiltersMenuOpen, ListFiltersMenu } from "@/components/ui/list-filters-menu";
import { useI18n } from "@/components/providers/i18n-provider";
import { protocolLabel } from "@/lib/protocol-labels";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";
import {
  USER_PROTOCOL_FILTERS,
  USER_STATUS_FILTERS,
  countActiveUserFilters,
  serializeCsvFilter,
  type UserOnlineFilter,
  type UserProtocolFilter,
  type UserStatusFilter,
} from "@/lib/users-list-filters";

type ResellerOption = { value: string; label: string };

interface UsersListFiltersProps {
  statuses: UserStatusFilter[];
  protocols: UserProtocolFilter[];
  online: "all" | UserOnlineFilter;
  reseller: string;
  isReseller: boolean;
  allowedProtocols: string[] | null;
  resellerOptions: ResellerOption[];
  goBuild?: boolean;
  onChange: (updates: {
    status?: string | null;
    protocol?: string | null;
    online?: string | null;
    reseller?: string | null;
  }) => void;
}

export function UsersListFilters({
  statuses,
  protocols,
  online,
  reseller,
  isReseller,
  allowedProtocols,
  resellerOptions,
  goBuild = false,
  onChange,
}: UsersListFiltersProps) {
  const { t } = useI18n();
  const protocolOptions = USER_PROTOCOL_FILTERS.filter((id) =>
    isResellerProtocolAllowed(allowedProtocols, id),
  );
  const activeCount = countActiveUserFilters({
    statuses,
    protocols,
    online,
    reseller,
    isReseller,
  });

  function setStatuses(next: UserStatusFilter[]) {
    onChange({ status: serializeCsvFilter(USER_STATUS_FILTERS.filter((id) => next.includes(id))) });
  }

  function setProtocols(next: UserProtocolFilter[]) {
    onChange({ protocol: serializeCsvFilter(USER_PROTOCOL_FILTERS.filter((id) => next.includes(id))) });
  }

  function setOnline(next: "all" | UserOnlineFilter) {
    onChange({ online: next === "all" ? null : next });
  }

  return (
    <ListFiltersMenu
      activeCount={activeCount}
      ariaLabel={t("users.filters.buttonAria")}
      buttonLabel={t("users.filters.button")}
      triggerClassName={styles.filterTrigger}
      contentClassName={`apd-neo-tokens ${shellStyles.dialog} ${styles.filterPopover}`}
    >
      <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
        {t("users.filters.status")}
      </DropdownMenuLabel>
      {USER_STATUS_FILTERS.map((value) => (
        <DropdownMenuCheckboxItem
          key={value}
          checked={statuses.includes(value)}
          onCheckedChange={(checked) => {
            const next = checked
              ? [...statuses.filter((item) => item !== value), value]
              : statuses.filter((item) => item !== value);
            setStatuses(next);
          }}
          onSelect={keepFiltersMenuOpen}
        >
          {value === "active"
            ? t("common.active")
            : value === "disabled"
              ? t("common.disabled")
              : t("users.filters.statusExpired")}
        </DropdownMenuCheckboxItem>
      ))}

      {protocolOptions.length > 0 ? (
        <>
          <DropdownMenuSeparator />
          <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
            {t("users.filters.protocol")}
          </DropdownMenuLabel>
          {protocolOptions.map((value) => (
            <DropdownMenuCheckboxItem
              key={value}
              checked={protocols.includes(value)}
              onCheckedChange={(checked) => {
                const next = checked
                  ? [...protocols.filter((item) => item !== value), value]
                  : protocols.filter((item) => item !== value);
                setProtocols(next);
              }}
              onSelect={keepFiltersMenuOpen}
            >
              {protocolLabel(value)}
            </DropdownMenuCheckboxItem>
          ))}
        </>
      ) : null}

      <DropdownMenuSeparator />
      <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
        {t("users.filters.connection")}
      </DropdownMenuLabel>
      <DropdownMenuCheckboxItem
        checked={online === "yes"}
        onCheckedChange={(checked) => setOnline(checked ? "yes" : "all")}
        onSelect={keepFiltersMenuOpen}
      >
        {t("users.filters.onlineNow")}
      </DropdownMenuCheckboxItem>
      <DropdownMenuCheckboxItem
        disabled={goBuild}
        checked={online === "no"}
        onCheckedChange={(checked) => setOnline(checked ? "no" : "all")}
        onSelect={keepFiltersMenuOpen}
      >
        {t("users.filters.onlineNo")}
      </DropdownMenuCheckboxItem>

      {!isReseller && resellerOptions.length > 0 ? (
        <>
          <DropdownMenuSeparator />
          <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
            {t("users.filters.reseller")}
          </DropdownMenuLabel>
          <div className="max-h-40 overflow-y-auto">
            <DropdownMenuRadioGroup
              value={reseller}
              onValueChange={(value) => onChange({ reseller: value })}
            >
              {resellerOptions.map((option) => (
                <DropdownMenuRadioItem key={option.value} value={option.value} onSelect={keepFiltersMenuOpen}>
                  {option.label}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
          </div>
        </>
      ) : null}

      {activeCount > 0 ? (
        <>
          <DropdownMenuSeparator />
          <DropdownMenuItem
            data-panel-menu-accent
            className="justify-center"
            onSelect={() =>
              onChange({
                status: null,
                protocol: null,
                online: null,
                reseller: null,
              })
            }
          >
            {t("users.filters.clear")}
          </DropdownMenuItem>
        </>
      ) : null}
    </ListFiltersMenu>
  );
}
