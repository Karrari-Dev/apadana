"use client";

import shellStyles from "@/components/layout/panel-shell.module.css";
import sharedListStyles from "@/components/users/users.module.css";

import {
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuCheckboxItem,
} from "@/components/ui/dropdown-menu";
import { keepFiltersMenuOpen, ListFiltersMenu } from "@/components/ui/list-filters-menu";
import { useI18n } from "@/components/providers/i18n-provider";
import { protocolLabel } from "@/lib/protocol-labels";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";
import {
  SESSION_PROTOCOL_FILTERS,
  countActiveSessionFilters,
  serializeSessionProtocolFilter,
  type SessionActiveFilter,
  type SessionProtocolFilter,
} from "@/lib/sessions-list-filters";

type NodeOption = { value: string; label: string };

interface SessionsListFiltersProps {
  protocols: SessionProtocolFilter[];
  node: string;
  active: SessionActiveFilter;
  allowedProtocols: string[] | null;
  nodeOptions: NodeOption[];
  onChange: (updates: { protocol?: string; node?: string; active?: SessionActiveFilter }) => void;
}

export function SessionsListFilters({
  protocols,
  node,
  active,
  allowedProtocols,
  nodeOptions,
  onChange,
}: SessionsListFiltersProps) {
  const { t } = useI18n();
  const protocolOptions = SESSION_PROTOCOL_FILTERS.filter((id) =>
    isResellerProtocolAllowed(allowedProtocols, id),
  );
  const activeCount = countActiveSessionFilters({ protocols, node, active });

  function setProtocols(next: SessionProtocolFilter[]) {
    onChange({ protocol: serializeSessionProtocolFilter(next) });
  }

  return (
    <ListFiltersMenu
      activeCount={activeCount}
      ariaLabel={t("sessions.filters.buttonAria")}
      buttonLabel={t("sessions.filters.button")}
      triggerClassName={sharedListStyles.filterTrigger}
      contentClassName={`apd-neo-tokens ${shellStyles.dialog} ${sharedListStyles.filterPopover}`}
    >
      {protocolOptions.length > 0 ? (
        <>
          <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
            {t("sessions.filters.protocol")}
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

      {nodeOptions.length > 0 ? (
        <>
          {protocolOptions.length > 0 ? <DropdownMenuSeparator /> : null}
          <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
            {t("sessions.filters.node")}
          </DropdownMenuLabel>
          <div className="max-h-40 overflow-y-auto">
            <DropdownMenuRadioGroup value={node} onValueChange={(value) => onChange({ node: value })}>
              {nodeOptions.map((option) => (
                <DropdownMenuRadioItem key={option.value} value={option.value} onSelect={keepFiltersMenuOpen}>
                  {option.label}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
          </div>
        </>
      ) : null}

      <DropdownMenuSeparator />
      <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
        {t("sessions.filters.status")}
      </DropdownMenuLabel>
      <DropdownMenuRadioGroup
        value={active}
        onValueChange={(value) => {
          if (value === "active" || value === "all") onChange({ active: value });
        }}
      >
        <DropdownMenuRadioItem value="active" onSelect={keepFiltersMenuOpen}>
          {t("sessions.filters.activeOnly")}
        </DropdownMenuRadioItem>
        <DropdownMenuRadioItem value="all" onSelect={keepFiltersMenuOpen}>
          {t("sessions.filters.includeClosed")}
        </DropdownMenuRadioItem>
      </DropdownMenuRadioGroup>

      {activeCount > 0 ? (
        <>
          <DropdownMenuSeparator />
          <DropdownMenuItem
            className="justify-center"
            data-panel-menu-accent
            onSelect={() => onChange({ protocol: "all", node: "all", active: "active" })}
          >
            {t("sessions.filters.clear")}
          </DropdownMenuItem>
        </>
      ) : null}
    </ListFiltersMenu>
  );
}
