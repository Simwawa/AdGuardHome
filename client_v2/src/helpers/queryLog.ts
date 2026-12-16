import type { FilteringReason } from 'panel/api/model/filteringReason';

export type QueryStatus = 'allowed' | 'processed' | 'blocked' | 'rewritten' | 'error';

export type QueryStatusKey = 'all' | QueryStatus;

/**
 * The single source of truth for a log row's status. The table is exhaustive
 * over the backend reasons, so a new reason fails to compile until it gets
 * one; the blocklist status and the reason param sent to the backend both
 * derive from it.
 */
export const FILTERING_REASON_TO_QUERY_STATUS = {
    NotFilteredNotFound: 'processed',
    NotFilteredWhiteList: 'allowed',
    NotFilteredError: 'error',
    FilteredBlackList: 'blocked',
    FilteredSafeBrowsing: 'blocked',
    FilteredParental: 'blocked',
    FilteredBlockedService: 'blocked',
    FilteredInvalid: 'error',
    Rewrite: 'rewritten',
    RewriteEtcHosts: 'rewritten',
    RewriteRule: 'rewritten',
    FilteredSafeSearch: 'rewritten',
} as const satisfies Record<FilteringReason, QueryStatus>;

const statusByReason: Record<string, QueryStatus> = FILTERING_REASON_TO_QUERY_STATUS;

// A CNAME/IP block keeps the FilteredBlackList reason and only adds the
// upstream answer, so the status must never come from `original_answer`.
export const getQueryStatusKey = (reason?: string): QueryStatus =>
    reason && Object.hasOwn(statusByReason, reason) ? statusByReason[reason] : 'processed';

export const getFilteringReasonsByStatus = (status: QueryStatus): FilteringReason[] =>
    (Object.keys(FILTERING_REASON_TO_QUERY_STATUS) as FilteringReason[]).filter(
        (reason) => FILTERING_REASON_TO_QUERY_STATUS[reason] === status,
    );

export const filterLogsByStatus = <T extends { reason?: string }>(
    logs: T[],
    status: QueryStatusKey | string,
): T[] => {
    if (status === 'all') {
        return logs;
    }

    return logs.filter((log) => getQueryStatusKey(log.reason) === status);
};

/**
 * Fields of the backend query log filter expression, with their aliases. Keep
 * in sync with filterFields in internal/querylog/filterfields.go; a test checks
 * that they match.
 */
export const QUERY_LOG_FILTER_FIELDS = [
    { name: 'domain', aliases: ['host', 'request', 'query', 'qh'] },
    { name: 'client', aliases: [] },
    { name: 'ip', aliases: ['client_ip'] },
    { name: 'client_id', aliases: ['cid'] },
    { name: 'client_name', aliases: ['name'] },
    { name: 'type', aliases: ['qtype'] },
    { name: 'upstream', aliases: [] },
    { name: 'protocol', aliases: ['proto'] },
    { name: 'reason', aliases: [] },
    { name: 'rule', aliases: [] },
    { name: 'service', aliases: [] },
    { name: 'answer', aliases: [] },
    { name: 'rcode', aliases: ['response_code'] },
    { name: 'status', aliases: [] },
    { name: 'time', aliases: [] },
    { name: 'elapsed', aliases: [] },
    { name: 'cached', aliases: [] },
] as const satisfies readonly { name: string; aliases: readonly string[] }[];

export type QueryLogFilterFieldName = (typeof QUERY_LOG_FILTER_FIELDS)[number]['name'];

/**
 * Values of the status field of the filter expression. Keep in sync with
 * filteringStatusValues in internal/querylog/deprecated.go.
 */
export const QUERY_LOG_FILTER_STATUS_VALUES = [
    'all',
    'filtered',
    'blocked',
    'blocked_services',
    'blocked_safebrowsing',
    'blocked_parental',
    'whitelisted',
    'rewritten',
    'safe_search',
    'processed',
] as const;

/**
 * Values of the protocol field of the filter expression. Keep in sync with
 * protocolValue in internal/querylog/filterfields.go.
 */
export const QUERY_LOG_FILTER_PROTOCOL_VALUES = ['plain', 'doh', 'dot', 'doq', 'dnscrypt'] as const;

const ADVANCED_FILTER_FIELDS: string[] = QUERY_LOG_FILTER_FIELDS.flatMap((field) => [
    field.name,
    ...field.aliases,
]);

const ADVANCED_FILTER_CONDITION = new RegExp(
    `(^|[\\s(!-])(${ADVANCED_FILTER_FIELDS.join('|')})(:|=|!=|~|!~|<|>)`,
    'i',
);

const ADVANCED_FILTER_OPERATOR = /(^|\s)(AND|OR|NOT)(\s|\(|$)|&&|\|\||^\s*\(/;

/**
 * Returns true if the search box text is a filter expression, such as
 * `client:192.168.1.10 AND time:-1h AND domain:ads`, rather than a plain
 * search for a domain or a client. Plain searches, including IPv6 addresses,
 * keep using the `search` parameter.
 */
export const isAdvancedQueryLogFilter = (search: string): boolean =>
    ADVANCED_FILTER_CONDITION.test(search) || ADVANCED_FILTER_OPERATOR.test(search);
