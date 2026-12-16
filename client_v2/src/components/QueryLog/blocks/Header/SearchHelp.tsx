import { For, Show } from 'solid-js';
import cn from 'clsx';

import intl from 'panel/common/intl';
import { FaqTooltip } from 'panel/common/ui/FaqTooltip';
import theme from 'panel/lib/theme';
import {
    QUERY_LOG_FILTER_FIELDS,
    QUERY_LOG_FILTER_PROTOCOL_VALUES,
    QUERY_LOG_FILTER_STATUS_VALUES,
    type QueryLogFilterFieldName,
} from 'panel/helpers/queryLog';

import s from './SearchHelp.module.pcss';

/**
 * Example filter expressions. They are syntax, not copy, so they aren't
 * translated.
 */
const EXAMPLES = [
    'client:iPhone AND time:-1h',
    'domain:ads OR domain:tracker',
    '(type=A OR type=AAAA) NOT status:blocked',
    'time:2026-12-01..2026-12-02 elapsed>100ms',
    'client_name:"Living room TV"',
];

const OPERATORS = [
    { ops: [':'], description: () => intl.getMessage('query_log_search_help_op_contains') },
    { ops: ['='], description: () => intl.getMessage('query_log_search_help_op_equal') },
    { ops: ['!='], description: () => intl.getMessage('query_log_search_help_op_not_equal') },
    { ops: ['~', '!~'], description: () => intl.getMessage('query_log_search_help_op_regexp') },
    {
        ops: ['<', '<=', '>', '>='],
        description: () => intl.getMessage('query_log_search_help_op_compare'),
    },
];

/**
 * Descriptions of the filter fields. The Record type makes a field added to
 * QUERY_LOG_FILTER_FIELDS fail to compile until it gets a description.
 */
const FIELD_DESCRIPTIONS: Record<QueryLogFilterFieldName, () => string> = {
    domain: () => intl.getMessage('query_log_search_help_field_domain'),
    client: () => intl.getMessage('query_log_search_help_field_client'),
    ip: () => intl.getMessage('query_log_search_help_field_ip'),
    client_id: () => intl.getMessage('query_log_search_help_field_client_id'),
    client_name: () => intl.getMessage('query_log_search_help_field_client_name'),
    type: () => intl.getMessage('query_log_search_help_field_type'),
    upstream: () => intl.getMessage('query_log_search_help_field_upstream'),
    protocol: () =>
        intl.getMessage('query_log_search_help_field_protocol', {
            values: QUERY_LOG_FILTER_PROTOCOL_VALUES.join(', '),
        }),
    reason: () => intl.getMessage('query_log_search_help_field_reason'),
    rule: () => intl.getMessage('query_log_search_help_field_rule'),
    service: () => intl.getMessage('query_log_search_help_field_service'),
    answer: () => intl.getMessage('query_log_search_help_field_answer'),
    rcode: () => intl.getMessage('query_log_search_help_field_rcode'),
    status: () =>
        intl.getMessage('query_log_search_help_field_status', {
            values: QUERY_LOG_FILTER_STATUS_VALUES.join(', '),
        }),
    time: () => intl.getMessage('query_log_search_help_field_time'),
    elapsed: () => intl.getMessage('query_log_search_help_field_elapsed'),
    cached: () => intl.getMessage('query_log_search_help_field_cached'),
};

/**
 * The help next to the query log search box: the filter syntax, examples and
 * every field that the filter expression supports.
 */
export const SearchHelp = () => (
    <FaqTooltip
        menuSize="large"
        menuClass={s.menu}
        text={
            <div class={s.help} data-testid="query-log-search-help">
                <div class={cn(theme.text.t3, s.title)}>
                    {intl.getMessage('query_log_search_help_title')}
                </div>

                <p class={s.paragraph}>{intl.getMessage('query_log_search_hint')}</p>

                <div class={s.section}>
                    <div class={s.sectionTitle}>
                        {intl.getMessage('query_log_search_help_examples')}
                    </div>
                    <For each={EXAMPLES}>
                        {(example) => <code class={s.example}>{example}</code>}
                    </For>
                </div>

                <div class={s.section}>
                    <div class={s.sectionTitle}>
                        {intl.getMessage('query_log_search_help_operators')}
                    </div>
                    <ul class={s.list}>
                        <For each={OPERATORS}>
                            {(operator) => (
                                <li>
                                    <For each={operator.ops}>
                                        {(op) => <code class={s.code}>{op}</code>}
                                    </For>{' '}
                                    {operator.description()}
                                </li>
                            )}
                        </For>
                    </ul>
                    <p class={s.paragraph}>{intl.getMessage('query_log_search_help_rules')}</p>
                </div>

                <div class={s.section}>
                    <div class={s.sectionTitle}>
                        {intl.getMessage('query_log_search_help_fields')}
                    </div>
                    <ul class={s.list}>
                        <For each={QUERY_LOG_FILTER_FIELDS}>
                            {(field) => (
                                <li data-testid={`query-log-search-help-field-${field.name}`}>
                                    <code class={s.code}>{field.name}</code>{' '}
                                    {FIELD_DESCRIPTIONS[field.name]()}
                                    <Show when={field.aliases.length > 0}>
                                        <span class={s.aliases}>
                                            {' ('}
                                            {intl.getMessage('query_log_search_help_also', {
                                                names: field.aliases.join(', '),
                                            })}
                                            {')'}
                                        </span>
                                    </Show>
                                </li>
                            )}
                        </For>
                    </ul>
                </div>
            </div>
        }
    />
);
