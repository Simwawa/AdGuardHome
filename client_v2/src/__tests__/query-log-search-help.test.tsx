import { render, screen, cleanup } from '@solidjs/testing-library';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SearchHelp } from 'panel/components/QueryLog/blocks/Header/SearchHelp';
import { QUERY_LOG_FILTER_FIELDS, QUERY_LOG_FILTER_STATUS_VALUES } from 'panel/helpers/queryLog';
import { copy } from 'panel/__tests__/helpers/copy';
import { mockMatchMedia } from 'panel/__tests__/helpers/matchMedia';

vi.mock('panel/common/intl', async () =>
    (await import('panel/__tests__/helpers/copy')).createIntlMock(),
);

describe('QueryLog search help', () => {
    beforeEach(() => {
        mockMatchMedia(false);
    });

    afterEach(() => {
        cleanup();
    });

    it('lists every filter field with its aliases', () => {
        render(() => <SearchHelp />);

        for (const field of QUERY_LOG_FILTER_FIELDS) {
            const row = screen.getByTestId(`query-log-search-help-field-${field.name}`);

            expect(row.querySelector('code')?.textContent).toBe(field.name);
            for (const alias of field.aliases) {
                expect(row.textContent).toContain(alias);
            }
        }
    });

    it('shows the syntax, the operators and the status values', () => {
        render(() => <SearchHelp />);

        const help = screen.getByTestId('query-log-search-help');

        expect(help.textContent).toContain(copy('query_log_search_hint'));
        expect(help.textContent).toContain(copy('query_log_search_help_rules'));
        expect(help.textContent).toContain('client:iPhone AND time:-1h');

        const status = screen.getByTestId('query-log-search-help-field-status');
        for (const value of QUERY_LOG_FILTER_STATUS_VALUES) {
            expect(status.textContent).toContain(value);
        }
    });
});
