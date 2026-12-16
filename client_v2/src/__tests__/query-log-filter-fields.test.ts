import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import {
    QUERY_LOG_FILTER_FIELDS,
    QUERY_LOG_FILTER_PROTOCOL_VALUES,
    QUERY_LOG_FILTER_STATUS_VALUES,
} from 'panel/helpers/queryLog';

/** The backend query log package, next to client_v2 in the repository. */
const querylogDir = resolve(process.cwd(), '..', 'internal', 'querylog');

const readGo = (file: string): string => readFileSync(resolve(querylogDir, file), 'utf8');

/** Returns the quoted strings in a Go snippet, in order. */
const goStrings = (snippet: string): string[] =>
    [...snippet.matchAll(/"([^"]*)"/g)].map((match) => match[1]);

/**
 * Returns the names and aliases of the filter fields, in order, from the
 * filterFields declaration in filterfields.go.
 */
const parseGoFilterFields = (): { name: string; aliases: string[] }[] => {
    const src = readGo('filterfields.go');
    const start = src.indexOf('var filterFields = ');
    const end = src.indexOf('\n}}\n', start);

    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);

    return src
        .slice(start, end)
        .split(/\n\}, \{\n/)
        .map((block) => {
            const name = /(?:^|\n)\s*name:\s*"([^"]+)"/.exec(block)?.[1] ?? '';
            const aliases = /(?:^|\n)\s*aliases:\s*\[\]string\{([^}]*)\}/.exec(block)?.[1] ?? '';

            return { name, aliases: goStrings(aliases) };
        });
};

describe('query log filter fields', () => {
    it('match the fields and aliases of the backend', () => {
        const fields = QUERY_LOG_FILTER_FIELDS.map((field) => ({
            name: field.name,
            aliases: [...field.aliases],
        }));

        expect(fields).toEqual(parseGoFilterFields());
    });

    it('match the status values of the backend', () => {
        const src = readGo('deprecated.go');
        const block = /filteringStatusValues = container\.NewMapSet\(([^)]*)\)/.exec(src)?.[1];
        expect(block).toBeDefined();

        const consts = new Map(
            [...src.matchAll(/(filteringStatus\w+)\s*=\s*"([^"]+)"/g)].map((m) => [m[1], m[2]]),
        );
        const values = [...(block ?? '').matchAll(/filteringStatus\w+/g)].map((m) =>
            consts.get(m[0]),
        );

        expect([...QUERY_LOG_FILTER_STATUS_VALUES].sort()).toEqual([...values].sort());
    });

    it('match the protocols of the backend', () => {
        const src = readGo('qlog.go');
        const protos = [...src.matchAll(/ClientProto\w+\s+ClientProto = "([^"]*)"/g)].map((m) =>
            // Plain DNS has an empty name in the log and is "plain" in filters.
            m[1] === '' ? 'plain' : m[1],
        );

        expect([...QUERY_LOG_FILTER_PROTOCOL_VALUES].sort()).toEqual(protos.sort());
    });
});
