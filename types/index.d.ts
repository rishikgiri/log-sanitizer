/**
 * Makes a function that returns a clean copy of any value. The original is never changed.
 * @param {Options} [options]
 */
export function createSanitizer({ keys, patterns, emails, ips, cards, replacement, maxDepth }?: Options): <T>(value: T) => T;
/** Options for pino: pino({ ...pinoOptions() }). @param {Options} [options] */
export function pinoOptions(options?: Options): {
    hooks: {
        /** @this {any} @param {any[]} args @param {Function} method */
        logMethod(this: any, args: any[], method: Function): any;
    };
};
/** A winston format: format.combine(winstonFormat(), format.json()). @param {Options} [options] */
export function winstonFormat(options?: Options): {
    transform(info: any): any;
};
/** Cleans everything that goes through console. Returns a function that undoes it. @param {Options & { target?: Console }} [options] */
export function patchConsole({ target, ...options }?: Options & {
    target?: Console;
}): () => void;
export const sanitize: <T>(value: T) => T;
export type Options = {
    keys?: (string | RegExp)[];
    patterns?: {
        name: string;
        regex: RegExp;
    }[];
    emails?: boolean;
    ips?: boolean;
    cards?: boolean;
    replacement?: string | ((name: string) => string);
    maxDepth?: number;
};
