// Finding constructor and shared helpers for rule modules.

// A finding says "this call does X". Policy turns findings into allow / ask / deny.
//   category    one of util.CATEGORIES
//   provider    azure | aws | k8s | iac | http | mcp | local | shell
//   rule        stable id, usable in config allowRules / denyRules (globs)
//   summary     what will run, short
//   note        why it matters (cost, blast radius, ...)
//   minDecision optional floor ('ask' or 'deny') whatever the level says
//   profile / subscription   cloud context, matched against config "contexts"
export function F(category, provider, rule, summary, extra = {}) {
  const f = { category, provider, rule, summary };
  for (const [k, v] of Object.entries(extra)) if (v !== undefined && v !== null && v !== '') f[k] = v;
  return f;
}

// Parse GNU-style options: --name value, --name=value, -n value, --flag.
// Returns Map(lower option -> value | true) and the positional list.
export function parseOpts(args) {
  const opts = new Map();
  const positional = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === '--') { positional.push(...args.slice(k + 1)); break; }
    if (/^--?[A-Za-z]/.test(a)) {
      const eq = a.indexOf('=');
      if (eq > 0) { opts.set(a.slice(0, eq).toLowerCase(), a.slice(eq + 1)); continue; }
      const nx = args[k + 1];
      if (nx !== undefined && !/^--?[A-Za-z]/.test(nx)) {
        // keep collecting multi-value options like --ids a b c
        const vals = [nx];
        k++;
        while (args[k + 1] !== undefined && !/^--?[A-Za-z]/.test(args[k + 1]) && a.startsWith('--') && MULTI.has(a.toLowerCase())) vals.push(args[++k]);
        opts.set(a.toLowerCase(), vals.join(' '));
      } else opts.set(a.toLowerCase(), true);
    } else positional.push(a);
  }
  return { opts, positional };
}

const MULTI = new Set(['--ids', '--source-address-prefixes', '--destination-port-ranges', '--instance-ids', '--scopes']);

export function opt(opts, ...names) {
  for (const n of names) if (opts.has(n)) return opts.get(n);
  return undefined;
}

export function shortCmd(prefix, args, max = 160) {
  const s = [prefix, ...args].join(' ').replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

// VM / instance sizes that cost a lot per hour (GPU, HPC, very large memory).
export const PRICEY_AZURE_SIZE = /^standard_(?:n[a-z]*\d|h[bcx]\d|m\d|g\d|[a-z]+(?:64|72|80|96|104|112|120|128|176|192|416)[a-z]*_)/i;
export const PRICEY_AWS_TYPE = /^(p[2-6]|p4d|p5|g[3-6]|gr6|inf[12]|trn[12]|dl[12]|x[12]|u-|vt1|f[12]|hpc|.*\.(metal|(?:1[2-9]|2[0-9]|[3-9][0-9])xlarge))/i;
