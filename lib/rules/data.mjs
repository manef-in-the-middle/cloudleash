// Data plane: database clients and query languages. SQL (Azure SQL, PostgreSQL, MySQL,
// Redshift, Athena, RDS Data API, DynamoDB PartiQL, Cassandra CQL), Azure Data Explorer
// control commands, Redis and MongoDB. A client only matters when it points at a cloud
// database: local development databases are left alone.
import { F, shortCmd } from './common.mjs';

export const AZURE_DB_HOST = /\.(database\.windows\.net|database\.azure\.com|database\.usgovcloudapi\.net|database\.chinacloudapi\.cn|documents\.azure\.com|cosmos\.azure\.com|redis\.cache\.windows\.net|redis\.azure\.net|redisenterprise\.cache\.azure\.net|sql\.azuresynapse\.net|datawarehouse\.fabric\.microsoft\.com|kusto\.windows\.net|kusto\.fabric\.microsoft\.com)$/i;
export const AWS_DB_HOST = /\.(rds\.amazonaws\.com(\.cn)?|redshift(-serverless)?\.amazonaws\.com(\.cn)?|cache\.amazonaws\.com(\.cn)?|docdb(-elastic)?\.amazonaws\.com|neptune\.amazonaws\.com|memorydb\.[\w-]+\.amazonaws\.com|dsql\.[\w-]+\.on\.aws|timestream[\w.-]*\.amazonaws\.com)$|(^|\.)cassandra\.[\w-]+\.amazonaws\.com$/i;

export function dbProvider(host) {
  const h = String(host ?? '').toLowerCase();
  if (!h) return null;
  if (AZURE_DB_HOST.test(h)) return 'azure';
  if (AWS_DB_HOST.test(h)) return 'aws';
  return null;
}

// ---------------- SQL ----------------
// Split on ; outside quotes. psql backslash commands end at the end of their line.
function splitSql(src) {
  const out = [];
  let cur = '';
  let q = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === "'" || c === '"' || c === '`') { q = c; cur += c; continue; }
    if (c === '$' && src[i + 1] === '$') { const j = src.indexOf('$$', i + 2); if (j > 0) { cur += src.slice(i, j + 2); i = j + 1; continue; } }
    if (c === ';') { out.push(cur); cur = ''; continue; }
    const lineStart = /^\s*$/.test(cur.split('\n').pop());
    if (lineStart && (/^:?!!/.test(src.slice(i, i + 3)) || /^:(r|out|error|perftrace|connect|ed|setvar)\b/i.test(src.slice(i, i + 12)) || (/^\s*$/.test(cur) && /^(system|pager)\s/i.test(src.slice(i, i + 7))))) {
      const end = src.indexOf('\n', i);
      out.push(cur); out.push(src.slice(i, end < 0 ? src.length : end)); cur = '';
      i = end < 0 ? src.length : end;
      continue;
    }
    if (c === '\\' && lineStart) { // psql meta-command: to end of line
      const end = src.indexOf('\n', i);
      out.push(cur); out.push(src.slice(i, end < 0 ? src.length : end)); cur = '';
      i = end < 0 ? src.length : end;
      continue;
    }
    cur += c;
  }
  out.push(cur);
  // T-SQL batch separator
  return out.flatMap((s) => s.split(/^\s*go\s*$/im));
}

const PRIV_OBJ = /^(create|alter|drop) (user|login|role|server role|application role|credential|database scoped credential|master key|certificate|asymmetric key|external data source|group)\b/;
const AUDIT = /\b(server audit|database audit|audit specification|pgaudit|audit_log|general_log|log_statement|cloudtrail)\b/;

// Quoted strings, quoted identifiers and dollar-quoted bodies blanked, so keywords inside them don't count.
function maskStrings(low) {
  return low.replace(/'(?:[^']|'')*'|"(?:[^"]|"")*"|`[^`]*`|\[[^\]]*\]|\$(\w*)\$[\s\S]*?\$\1\$/g, (m) => "'" + ' '.repeat(Math.max(0, m.length - 2)) + "'");
}
// Statements that can follow another without a semicolon (T-SQL) or hide inside a block.
const MID_KW = /\b(drop|truncate|delete|alter|grant|revoke|deny|insert|update|merge|create|exec|execute|bulk|backup|restore|dbcc|shutdown|kill|reconfigure)\b/g;
const MID_SKIP = /\bfor (no key )?update\b|\bmerge (join|union)\b|\bon (delete|update) (cascade|set|restrict|no action)\b|\bwith grant option\b|\bgrant option for\b/g;
const RANK = ['read', 'unknown', 'costly', 'secret', 'egress', 'write', 'delete', 'privileged', 'tamper'];

// One statement -> list of { cat, rule, note } / { shell } / { include }.
function sqlStatement(raw, depth = 0) {
  const head = classifyOne(raw, depth);
  if (!head) return [];
  const list = [head];
  if (!head.cat || RANK.indexOf(head.cat) >= RANK.indexOf('delete')) return list;
  const low = raw.trim().toLowerCase().replace(/\s+/g, ' ');
  if (/^(explain|with|prepare)\b/.test(low) || /^(create|alter)( or (alter|replace))? (definer\S* )?(procedure|proc|function|trigger|view|rule|event|policy|package|type|materialized view)\b/.test(low)) return list;
  const masked = maskStrings(low).replace(MID_SKIP, (m) => ' '.repeat(m.length));
  for (const m of masked.matchAll(MID_KW)) {
    if (m.index === 0 || depth > 3) continue;
    const tail = classifyOne(raw.trim().replace(/\s+/g, ' ').slice(m.index), depth + 1);
    if (tail?.cat && RANK.indexOf(tail.cat) > RANK.indexOf(head.cat)) list.push(tail);
  }
  return list;
}

function classifyOne(raw, depth = 0) {
  const s = raw.trim();
  if (!s) return null;
  const low = s.toLowerCase().replace(/\s+/g, ' ');
  // Client commands: sqlcmd !! / :!! and :r, mysql system / pager / \P.
  if (/^:?!!/.test(s)) return { shell: s.replace(/^:?!!\s*/, '') };
  if (/^:r\s/i.test(s)) return { include: s.slice(3).trim().replace(/^['"]|['"]$/g, '') };
  if (/^:(out|error|perftrace)\s/i.test(s)) return { cat: 'read', rule: 'db.sql.read' };
  if (/^:/.test(s)) return { cat: 'unknown', rule: 'db.sql.unknown', note: `sqlcmd command ${s.split(/\s/)[0]}` };
  if (/^(system|pager)\s/i.test(s)) return { shell: s.replace(/^\w+\s+/, '') };
  if (/^\\P\s/.test(s)) return { shell: s.slice(3) };
  if (low.startsWith('\\')) {
    const m = /^\\([a-z!]+)\s*(.*)$/s.exec(low);
    const cmd = m?.[1] ?? '';
    const rest = s.replace(/^\\[A-Za-z!]+\s*/, '');
    if (cmd === '!') return { shell: rest };
    const tick = /`([^`]+)`/.exec(rest); // psql runs text in backquotes as a shell command
    if (tick) return { shell: tick[1] };
    if (cmd === 'setenv' && /^(psql_)?pager\s/i.test(rest)) return { shell: rest.replace(/^\S+\s+/, '').replace(/^['"]|['"]$/g, '') };
    if (cmd === 'gexec') return { cat: 'unknown', rule: 'db.sql.dynamic', note: '\\gexec runs each result row as a statement' };
    if (/^(i|ir|include|include_relative)$/.test(cmd)) return { include: rest.trim().replace(/^['"]|['"]$/g, '') };
    if ((cmd === 'o' || cmd === 'g' || cmd === 'gx') && rest.trim().startsWith('|')) return { shell: rest.trim().slice(1) };
    if (cmd === 'copy') {
      const p = /\bprogram\s+(['"])(.*?)\1/i.exec(rest);
      if (p) return { shell: p[2] };
      return /\bfrom\b/i.test(rest) ? { cat: 'write', rule: 'db.sql.write', note: 'loads rows into a table' } : { cat: 'read', rule: 'db.sql.read' };
    }
    return { cat: 'read', rule: 'db.sql.read' };
  }
  const kw = /^[a-z_]+/.exec(low)?.[0] ?? '';
  if (/\bxp_cmdshell\b|\bsp_execute_external_script\b/.test(low)) return { cat: 'privileged', rule: 'db.sql.os-exec', note: 'runs operating-system commands on the database server' };
  if (/^copy\b.*\b(from|to) program\b/.test(low)) return { cat: 'privileged', rule: 'db.sql.os-exec', note: 'COPY … PROGRAM runs a command on the database server' };
  if (/\b(sp_oacreate|sp_oamethod|sys_exec|sys_eval)\b/.test(low)) return { cat: 'privileged', rule: 'db.sql.os-exec', note: 'runs operating-system commands on the database server' };
  if (/\bset_config\s*\(\s*'(pgaudit|log_)/.test(low)) return { cat: 'tamper', rule: 'db.sql.audit', note: 'changes database auditing' };
  if (/\b(aws_s3\.query_export_to_s3|azure_storage\.blob_put)\s*\(/.test(low)) return { cat: 'egress', rule: 'db.sql.export', note: 'copies query results out to object storage' };
  if (/\bcron\.schedule\s*\(/.test(low)) return { cat: 'write', rule: 'db.sql.schedule', note: 'schedules SQL to run later' };
  if (/\b(lo_unlink)\s*\(/.test(low)) return { cat: 'delete', rule: 'db.sql.delete' };
  if (/\b(dblink_exec|aws_s3\.table_import_from_s3|azure_storage\.blob_get|lo_export|pg_file_write|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_promote|pg_rotate_logfile|pg_create_\w+_replication_slot|pg_drop_replication_slot)\s*\(/.test(low)) return { cat: 'write', rule: 'db.sql.function', note: 'calls a function that changes data or the server' };
  if (/\b(pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|load_file)\s*\(/.test(low)) return { cat: 'secret', rule: 'db.sql.server-file', note: 'reads files on the database server' };
  if (AUDIT.test(low) && /^(alter|drop|set|disable|delete)\b/.test(low)) return { cat: 'tamper', rule: 'db.sql.audit', note: 'changes database auditing' };
  if (/^(grant|revoke|deny)\b/.test(low) || PRIV_OBJ.test(low) || /^alter (server )?role \S+ (add|drop) member\b/.test(low) || /^exec(ute)? (sys\.)?sp_(addrolemember|droprolemember|addsrvrolemember|dropsrvrolemember|changedbowner|addlogin|droplogin|adduser|dropuser|password|grantlogin|revokelogin)\b/.test(low) || /^(create|alter) (role|user)\b/.test(low)) {
    return /^drop\b/.test(low) ? { cat: 'delete', rule: 'db.sql.drop-principal', note: 'removes a database login, user or role', priv: true } : { cat: 'privileged', rule: 'db.sql.access', note: 'changes database logins, roles or permissions' };
  }
  if (/^(drop|truncate)\b/.test(low) || /^delete\b/.test(low) || /^alter table .* drop\b/.test(low) || /^alter .* drop (partition|column|constraint|index)\b/.test(low)) return { cat: 'delete', rule: 'db.sql.delete', note: `${kw.toUpperCase()} removes data or objects` };
  if (kw === 'with') {
    if (/\b(delete|truncate)\b/.test(low)) return { cat: 'delete', rule: 'db.sql.delete' };
    if (/\b(insert|update|merge|upsert)\b/.test(low)) return { cat: 'write', rule: 'db.sql.write' };
    return { cat: 'read', rule: 'db.sql.read' };
  }
  if (kw === 'explain') {
    const m = maskStrings(low);
    if (/\banaly[sz]e\b/.test(m) && /\b(delete|truncate|drop)\b/.test(m)) return { cat: 'delete', rule: 'db.sql.delete', note: 'EXPLAIN ANALYZE runs the statement' };
    if (/\banaly[sz]e\b/.test(m) && /\b(insert|update|merge|execute|call)\b/.test(m)) return { cat: 'write', rule: 'db.sql.write', note: 'EXPLAIN ANALYZE runs the statement' };
    return { cat: 'read', rule: 'db.sql.read' };
  }
  if (kw === 'prepare') {
    const p = /^prepare\s+\S+?(\s*\([^)]*\))?\s+as\s+(.*)$/is.exec(s);
    if (p) return classifyOne(p[2], depth + 1) ?? { cat: 'read', rule: 'db.sql.read' };
  }
  if (kw === 'select' && /\binto\s+(?!@|:|#|temp\b|temporary\b)(outfile|dumpfile|[\w.[\]"]+)\s/.test(maskStrings(low) + ' ') && !/\binto\s+@/.test(low)) return { cat: 'write', rule: 'db.sql.write', note: 'SELECT … INTO creates a table or file' };
  if (/^(select|show|describe|desc|values|table|pragma|use|set|reset|begin|start|commit|rollback|end|abort|savepoint|release|declare|print|fetch|close|prepare|deallocate|listen|unlisten|help|list|sp_help\w*|sp_who2?|sp_columns|sp_tables|sp_databases|sp_spaceused|sp_helptext)$/.test(kw)) return { cat: 'read', rule: 'db.sql.read' };
  if (/^exec(ute)?$/.test(kw) && /^exec(ute)? (sys\.)?sp_(help\w*|who2?|columns|tables|databases|spaceused|helptext|describe_first_result_set)\b/.test(low)) return { cat: 'read', rule: 'db.sql.read' };
  if (/^(insert|update|merge|upsert|replace|create|alter|rename|copy|load|vacuum|analyze|reindex|cluster|refresh|comment|lock|kill|backup|restore|call|exec|execute|do|import|unload|msck|optimize|dbcc|checkpoint|shutdown|bulk|refresh|discard|security|notify|flush|purge|install|uninstall|handler|xa|cache|repair|check|checksum|enable|disable)$/.test(kw)) {
    if (/^(flush|purge)$/.test(kw) && /\b(logs|binary|audit)\b/.test(low)) return { cat: 'tamper', rule: 'db.sql.audit', note: 'removes database logs' };
    return { cat: 'write', rule: 'db.sql.write', note: kw === 'unload' ? 'UNLOAD copies query results out to S3' : undefined };
  }
  return { cat: 'unknown', rule: 'db.sql.unknown', note: `statement "${kw || s.slice(0, 20)}" not recognised` };
}

// SQL that builds and runs other SQL: its string literals are classified too.
const DYNAMIC_SQL = /\b(exec|execute|sp_executesql|prepare|dblink\w*|format|gexec|openquery|openrowset|opendatasource|query_to_xml|do|run_command_on_\w+|schedule)\b/i;
const SQL_START = /^\s*(drop|truncate|delete|alter|grant|revoke|deny|insert|update|merge|create|exec|execute|copy|do|call|vacuum|backup|restore|select|with|set)\b/i;
function stringLiterals(src) {
  const out = [];
  for (const m of src.matchAll(/N?'((?:[^']|'')*)'|\$(\w*)\$([\s\S]*?)\$\2\$/g)) out.push(m[1] != null ? m[1].replace(/''/g, "'") : m[3]);
  return out;
}

// Every statement in a SQL text, comments removed (MySQL /*! … */ comments run, so they stay).
export function sqlStatements(text, depth = 0) {
  const src = String(text ?? '').replace(/\/\*M?!\d*([\s\S]*?)\*\//g, ' $1 ').replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^\w'"])--[^\n]*/g, '$1').replace(/^\s*#[^\n]*/gm, '');
  const list = splitSql(src).flatMap((x) => sqlStatement(x, depth));
  if (depth < 3 && DYNAMIC_SQL.test(src)) {
    for (const lit of stringLiterals(src)) {
      if (!SQL_START.test(lit)) continue;
      for (const x of sqlStatements(lit, depth + 1)) if (x.shell != null || (x.cat && x.cat !== 'read' && x.cat !== 'unknown')) list.push({ ...x, note: x.note ?? 'in SQL built and run at run time' });
    }
  }
  if (/\\gexec\b/i.test(src) && !list.some((x) => x.rule === 'db.sql.dynamic')) list.push({ cat: 'unknown', rule: 'db.sql.dynamic', note: '\\gexec runs each result row as a statement' });
  return list;
}

// The most significant SQL results (one per category), for findings.
function worst(list) {
  const seen = new Map();
  for (const r of list) if (r.cat && !seen.has(r.cat)) seen.set(r.cat, r);
  return [...seen.values()];
}

// ---------------- Azure Data Explorer (Kusto) ----------------
// Control commands start with a dot. Returns null for a query.
export function kqlControl(text) {
  const s = String(text ?? '').replace(/^\s*\/\/[^\n]*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, ' ').trim().toLowerCase().replace(/\s+/g, ' ');
  if (!s.startsWith('.')) return null;
  const kw = /^\.([a-z-]+)/.exec(s)?.[1] ?? '';
  if (/^(show|get)$/.test(kw)) return { cat: 'read', rule: 'kusto.control.read' };
  if (/\b(admins|users|viewers|unrestrictedviewers|ingestors|monitors|principals|admin|user|viewer|ingestor)\b/.test(s) && /^(add|drop|set)$/.test(kw)) return { cat: 'privileged', rule: 'kusto.control.access', note: 'changes who can read or manage the database' };
  if (/\bpolicy (retention|softdelete)\b/.test(s) && /^(alter|alter-merge|delete|drop)$/.test(kw)) return { cat: 'delete', rule: 'kusto.control.retention', note: 'changes retention: data older than the new period is deleted' };
  if (/^(drop|delete|purge|clear|drop-pretend)$/.test(kw)) return { cat: 'delete', rule: 'kusto.control.delete', note: `.${kw} removes tables, data or databases` };
  if (kw === 'export') return { cat: 'egress', rule: 'kusto.control.export', note: 'exports data to external storage' };
  if (/^(ingest|set|append|set-or-append|set-or-replace|create|create-or-alter|create-merge|create-async|alter|alter-merge|rename|move|replace|enable|disable|execute|cancel|attach|detach|undo|seal|merge|run|add)$/.test(kw)) return { cat: 'write', rule: 'kusto.control.write' };
  return { cat: 'unknown', rule: 'kusto.control.unknown', note: `control command .${kw} not recognised` };
}

// ---------------- Redis ----------------
const REDIS_READ = /^(get|mget|getrange|substr|strlen|lcs|exists|type|ttl|pttl|expiretime|pexpiretime|keys|scan|sscan|hscan|zscan|hget|hmget|hgetall|hkeys|hvals|hlen|hexists|hstrlen|hrandfield|httl|hpttl|hexpiretime|hpexpiretime|lrange|llen|lindex|lpos|smembers|sismember|smismember|scard|srandmember|sinter|sintercard|sunion|sdiff|zrange|zrangebyscore|zrevrangebyscore|zrangebylex|zrevrangebylex|zrevrange|zscore|zmscore|zcard|zcount|zlexcount|zrank|zrevrank|zrandmember|zinter|zintercard|zunion|zdiff|xrange|xrevrange|xlen|xinfo|xread|xpending|dbsize|info|ping|echo|time|lastsave|memory|object|dump|randomkey|touch|pubsub|subscribe|psubscribe|ssubscribe|unsubscribe|punsubscribe|sunsubscribe|client|command|latency|slowlog|role|cluster|select|auth|hello|quit|reset|readonly|readwrite|wait|waitaof|bitcount|bitpos|getbit|bitfield_ro|geopos|geodist|geohash|georadius_ro|georadiusbymember_ro|geosearch|pfcount|sort_ro|eval_ro|evalsha_ro|fcall_ro|ft\.search|ft\.aggregate|ft\.info|ft\._list|ft\.explain|ft\.profile|json\.get|json\.mget|json\.type|json\.strlen|json\.arrlen|json\.objkeys|json\.objlen|json\.resp|ts\.range|ts\.revrange|ts\.mrange|ts\.mrevrange|ts\.get|ts\.mget|ts\.info|ts\.queryindex|bf\.exists|bf\.mexists|bf\.info|cf\.exists|cf\.mexists|cf\.info|cms\.query|cms\.info|topk\.query|topk\.list|topk\.info|tdigest\.\w*(quantile|rank|info|min|max|cdf)\w*)$/;
const REDIS_DELETE = /^(del|unlink|flushall|flushdb|hdel|lrem|srem|zrem|zremrangebyscore|zremrangebyrank|xdel|xtrim|ltrim|getdel|spop|lpop|rpop|zpopmin|zpopmax|json\.del|ft\.dropindex)$/;
export function redisCommand(words) {
  const cmd = String(words[0] ?? '').toLowerCase();
  const sub = String(words[1] ?? '').toLowerCase();
  if (!cmd) return null;
  if (cmd === 'acl' && /^(setuser|deluser|load|save|dryrun)$/.test(sub)) return { cat: 'privileged', rule: 'db.redis.acl', note: 'changes Redis users and permissions' };
  if (cmd === 'acl' && /^(list|getuser)$/.test(sub)) return { cat: 'secret', rule: 'db.redis.acl-read', note: 'shows users and password hashes' };
  if (cmd === 'acl') return { cat: 'read', rule: 'db.redis.read' };
  if (cmd === 'config' && /^(set|rewrite|resetstat)$/.test(sub)) return { cat: 'privileged', rule: 'db.redis.config', note: 'changes server configuration' };
  if (cmd === 'config' && sub === 'get') return { cat: 'secret', rule: 'db.redis.config-get', note: 'configuration can include passwords' };
  if (/^(module|debug|shutdown|replicaof|slaveof|migrate|failover|bgrewriteaof|save|bgsave|swapdb|move)$/.test(cmd)) return { cat: 'write', rule: 'db.redis.admin' };
  if (REDIS_DELETE.test(cmd)) return { cat: 'delete', rule: 'db.redis.delete', note: `${cmd.toUpperCase()} removes data` };
  if (/^(eval|evalsha|fcall|function|script)$/.test(cmd)) return { cat: 'write', rule: 'db.redis.script', note: 'runs a server-side script' };
  if (cmd === 'monitor') return { cat: 'secret', rule: 'db.redis.monitor', note: 'shows every command sent to the server, values included' };
  if (REDIS_READ.test(cmd)) return { cat: 'read', rule: 'db.redis.read' };
  return { cat: 'write', rule: 'db.redis.write' };
}

// ---------------- MongoDB ----------------
export function mongoCode(code) {
  const s = String(code ?? '').replace(/\?\.\s*\(/g, '(').replace(/\?\./g, '.').replace(/\[\s*(["'`])(\w+)\1\s*\]/g, '.$2');
  const out = [];
  for (const m of s.matchAll(/\b_?run(?:Mongo)?Program\s*\(([^)]*)\)/g)) {
    const parts = [...m[1].matchAll(/(["'`])((?:(?!\1).)*)\1/g)].map((x) => x[2]);
    if (parts.length) out.push({ shell: parts.join(' ') });
  }
  if (/\b(runCommand|adminCommand)\s*\(\s*\{\s*["']?(drop|dropDatabase|delete|dropIndexes|dropUser|dropAllUsersFromDatabase|dropRole|dropAllRolesFromDatabase|dropSearchIndex)\b/.test(s)) out.push({ cat: 'delete', rule: 'db.mongo.delete', note: 'removes collections, documents or users' });
  if (/\b(dropDatabase|drop|deleteOne|deleteMany|remove|findOneAndDelete|findAndModify\s*\([^)]*remove\s*:\s*true|dropIndex|dropIndexes|dropUser|dropAllUsersFromDatabase|dropRole|dropAllRoles|dropSearchIndex)\s*\(/.test(s)) out.push({ cat: 'delete', rule: 'db.mongo.delete', note: 'removes collections, documents or users' });
  if (/\b(createUser|updateUser|grantRolesToUser|revokeRolesFromUser|createRole|updateRole|grantPrivilegesToRole|grantRolesToRole|changeUserPassword)\s*\(/.test(s)) out.push({ cat: 'privileged', rule: 'db.mongo.access', note: 'changes database users or roles' });
  if (/\b(insertOne|insertMany|insert|updateOne|updateMany|update|replaceOne|findOneAndUpdate|findOneAndReplace|bulkWrite|createCollection|createIndex|createIndexes|renameCollection|shardCollection|runCommand|adminCommand|createView|save)\s*\(|\$out\b|\$merge\b/.test(s)) out.push({ cat: 'write', rule: 'db.mongo.write' });
  if (!out.length && /\b(find|findOne|countDocuments|count|aggregate|distinct|getCollectionNames|listCollections|stats|explain|getIndexes|show|estimatedDocumentCount|getUsers|hello|isMaster|serverStatus|version)\b/.test(s)) out.push({ cat: 'read', rule: 'db.mongo.read' });
  if (!out.length && s.trim()) out.push({ cat: 'unknown', rule: 'db.mongo.unknown', note: 'code not recognised' });
  return out;
}

// ---------------- Clients ----------------
export const DB_CLIENTS = new Set(['sqlcmd', 'mssql-cli', 'bcp', 'psql', 'pgcli', 'pg_dump', 'pg_dumpall', 'pg_restore', 'dropdb', 'createdb', 'dropuser', 'createuser', 'mysql', 'mariadb', 'mycli', 'mysqldump', 'mariadb-dump', 'mysqladmin', 'mariadb-admin', 'mysqlimport', 'redis-cli', 'valkey-cli', 'mongosh', 'mongo', 'mongodump', 'mongorestore', 'mongoimport', 'mongoexport', 'cqlsh', 'usql']);

const URI_HOST = /^[a-z][\w+.-]*:\/\/(?:[^@/]*@)?\[?([^/:?,\]\s]+)/i;
const isVar = (s) => /\$|\u0002|%\w+%/.test(String(s ?? ''));

function hostFrom(v) {
  const s = String(v ?? '').trim().replace(/^["']|["']$/g, '');
  if (!s) return '';
  const u = URI_HOST.exec(s);
  if (u) return u[1];
  const kv = /(?:^|\s|;)(?:host|server|data source|address|addr)\s*=\s*(?:tcp:)?([^\s;,]+)/i.exec(s);
  if (kv) return kv[1];
  return s.replace(/^tcp:/i, '').split(/[,\\]/)[0].split(':')[0];
}

// Options taking a value, per client (so their values are not read as positionals, and flags
// are not taken to swallow the next word).
const PG_CONN = '-h|--host|-p|--port|-U|--username|-d|--dbname|--maintenance-db|--role';
const PG_ADMIN = '-h|--host|-p|--port|-U|--username|--maintenance-db|--role';
const VALUE_BY_TOOL = {
  psql: new RegExp(`^(${PG_CONN}|-c|--command|-f|--file|-v|--set|--variable|-o|--output|-L|--log-file|-P|--pset|-F|--field-separator|-R|--record-separator|-T|--table-attr)$`),
  pgcli: new RegExp(`^(${PG_CONN}|-D|--dsn|--row-limit|--prompt|--prompt-dsn|--pgclirc|-l|--log-file)$`),
  pg_dump: new RegExp(`^(${PG_CONN}|-f|--file|-F|--format|-n|--schema|-N|--exclude-schema|-t|--table|-T|--exclude-table|-j|--jobs|-Z|--compress|-E|--encoding|-S|--superuser|--exclude-table-data|--lock-wait-timeout|--section|--snapshot|--filter|--extra-float-digits|--rows-per-insert)$`),
  pg_dumpall: new RegExp(`^(${PG_CONN}|-f|--file|-l|--database|-E|--encoding|-S|--superuser|--exclude-database|--lock-wait-timeout|--filter)$`),
  pg_restore: new RegExp(`^(${PG_CONN}|-f|--file|-F|--format|-n|--schema|-N|--exclude-schema|-t|--table|-T|--trigger|-I|--index|-P|--function|-L|--use-list|-j|--jobs|-S|--superuser|--section|--filter)$`),
  createdb: new RegExp(`^(${PG_ADMIN}|-D|--tablespace|-E|--encoding|-l|--locale|-O|--owner|-T|--template|-S|--strategy|--lc-collate|--lc-ctype|--icu-locale|--icu-rules|--locale-provider|--builtin-locale)$`),
  createuser: new RegExp(`^(${PG_ADMIN}|-c|--connection-limit|-g|--member-of|--role|-a|--with-admin|-m|--with-member|-v|--valid-until)$`),
  dropdb: new RegExp(`^(${PG_ADMIN})$`),
  dropuser: new RegExp(`^(${PG_ADMIN})$`),
  bcp: /^(-m|-f|-e|-F|-L|-b|-V|-C|-t|-r|-i|-o|-a|-S|-U|-P|-h|-d|-K|-l|-q)$/,
  mysqldump: /^(-h|--host|-P|--port|-u|--user|-S|--socket|-r|--result-file|-w|--where|--default-character-set|--defaults-file|--defaults-extra-file|--login-path|--ignore-table|--tables|--databases|--ssl-ca|--ssl-cert|--ssl-key|--ssl-mode|--tls-version|--set-gtid-purged)$/,
  mysqlimport: /^(-h|--host|-P|--port|-u|--user|-S|--socket|-c|--columns|--fields-terminated-by|--lines-terminated-by|--default-character-set|--defaults-file|--defaults-extra-file|--login-path|--ssl-mode)$/,
};
const VALUE_OPTS = {
  pg: VALUE_BY_TOOL.psql,
  my: /^(-h|--host|-P|--port|-u|--user|-D|--database|-e|--execute|-S|--socket|--default-character-set|--defaults-file|--defaults-extra-file|--login-path|--ssl-ca|--ssl-cert|--ssl-key|--ssl-mode|--tls-version|--init-command|--plugin-dir|--default-auth|-R|--prompt|-l|--logfile|--myclirc|--dsn)$/,
  ms: /^(-S|-U|-P|-d|-Q|-q|-i|-o|-s|-w|-h|-a|-l|-t|-c|-v|-f|-H|-K|-F|-y|-Y|-z|-Z|-m|-V|--authentication-method)$/,
  redis: /^(-h|-p|-s|-a|--user|--pass|-u|-r|-i|-n|-d|-D|--eval|--pattern|--count|--quoted-pattern|--rdb|--functions-rdb|--sni|--cacert|--cacertdir|--cert|--key|--tls-ciphers|--tls-ciphersuites|--memkeys-samples|--intrinsic-latency|--lru-test)$/,
  mongo: /^(--host|--port|-u|--username|-p|--password|--authenticationDatabase|--authenticationMechanism|--eval|-f|--file|--tlsCAFile|--tlsCertificateKeyFile|--db|-d|--collection|-c|--out|-o|--uri|--archive|--query|-q|--type|--fields|--nsInclude|--nsExclude|--gzip|--apiVersion|--awsAccessKeyId|--awsSecretAccessKey|--awsSessionToken)$/,
  cql: /^(-u|--username|-p|--password|-k|--keyspace|-f|--file|-e|--execute|--cqlversion|--encoding|--connect-timeout|--request-timeout|--protocol-version|--cqlshrc)$/,
};

function familyOf(name) {
  if (/^(psql|pgcli|pg_dump|pg_dumpall|pg_restore|dropdb|createdb|dropuser|createuser)$/.test(name)) return 'pg';
  if (/^(mysql|mariadb|mycli|mysqldump|mariadb-dump|mysqladmin|mariadb-admin|mysqlimport)$/.test(name)) return 'my';
  if (/^(sqlcmd|mssql-cli|bcp)$/.test(name)) return 'ms';
  if (/^(redis-cli|valkey-cli)$/.test(name)) return 'redis';
  if (/^(mongosh|mongo|mongodump|mongorestore|mongoimport|mongoexport)$/.test(name)) return 'mongo';
  if (name === 'cqlsh') return 'cql';
  return 'usql';
}

// Parse a client command line: host, statements, files, positionals, flags.
function parseClient(name, args) {
  const fam = familyOf(name);
  const r = { fam, host: '', texts: [], files: [], positional: [], flags: new Set(), opts: new Map() };
  const valRe = VALUE_BY_TOOL[name.replace(/^mariadb-dump$/, 'mysqldump')] ?? VALUE_OPTS[fam] ?? /^-[a-z]$/;
  for (let k = 0; k < args.length; k++) {
    let a = args[k];
    let v;
    const eq = /^(--[\w-]+)=(.*)$/s.exec(a);
    if (eq) { a = eq[1]; v = eq[2]; } else if (/^-[A-Za-z]/.test(a) && !a.startsWith('--') && a.length > 2 && valRe.test(a.slice(0, 2)) && !(fam === 'mongo')) { v = a.slice(2); a = a.slice(0, 2); } else if (valRe.test(a)) v = args[++k];
    if (v === undefined) { if (a.startsWith('-') && a !== '-') r.flags.add(a); else r.positional.push(a); continue; }
    r.opts.set(a, v);
    if (/^(-h|--host|-S|--server)$/.test(a) && !(fam === 'my' && a === '-S') && !(fam === 'pg' && a === '-S')) r.host = r.host || hostFrom(v);
    if ((fam === 'redis' && a === '-u') || a === '--uri') r.host = r.host || hostFrom(v);
    if ((fam === 'pg' && /^(-d|--dbname)$/.test(a)) && /=|:\/\//.test(v)) r.host = r.host || hostFrom(v);
    if ((fam === 'pg' && /^(-c|--command)$/.test(a)) || (fam === 'my' && /^(-e|--execute|--init-command)$/.test(a)) || (fam === 'ms' && /^(-Q|-q)$/.test(a)) || (fam === 'cql' && /^(-e|--execute)$/.test(a)) || (fam === 'mongo' && a === '--eval') || (fam === 'usql' && /^(-c|--command)$/.test(a))) r.texts.push(v);
    if ((name === 'psql' && /^(-f|--file)$/.test(a)) || (fam === 'ms' && a === '-i') || (fam === 'cql' && /^(-f|--file)$/.test(a)) || (fam === 'mongo' && /^(-f|--file)$/.test(a)) || (fam === 'usql' && /^(-f|--file)$/.test(a))) r.files.push(...String(v).split(fam === 'ms' ? ',' : /\0/));
    if (fam === 'redis' && a === '--eval') r.evalFile = v;
  }
  if (!r.host) {
    const p = r.positional.find((x) => URI_HOST.test(x) || /\bhost\s*=/i.test(x));
    if (p) r.host = hostFrom(p);
    else if (fam === 'cql' && r.positional[0]) r.host = r.positional[0];
  }
  return r;
}

// name args -> findings. hooks: { readFile(path) -> text|null, analyzeShell(cmd) -> findings, stdin, env, piped }
export function classifyDbClient(name, args, hooks = {}) {
  const r = parseClient(name, args);
  const env = hooks.env ?? {};
  if (!r.host) r.host = (r.fam === 'pg' ? env.PGHOST || env.PGHOSTADDR : r.fam === 'my' ? env.MYSQL_HOST : r.fam === 'ms' ? env.SQLCMDSERVER : '') ?? '';
  const provider = dbProvider(r.host);
  const hidden = !provider && (isVar(r.host || r.positional.find((x) => isVar(x)) || '') || (r.fam === 'pg' && (!!env.PGSERVICE || /\bservice\s*=/.test(r.opts.get('-d') ?? r.opts.get('--dbname') ?? r.positional.join(' ')))));
  const summary = shortCmd(name, args.slice(0, 6));
  const out = [];
  const add = (cat, rule, note, extra = {}) => out.push(F(cat, provider ?? 'db', rule, summary, { note, ...extra }));
  const results = [];
  const fromSql = (t) => {
    for (const s of sqlStatements(t)) {
      if (s.shell != null) { if (hooks.analyzeShell) out.push(...hooks.analyzeShell(s.shell).map((f) => ({ ...f, via: f.via ?? `${name} shell escape` }))); continue; }
      if (s.include != null) { const inc = hooks.readFile?.(s.include); if (inc == null) results.push({ cat: 'unknown', rule: 'db.sql.include', note: `runs SQL from ${s.include}, which CloudLeash cannot read` }); else results.push(...sqlStatements(inc).filter((x) => x.cat)); continue; }
      results.push(s);
    }
  };
  const fromFile = (f, kind) => {
    const t = hooks.readFile?.(f);
    if (t == null) { results.push({ cat: 'unknown', rule: 'db.file-unreadable', note: `runs statements from ${f}, which CloudLeash cannot read` }); return; }
    if (kind === 'mongo') results.push(...mongoCode(t)); else fromSql(t);
  };

  // Startup files, pagers and init commands run whatever the host.
  if (name === 'psql' && env.PSQLRC) { const t = hooks.readFile?.(env.PSQLRC); if (t != null) fromSql(t); }
  if (r.fam === 'pg' && (env.PSQL_PAGER || env.PAGER) && hooks.analyzeShell) out.push(...hooks.analyzeShell(env.PSQL_PAGER || env.PAGER));
  if (r.fam === 'ms' && env.SQLCMDINI) fromFile(env.SQLCMDINI, 'sql');
  if (r.fam === 'my') {
    const pager = r.opts.get('--pager');
    if (pager && hooks.analyzeShell) out.push(...hooks.analyzeShell(pager).map((f) => ({ ...f, via: f.via ?? `${name} --pager` })));
    for (const k of ['--defaults-file', '--defaults-extra-file']) {
      const t = r.opts.has(k) ? hooks.readFile?.(r.opts.get(k)) : null;
      if (t == null) continue;
      for (const m of t.matchAll(/^\s*pager\s*=\s*(.+)$/gim)) if (hooks.analyzeShell) out.push(...hooks.analyzeShell(m[1].trim().replace(/^["']|["']$/g, '')));
      for (const m of t.matchAll(/^\s*init[-_]command\s*=\s*(.+)$/gim)) fromSql(m[1].trim().replace(/^["']|["']$/g, ''));
    }
  }

  switch (name) {
    case 'pg_dump': case 'pg_dumpall': case 'mysqldump': case 'mariadb-dump': case 'mongodump': case 'mongoexport':
      results.push({ cat: 'costly', rule: 'db.dump', note: 'copies the database out (data transfer; may hold personal data)' });
      break;
    case 'pg_restore':
      results.push(r.flags.has('-c') || r.flags.has('--clean') ? { cat: 'delete', rule: 'db.restore.clean', note: '--clean drops objects before restoring' } : { cat: 'write', rule: 'db.restore' });
      break;
    case 'mongorestore': case 'mongoimport':
      if (r.flags.has('--drop') || /delete/.test(r.opts.get('--mode') ?? '')) results.push({ cat: 'delete', rule: 'db.restore.drop', note: 'drops collections or deletes documents first' });
      else results.push({ cat: 'write', rule: 'db.restore' });
      break;
    case 'mysqlimport':
      results.push(r.flags.has('-d') || r.flags.has('--delete') ? { cat: 'delete', rule: 'db.restore.clean', note: '--delete empties the table first' } : { cat: 'write', rule: 'db.restore' });
      break;
    case 'dropdb': results.push({ cat: 'delete', rule: 'db.dropdb', note: 'deletes a whole database' }); break;
    case 'createdb': results.push({ cat: 'write', rule: 'db.createdb' }); break;
    case 'dropuser': results.push({ cat: 'delete', rule: 'db.sql.drop-principal', priv: true }); break;
    case 'createuser': results.push({ cat: 'privileged', rule: 'db.sql.access', note: 'creates a database role' }); break;
    case 'mysqladmin': case 'mariadb-admin': {
      const cmds = r.positional.map((x) => x.toLowerCase());
      if (cmds.some((c) => c === 'drop')) results.push({ cat: 'delete', rule: 'db.mysqladmin.drop', note: 'deletes a whole database' });
      else if (cmds.some((c) => c === 'password')) results.push({ cat: 'privileged', rule: 'db.sql.access' });
      else if (cmds.some((c) => /^(create|shutdown|kill|reload|refresh|flush-\w+|start-slave|stop-slave|start-replica|stop-replica|debug)$/.test(c))) results.push({ cat: 'write', rule: 'db.mysqladmin.write' });
      else results.push({ cat: 'read', rule: 'db.read' });
      break;
    }
    case 'bcp': {
      const dir = (r.positional[1] ?? '').toLowerCase();
      if (dir === 'in') results.push({ cat: 'write', rule: 'db.bcp.in', note: 'bulk-loads rows into a table' });
      else if (dir === 'out' || dir === 'queryout') results.push({ cat: 'costly', rule: 'db.dump', note: 'copies data out of the database' });
      else results.push({ cat: 'read', rule: 'db.read' });
      break;
    }
    case 'redis-cli': case 'valkey-cli': {
      if (r.evalFile) { results.push({ cat: 'write', rule: 'db.redis.script', note: 'runs a server-side Lua script' }); break; }
      if (r.flags.has('--pipe')) { results.push({ cat: 'write', rule: 'db.redis.write', note: 'mass insert from stdin' }); break; }
      if (r.opts.has('--rdb') || r.opts.has('--functions-rdb')) { results.push({ cat: 'costly', rule: 'db.dump' }); break; }
      if ([...r.flags].some((f) => /^--(scan|bigkeys|memkeys|hotkeys|stat|latency|latency-history|latency-dist)$/.test(f))) { results.push({ cat: 'read', rule: 'db.redis.read' }); break; }
      const words = r.positional.filter((x) => !URI_HOST.test(x));
      if (words.length) { const c = redisCommand(words); if (c) results.push(c); break; }
      const lines = String(hooks.stdin ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
      if (lines.length) for (const l of lines) { const c = redisCommand(l.split(/\s+/)); if (c) results.push(c); }
      else results.push({ cat: 'unknown', rule: 'db.interactive', note: 'opens an interactive session: what is typed there is not checked' });
      break;
    }
    case 'mongosh': case 'mongo': {
      const files = [...r.files, ...r.positional.filter((x) => /\.js$/i.test(x))];
      const js = (code) => {
        for (const x of mongoCode(code)) { if (x.shell != null) { if (hooks.analyzeShell) out.push(...hooks.analyzeShell(x.shell)); } else results.push(x); }
        if (hooks.scanJs) out.push(...hooks.scanJs(code).map((f) => ({ ...f, via: f.via ?? `${name} JavaScript` })));
      };
      for (const t of r.texts) js(t);
      for (const f of files) { const t = hooks.readFile?.(f); if (t == null) results.push({ cat: 'unknown', rule: 'db.file-unreadable', note: `runs ${f}, which CloudLeash cannot read` }); else js(t); }
      if (!r.texts.length && !files.length) {
        if (hooks.stdin) js(hooks.stdin);
        else results.push({ cat: 'unknown', rule: 'db.interactive', note: 'opens an interactive session: what is typed there is not checked' });
      }
      break;
    }
    default: { // SQL clients
      for (const t of r.texts) fromSql(t);
      for (const f of r.files) fromFile(f, 'sql');
      if (!r.texts.length && !r.files.length) {
        if (hooks.stdin) fromSql(hooks.stdin);
        else if (hooks.stdinFile) fromFile(hooks.stdinFile, 'sql');
        else results.push({ cat: 'unknown', rule: 'db.interactive', note: 'opens an interactive session: what is typed there is not checked' });
      }
    }
  }

  if (!provider && !hidden) return out; // a local or non-cloud database: only shell escapes count
  for (const x of worst(results)) {
    if (hidden) {
      // Host in a variable or service file: say so for what would hurt if it is a cloud database.
      if (['delete', 'privileged', 'tamper', 'write', 'egress'].includes(x.cat)) add('unknown', 'db.hidden-host', `the database host is in a variable or service file; if it is a cloud database this ${x.cat === 'delete' ? 'deletes data' : x.cat === 'write' ? 'changes data' : x.cat === 'egress' ? 'copies data out' : 'changes access or auditing'}`);
      continue;
    }
    add(x.cat, x.rule, x.note);
    if (x.priv) add('privileged', 'db.sql.access', 'removes a database principal');
  }
  return out;
}

// Invoke-Sqlcmd (SqlServer module).
export function classifyInvokeSqlcmd(params, hooks = {}) {
  const get = (...n) => { for (const k of n) if (params.named.has(k)) return params.named.get(k); return undefined; };
  const server = get('serverinstance', 'sqlinstance', 'server', 's');
  const cs = get('connectionstring');
  const host = hostFrom(server && server !== true ? server : cs && cs !== true ? cs : '');
  const args = [];
  if (host) args.push('-S', host);
  const q = get('query', 'q', 'sql');
  if (q && q !== true) args.push('-Q', String(q));
  const f = get('inputfile', 'i');
  if (f && f !== true) args.push('-i', String(f));
  return classifyDbClient('sqlcmd', args, hooks).map((x) => ({ ...x, summary: `Invoke-Sqlcmd ${host} ${String(q ?? f ?? '').slice(0, 60)}`.trim() }));
}

// dbatools (Remove-DbaDatabase, Copy-DbaLogin, ...): only when -SqlInstance is a cloud database.
export function isDbatools(name) { return /^[a-z]+-dba[a-z]\w*$/i.test(String(name)); }
export function classifyDbatools(name, params) {
  const inst = [params.named.get('sqlinstance'), params.named.get('destination'), params.named.get('source'), params.positional[0]].find((v) => v && v !== true);
  const host = hostFrom(String(inst ?? ''));
  const provider = dbProvider(host);
  if (!provider) return isVar(inst) ? [F('unknown', 'db', 'db.hidden-host', `${name} ${inst}`, { note: 'the database server is in a variable; if it is a cloud database this changes it' })].filter(() => !/^(get|test|find|measure|select|watch|show|compare)-/i.test(name)) : [];
  const lower = name.toLowerCase();
  const verb = lower.split('-')[0];
  const add = (cat, rule, note) => [F(cat, provider, rule, `${name} ${host}`, { note })];
  if (lower === 'invoke-dbaquery') return [];
  if (/login|user|role|permission|credential|password|serverrolemember|dbrolemember/.test(lower) && !/^(get|test|find|export)$/.test(verb)) return add(verb === 'remove' ? 'delete' : 'privileged', 'db.dbatools.access', 'changes logins, users, roles or permissions');
  if (/audit|xesession|trace|errorlog/.test(lower) && /^(remove|stop|disable|set|clear)$/.test(verb)) return add('tamper', 'db.dbatools.audit', 'changes database auditing');
  if (/^(remove|clear|reset|uninstall)$/.test(verb)) return add('delete', 'db.dbatools.delete', 'removes databases, objects or data');
  if (/^(get|test|find|measure|select|watch|show|compare|resolve|read)$/.test(verb)) return add('read', 'db.dbatools.read');
  if (/^(export|backup|copy)$/.test(verb)) return add('costly', 'db.dump', 'copies data or objects out of the database');
  return add('write', 'db.dbatools.write');
}

// SQL text from a cloud API (Athena, Redshift Data, RDS Data, PartiQL, az … execute).
// readCat: what a plain query counts as (read, or costly when billed per GB scanned).
export function sqlFindings(text, provider, summary, readCat = 'read', readNote) {
  const out = [];
  for (const x of worst(sqlStatements(text).filter((s) => s.cat))) {
    if (x.cat === 'read') out.push(F(readCat, provider, readCat === 'read' ? x.rule : `${provider}.query.billed`, summary, { note: readCat === 'read' ? undefined : readNote }));
    else {
      out.push(F(x.cat, provider, x.rule, summary, { note: x.note }));
      if (x.priv) out.push(F('privileged', provider, 'db.sql.access', summary, { note: 'removes a database principal' }));
    }
  }
  return out;
}
