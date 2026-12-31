# T-24 — Local databases accepting passwordless connections

ATT&CK: T1552.001 (Unsecured Credentials: Credentials in Files). Package:
`checks/pkg/dbconfig`.

## What it looks for
Local database servers configured to accept a local connection with **no password**. The
check reads configuration files and `/proc` only and **never connects to a database**.

1. **PostgreSQL `pg_hba.conf` `trust` rules that a connection can reach.** Searched in
   `/etc/postgresql/<ver>/<cluster>/`, `/var/lib/pgsql/data`, `/var/lib/pgsql/<ver>/data`,
   `/var/lib/postgres/data`, **plus the `pg_hba.conf` of every running cluster**, derived
   from each `postgres`/`postmaster` command line (`-D <datadir>`, `-p <port>`, `-k
   <sockdir>`, `-c hba_file=`, `-c config_file=`, the `--name=value` forms, `PGDATA` from
   its environment) and its `postgresql.conf` (`hba_file`, `data_directory`, `port`,
   `unix_socket_directories`, following `include`/`include_dir`). A custom data directory
   or non-default port (e.g. `initdb -D /srv/pgdata`, `-p 5433`) is therefore covered, and
   the `psql` in the exploit names the cluster's socket directory and port. **`include`,
   `include_if_exists` and `include_dir` inside `pg_hba.conf` are expanded in place** (PG16;
   relative to the including file's directory, `include_dir` taking its `*.conf` files in
   name order, nesting capped at 10): a trust rule in an included file is evaluated in
   first-match-wins order with the rest, and the finding's path is the file the rule is
   written in. An included file that exists but cannot be read is noted and never counts as
   covering a later trust rule. When a running cluster's `pg_hba.conf` itself cannot be read
   (data directories are `0700 postgres`, so a non-root scan sees nothing), the cluster is
   reported **LOW, unconfirmed** with a `psql ... select current_user` confirm — see
   *Unconfirmed* below. Parsing follows the record format: `local DB USER METHOD`,
   `host* DB USER ADDRESS METHOD`, and the `ADDRESS NETMASK` form; comma lists are split.
   pg_hba is **first-match-wins**, so a `trust` rule is dropped for a user when an earlier
   rule of a covering type, database set, user set and address matches the same
   connections. `all` does not match `replication`. Group (`+role`) and file (`@file`)
   entries are not resolved and never count as covering, so the trust rule is kept.
   - Addresses are compared as sets: an earlier CIDR covers a later one
     when it contains it (`127.0.0.0/8` covers `127.0.0.1/32`; host bits are masked as
     PostgreSQL does; the `ADDRESS NETMASK` form is converted to a prefix). IPv4 and IPv6
     entries never cover each other (an IPv4-mapped `::ffff:` entry is IPv6). `all` covers
     everything. `samehost` is known to cover only `127.0.0.1/32` and `::1/128`, and
     `samenet` only addresses inside `127.0.0.0/8` and `::1/128` (other interface addresses
     are not read); `samenet` covers `samehost`. Host names cover only the same name.
     Anything undecidable (a host name against a CIDR, a non-contiguous netmask, `all`
     after a CIDR) keeps the trust rule reachable.
   - **Reachable from this host at all.** A local client's source address is
     always one of the host's own addresses (an unprivileged user can bind any of them),
     so a `host*` rule counts only if its address overlaps `127.0.0.0/8`, `::1`, or a
     local address - the `LOCAL` routes of `/proc/net/fib_trie` and the addresses in
     `/proc/net/if_inet6`. `host all all 10.50.0.0/16 trust` on a host with no address
     there is quiet. `all`, `samehost`, `samenet` and host names stay reachable; if the
     address tables cannot be read, every address is kept.
   - `hostgssenc` needs a GSSAPI-encrypted session (a Kerberos ticket the server accepts)
     and a `clientcert=verify-ca|verify-full` option needs a client certificate: neither
     is passwordless for an arbitrary local user, so neither is reported.
   - `hostssl` matches only SSL connections. `ssl` (default `off`) is read from
     `postgresql.conf` beside `pg_hba.conf` (RHEL data directory; Debian config
     directory), following `include`, `include_if_exists`, `include_dir` and the data
     directory's `postgresql.auto.conf` (ALTER SYSTEM). `ssl = off` → quiet; when a file
     that could set it is missing or unreadable the rule is kept with `; hostssl matches
     only SSL connections and ssl = on could not be confirmed (postgresql.conf missing or
     unreadable)`.
   - A quoted keyword (`"all"`, `"replication"`, ...) is a literal database or role name,
     not the keyword: `local "all" all peer` does not shadow a later `local all all trust`.
   - Superuser access: the rule names `all` or `postgres` **and** `postgres` is not matched
     by an earlier rule. A superuser can run `COPY ... TO PROGRAM` (code execution as the
     postgres OS user).
   - A `replication`-only trust rule: replication access (copy the cluster with
     `pg_basebackup`).
2. **Redis/Valkey default user enabled with no password.** Reads `/etc/redis/redis.conf`,
   `/etc/redis.conf`, `/etc/valkey/valkey.conf`, the per-instance layouts
   `/etc/redis/*.conf`, `/etc/valkey/*.conf`, `/etc/redis-*.conf`, `/etc/valkey-*.conf`
   (Sentinel configs excluded), plus one level of `include` and the `aclfile`.
   - **Each config is paired with the server(s) that actually use it, not an arbitrary
     running server.** Redis rewrites its process title to the listen address
     (`/usr/bin/redis-server 127.0.0.1:6380`), so the config path is usually gone from
     `/proc/<pid>/cmdline`; it is recovered from the running service's systemd unit
     (`/proc/<pid>/cgroup` → the unit's effective `ExecStart`, drop-ins and `redis@`
     template instances resolved), from an intact `argv` when the title was not rewritten,
     or by matching the config's `port`/`unixsocket` against the port in the process title.
     A config that no running server uses is **inert** (LOW); the most privileged server
     that uses a config decides its severity, so a stock non-root server on 6379 is no
     longer blamed on a second root instance.
   - **Command-line-only servers.** A server started with options and no config file
     (`redis-server --port 6381 --bind 127.0.0.1 ...`) is evaluated from those options
     (defaults plus the `--option value` list). When the title rewrite has hidden the
     options and no config can be matched, it is reported **LOW, unconfirmed** with a
     `redis-cli -p <port> ping / CONFIG GET requirepass` confirm — see *Unconfirmed*.
   The default user (the identity of an unauthenticated client) starts enabled
   with `nopass` and all commands; `requirepass` (non-empty) and `user default` rules are
   applied in order with ACL SETUSER semantics: `on`/`off`, `nopass`, `>pw`/`#hash` (clears
   nopass), `resetpass`, `reset`, `+@all`/`allcommands`, `-@all`/`nocommands`. Reported only
   when the default user ends enabled, without a password, and able to run commands.
   `protected-mode no` or a non-loopback `bind` is noted.
   - **Another local user must be able to connect at all.** TCP
     (`port`, default 6379) is open to every local user over loopback - `protected-mode`
     turns away only non-loopback clients, so it does not change the local answer; a
     `tls-port` counts only with `tls-auth-clients no|optional` (the default `yes` demands a
     client certificate). With `port 0` and no such TLS listener, only the `unixsocket`
     remains: the live socket's real mode and owner decide when it exists (write permission
     on the socket plus search permission on every directory above it, via the shared
     reachability rules; the server account itself and empty/admin groups do not count);
     with no live socket only a world-writable `unixsocketperm` counts (unset means the
     server's umask, which leaves other users out on stock services). No listener reachable
     by another user → quiet. When only the socket is reachable, the `who:` line names the
     users who can reach it and the evidence says `TCP is disabled; reachable through Unix
     socket ...`.
   - **Root claim.** A root-run server with an unauthenticated default user is
     root code execution only if CONFIG SET dir/dbfilename or MODULE LOAD is allowed.
     Since Redis 7.0 `enable-protected-configs` and `enable-module-command` default to `no`
     and refuse them (checked live on `redis:7-alpine`). HIGH ("-> root") is claimed only
     when the config sets either to `yes`/`local`, or the server is known to be < 7: the
     installed package version, from the Debian `dpkg` status or, on RPM hosts, from
     `rpm -qf --qf '%{VERSION}' /usr/bin/redis-server` (a read-only RPM-database query under
     the probe command timeout; nothing of the server is executed), used only when
     `/proc/<pid>/exe` — or, for another user's process whose `exe` link is unreadable, the
     executable path in the process title — is `/usr/bin/redis-server`. Valkey (forked from
     Redis 7.2) has the 7.x defaults. Otherwise the finding is MEDIUM unauthenticated access
     and the effect says why root is not claimed. The RPM lookup fixes the earlier miss
     where a root Redis 6.2 on an EL host was reported "version unknown" (MEDIUM, no root
     claimed) although `CONFIG SET dir /root` in fact succeeds.
3. **MongoDB `mongod` with access control off.** `mongod` accepts unauthenticated local
   connections — any local user is a database administrator (`listDatabases`, read/write
   every collection, create users) — unless access control is on. The config
   (`/etc/mongod.conf` by default, or the `-f`/`--config` file of a running `mongod`; a
   block-mapping YAML subset is parsed to dotted keys) and the command line are read:
   access control is **on** with `security.authorization: enabled`, a
   `security.keyFile`/x509 cluster auth, or `--auth`; **off** with `--noauth`, an explicit
   `disabled`, or nothing set (the default). `security.transitionToAuth: true` accepts
   unauthenticated clients, so it is treated as off. Severity is **MEDIUM** (database
   administrator as the `mongod` OS user); when `mongod` runs as **root** it is noted in
   the effect, but no known MongoDB command turns this into OS code execution, so root is
   not claimed. A `/etc/mongod.conf` no running `mongod` uses is **inert** (LOW); a running
   `mongod` whose config cannot be read is **LOW, unconfirmed** with a `mongosh ...
   listDatabases` confirm. The check never connects.
4. **MySQL/MariaDB `skip-grant-tables`.** Any local user connects as `root@localhost`.
   Option files are read the way the server reads them:
   - **Files:** only the server's default files, `/etc/my.cnf` then `/etc/mysql/my.cnf`,
     and what they pull in with `!include FILE` / `!includedir DIR` (`*.cnf`, name order),
     at the point of the directive. A directory is never read on its own: RHEL's
     `/etc/my.cnf` includes `/etc/my.cnf.d` and Debian/Ubuntu's `/etc/mysql/my.cnf`
     includes `conf.d` and `mysql.conf.d`/`mariadb.conf.d`, so `/etc/my.cnf.d` on Ubuntu
     (or with no `my.cnf` at all) is not read and not reported. If a default file exists
     but the scanner cannot read it, its distribution's stock directories are assumed
     and any hit is **LOW, unconfirmed**.
   - **Groups:** `[mysqld]`, `[server]`, `[mysqld-X.Y]` (MySQL and MariaDB), plus MariaDB's
     `[mariadb]`, `[mariadbd]`, `[mariadb-X.Y]`, `[mariadbd-X.Y]`, `[client-server]`,
     `[galera]`. `[mysqld_safe]` (not passed to the server), `[embedded]` (the embedded
     library) and client groups are ignored.
   - **Server flavour and version** are read without executing anything: Debian packages
     `mysql-server-core-X.Y` / `mariadb-server-core[-X.Y]`, the data directory's
     `mysql_upgrade_info`, a `mariadbd` binary or process. Disagreeing sources mean
     unknown. A running `mariadbd` settles MariaDB for that instance. On a known MySQL host
     the MariaDB-only groups are ignored.
   - **Version groups** (`[mysqld-5.7]`, `[mariadb-10.6]`) take part only when the server
     version is known and matches (MySQL 8.0 ignores `[mysqld-5.7]`). With the version
     unknown they are left out of the evaluation, and if one would change the outcome -
     enable it, or turn off a `[mysqld]` setting - the finding is **LOW, unconfirmed**
     (`[mysqld-5.7] is read only by server version 5.7, and the server version is
     unknown`).
   - **Values (my_getopt rules):** `-`/`_` are interchangeable and a `loose-` prefix is
     ignored. No value, `1`, `ON` or `TRUE` (any case, quotes and a trailing `#` comment
     stripped) enable it; `0`, `OFF`, `FALSE` disable it. Any other value (`yes`, `no`) is
     invalid: MySQL warns and ignores the option, so the earlier value stays (still ON
     after an earlier ON); MariaDB warns and sets it OFF. With the flavour unknown, an
     invalid value after an ON is **LOW, unconfirmed**; with nothing enabled before it,
     it is OFF either way. `enable-skip-grant-tables` enables;
     `disable-`/`skip-skip-grant-tables` disable. Settings are applied in read order and
     **the last one wins**; the finding names the file and group of the deciding line.
   - A running `mysqld`/`mariadbd` whose command line has `--skip-grant-tables` (the
     password-reset procedure left running) is reported from `/proc/<pid>/cmdline`, with
     the same value rules (`--skip-grant-tables=OFF` is quiet; the last setting wins).
   - **Per running server:** each running `mysqld`/`mariadbd` is evaluated with its own
     option files: `--defaults-file=X` means only X (and its includes),
     `--defaults-extra-file=Y` is read after the default files, `--no-defaults` reads
     none. Its command line is applied last, so `--skip-grant-tables=0` overrides an
     option file. With no server running, the default files are evaluated (inert, LOW).
5. **MySQL/MariaDB running as OS root (`uid 0`) — UDF to OS root.** A running
   `mysqld`/`mariadbd` whose process (`/proc/<pid>`) is owned by `uid 0` is a
   privilege-escalation primitive: a DB account holding `FILE` and `CREATE FUNCTION` can
   write a shared object into `plugin_dir` with `SELECT ... INTO DUMPFILE` and load it with
   `CREATE FUNCTION ... SONAME`, running code as the server's OS user — root. The packaged
   services run as the `mysql` user (systemd `User=mysql`, or `--user=mysql`), so `uid 0`
   is the anomaly. The check **never connects** and so never asserts a specific account
   exists; it reports the primitive, naming the actor as the DB account, not an arbitrary
   local user.
   - **Gated on `secure_file_priv`**, which decides whether a `FILE` write can reach
     `plugin_dir` (verified live). The effective value is read from the server
     option groups and the command line (last applicable wins, version groups honoured):
     empty ⇒ **open**; a directory that does not contain `plugin_dir`, or `NULL` ⇒
     **restricted** (the UDF write is blocked, quiet). When not set in any config, the
     **compiled default is build-dependent and cannot be read statically**: RHEL MariaDB
     10.11 defaults to empty (open — a root `INTO DUMPFILE` succeeded live), Debian/Ubuntu
     MariaDB 10.11 to `NULL` (restricted — `@@secure_file_priv` is NULL, set by no config
     file), MySQL >= 5.7 packages to `/var/lib/mysql-files` (restricted, confirmed on MySQL
     8.0.46), MySQL <= 5.5 to empty (open). So an unset `secure_file_priv` is taken as:
     MySQL >= 5.7 restricted, MySQL <= 5.5 open, and **MariaDB / MySQL 5.6 / unknown
     flavour or version ⇒ unknown → LOW, unconfirmed** (never assumed open).
   - **Severity.** Root server + an open FILE path, no auth bypass ⇒ **MEDIUM**, actor
     `a MySQL account with the FILE and CREATE FUNCTION privileges -> OS root`. Root server +
     a confirmed `skip-grant-tables` + an open FILE path ⇒ the skip-grant finding is
     escalated to **CRITICAL** `any local user -> OS root` (authentication and privilege
     checks are off, so any local user is that FILE-privileged account). Root server + an
     unknown default ⇒ **LOW, unconfirmed**. Restricted `secure_file_priv` blocks the UDF
     write, so the posture is quiet and a co-occurring `skip-grant-tables` stays **HIGH**
     (full DB control, UDF path noted as blocked). The `plugin_dir` named in the finding is
     the configured value or the flavour's package default (`/usr/lib64/mariadb/plugin`,
     `/usr/lib/mysql/plugin`).
   - A local user who can write `plugin_dir` directly gains nothing by that write alone:
     loading the UDF still needs a DB account, so this is not reported as a path on its own
     (LESSONS-LEARNED sections 6-7). The posture needs a live process (the `uid` is read
     from `/proc`); a configured-but-not-running server has no root-UDF finding.

A configuration finding whose server process (`postgres`/`postmaster`,
`redis-server`/`valkey-server`, `mysqld`/`mariadbd`) is not running is inert and reported
**LOW**; it becomes reachable when the service starts. The effect line then ends with
` - inert while no PostgreSQL server is running (none is)`, `... no
redis-server/valkey-server is running (none is)` or `... no mysqld/mariadbd is running
(none is)`. "Running" is any process with that `comm` in `/proc` (host-wide); under
`hidepid` a low-privileged scan cannot see the server and reports LOW.

## Unconfirmed (LOW)

A server that is **running and listening locally** but whose configuration the scanning
user cannot read is reported **LOW, unconfirmed** rather than dropped — on EL9 `/etc/redis`
is `0750 redis:root` and PostgreSQL/own data directories are `0700`, so an unprivileged
scan reads nothing although the user can in fact connect with no password. The scanner
**never opens a network connection** to find out (it only reads files and `/proc`); instead
the finding carries a `confirm:` command the reader can run:

- Redis/Valkey (config unreadable, or command-line-only with the options hidden):
  `redis-cli -p <port> ping; redis-cli -p <port> CONFIG GET requirepass` (a root server
  also states that `CONFIG SET dir` would be code execution as root, version permitting).
- PostgreSQL (cluster `pg_hba.conf` unreadable): `psql -w -h <sockdir> -p <port> -U
  postgres -tc 'select current_user'` and the TCP form — a row with no password prompt is a
  trust rule.
- MongoDB (config unreadable): `mongosh --quiet [--port N] --eval
  'db.adminCommand({listDatabases:1}).ok'`.

## Not reported

Each of these is described under "What it looks for"; this section collects them.

- **Anything that needs a database connection.** The check never connects, so it never
  confirms that a particular account exists or tries a login.
- **PostgreSQL rules no connection can reach:**
  - a `trust` rule shadowed by an earlier rule that covers the same connections
    (first match wins);
  - a `host*` rule whose address can never be a local source address on this host;
  - `hostgssenc` rules and rules with `clientcert=verify-ca|verify-full` (neither is
    passwordless for an arbitrary local user);
  - `hostssl` rules when `ssl = off`.
- **Redis/Valkey servers that are not open to another local user:** a default user that is
  disabled, has a password, or cannot run commands; and a server with `port 0` and no
  listener another user can reach (no reachable Unix socket, no TLS port that accepts
  clients without a certificate); and a config file no running server uses (inert, LOW).
- **MongoDB with access control on:** `security.authorization: enabled`, a `keyFile`/x509
  cluster auth, or `--auth` (and no `transitionToAuth: true`), and a config no running
  `mongod` uses (inert, LOW).
- **MySQL/MariaDB settings the server does not apply:**
  - option files the server does not read, such as `/etc/my.cnf.d` when no default file
    includes it (Ubuntu, or no `my.cnf` at all);
  - the `[mysqld_safe]`, `[embedded]` and client groups, version groups for another server
    version, and MariaDB-only groups on a known MySQL host;
  - `skip-grant-tables` set to `0`, `OFF` or `FALSE`, or turned off by a later setting
    (the last one wins), including `--skip-grant-tables=OFF` on a server's command line.
- **The root-UDF path when it cannot work:** a restricted `secure_file_priv` (a directory
  that does not contain `plugin_dir`, `NULL`, or the MySQL 5.7+ default), a server that is
  configured but not running, and a local user who can write `plugin_dir` but has no
  database account to load the library.

Reported, but only as **LOW**:
- any configuration finding whose server process is not running (inert);
- the unconfirmed cases in the Severity table (an assumed include, a version group of
  unknown applicability, an invalid value with the flavour unknown, an unset
  build-dependent `secure_file_priv`, an unreadable `aclfile`).

## Severity
| Condition | Severity |
|---|---|
| Reachable pg_hba `trust` with superuser access | HIGH |
| Reachable pg_hba `trust` for other roles, or replication-only | MEDIUM |
| Running cluster whose `pg_hba.conf` cannot be read by the scanner | LOW, unconfirmed |
| MongoDB `mongod` running with access control off (`security.authorization` not enabled, no keyFile/`--auth`) | MEDIUM (database admin as the `mongod` user; root noted, not claimed, when `mongod` runs as root) |
| Running `mongod`/`redis` whose config the scanner cannot read, or a Redis server started with hidden command-line options | LOW, unconfirmed |
| Unauthenticated Redis/Valkey, server running as root, all commands, and CONFIG SET dir / MODULE LOAD allowed (known < 7, or enabled in the config) | HIGH |
| Unauthenticated Redis/Valkey otherwise (non-root server, restricted commands, >= 7 or unknown version with default protected configs) | MEDIUM |
| Redis `aclfile` set but unreadable by the scanner | LOW, unconfirmed |
| `skip-grant-tables` in a server group, server running; or on a running server's command line | HIGH |
| `skip-grant-tables` on a running server as `uid 0` with an open FILE path to `plugin_dir` (secure_file_priv empty) | CRITICAL (any local user -> OS root) |
| Running `mysqld`/`mariadbd` as `uid 0`, no auth bypass, with an open FILE path to `plugin_dir` | MEDIUM (a FILE+CREATE FUNCTION account -> OS root) |
| Running `mysqld`/`mariadbd` as `uid 0` whose default secure_file_priv is build-dependent and unset (MariaDB, MySQL 5.6, unknown flavour/version) | LOW, unconfirmed |
| `skip-grant-tables` found only through an assumed include (default file unreadable), decided by a version group of unknown applicability, or followed by an invalid value with the flavour unknown | LOW, unconfirmed |
| Running `mysqld`/`mariadbd` as `uid 0` with a restricted secure_file_priv (dir outside `plugin_dir`, or `NULL`, or MySQL >= 5.7 default) | not reported (FILE write cannot reach `plugin_dir`) |
| Any of the above (config-group / skip-grant) with its server not running | LOW (inert) |

## Expected output
```
[!] /etc/postgresql/14/main/pg_hba.conf has a reachable passwordless trust rule: "local all all trust" (rule 1 of 2)
      severity: HIGH
      effect: connect as the postgres superuser with no password, then run COPY ... TO PROGRAM for code execution as the postgres OS user
      who:    any local user -> PostgreSQL superuser (code execution as the postgres OS user)
      abuse:  replace 'trust' with 'scram-sha-256' (or 'peer' for local) in /etc/postgresql/14/main/pg_hba.conf and reload PostgreSQL
      confirm:  grep -nE '^[^#].*trust' '/etc/postgresql/14/main/pg_hba.conf'
      exploit:  psql -U postgres -tc 'select current_user'   # connects with no password; then COPY ... TO PROGRAM runs code as the postgres OS user
[!] /etc/redis/redis.conf leaves the default user enabled with no password (no requirepass, no ACL password)
      severity: HIGH
      effect: connect to the unauthenticated server (PID 812, redis-server running as root) and use CONFIG SET dir/dbfilename or MODULE LOAD for code execution as root
      who:    any local user -> root (via the Redis server)
      abuse:  set a strong requirepass (or an ACL password for the default user) in /etc/redis/redis.conf and run the server as a non-root user
      confirm:  redis-cli -h 127.0.0.1 CONFIG GET requirepass   # empty value = no auth
      exploit:  redis-cli -h 127.0.0.1 ping   # PONG with no AUTH; then CONFIG SET dir / dbfilename writes an SSH key or cron job as the redis user
[!] /proc/1430/cmdline running mysqld (PID 1430) was started with --skip-grant-tables, which disables all authentication
      severity: HIGH
      effect: connect to MySQL with no password as root@localhost (full database control, and FILE/UDF code execution as the server's OS user)
      who:    any local user -> MySQL root@localhost
      abuse:  restart mysqld without --skip-grant-tables
      confirm:  grep -n skip-grant-tables '/proc/1430/cmdline'
      exploit:  mysql -u root -e 'SELECT current_user()'   # connects with no password; full control, and FILE/UDF code execution as the server's OS user
[!] /proc/60167/cmdline mariadbd (PID 60167) runs as root (uid 0) and secure_file_priv is empty (set in the server configuration), so a FILE-privileged DB account's writes reach the plugin directory /usr/lib64/mariadb/plugin
      severity: MEDIUM
      effect: from such an account, write a shared object into the plugin directory /usr/lib64/mariadb/plugin with SELECT ... INTO DUMPFILE and load it with CREATE FUNCTION ... SONAME, running code as root
      who:    a MySQL account with the FILE and CREATE FUNCTION privileges -> OS root (code execution as root via a user-defined function)
      abuse:  run mariadbd as a non-root user (user=mysql) and set secure_file_priv to a directory outside the plugin directory
      confirm:  ps -o uid=,user=,comm= -p 60167; ls -ld '/usr/lib64/mariadb/plugin' 2>/dev/null || true   # uid 0 = server runs as OS root
```

`confirm:` is printed for every finding. `exploit:` is printed only while the server is
actually running: a config-only finding is **inert** (LOW), and inert findings drop the
`exploit:` line because the connect cannot succeed with no server listening. The Redis/Valkey
`confirm:`/`exploit:` name the client that matches the running server — `valkey-cli` when a
`valkey-server` process is detected, `redis-cli` otherwise; the two share a wire protocol. The
root-UDF finding (last block) names no `exploit:`: the abuse needs an existing MySQL account
with the `FILE` and `CREATE FUNCTION` privileges, which has no deterministic one-liner.

### Clean
`pg_hba.conf` whose `trust` rules (if any) are all matched by earlier rules, or no `trust`;
Redis/Valkey with a default-user password, a disabled default user, or a default user with
no commands; MySQL without `skip-grant-tables` in a server group; no database configs → `false`.

## Confirm by hand
```sh
grep -vE '^\s*#|^\s*$' /path/to/pg_hba.conf      # read top-down: the first matching rule wins
grep -E '^\s*(requirepass|user|aclfile|include)' /etc/redis/redis.conf; ps -o user=,comm= -C redis-server,valkey-server
grep -E '^\s*(port|tls-port|tls-auth-clients|unixsocket)' /etc/redis/redis.conf; ls -l <unixsocket path>
my_print_defaults mysqld server mariadb mariadbd | grep -i skip.grant   # what the server really reads
grep -R skip.grant.tables /etc/my.cnf /etc/my.cnf.d /etc/mysql 2>/dev/null; ps -o args= -C mysqld,mariadbd
ps -o user=,comm= -C mysqld,mariadbd                        # uid 0 is the root-UDF case
mysql -N -e "SELECT @@secure_file_priv, @@plugin_dir"       # empty secure_file_priv => UDF write reaches plugin_dir
```

## Fix
- PostgreSQL: replace `trust` with `scram-sha-256` (or `peer` for local socket), reload.
- Redis/Valkey: give the default user a password (`requirepass` or `user default on >pw`) or
  disable it (`user default off`); run the server as a non-root user.
- MySQL: remove `skip-grant-tables` and restart; it is a recovery-only option. Run the
  server as a non-root user (`user=mysql`) and keep `secure_file_priv` pointed at a
  directory outside the plugin directory, so a FILE-privileged account cannot stage a UDF.

## Tests
`dbconfig_test.go` (71 tests). Highlights:

| Test | What it proves |
|------|----------------|
| `TestPgHbaTrustShadowedByEarlierRuleQuiet` | `trust` after `local all all peer` → quiet |
| `TestPgHbaTrustWithPostgresShadowedIsMedium` | stock `local all postgres peer` first, then `local all all trust` → MEDIUM, not superuser |
| `TestPgHbaHostAddressWithNetmaskParsed` | `host all postgres 127.0.0.1 255.255.255.255 trust` → superuser |
| `TestPgHbaAllDoesNotShadowReplication` | `local all all peer` does not cover a later replication trust |
| `TestPgHbaTrustServerNotRunningIsLow` | no postgres process → LOW, inert |
| `TestRedisDefaultNopassBesideNamedUserReported` | the verification run's gap → now reported |
| `TestRedisDefaultUserOffQuiet` / `TestRedisDefaultUserNoCommandsQuiet` | disabled / no-command default user → quiet |
| `TestRedisAclfileDefaultPasswordQuiet` / `TestRedisAclfileUnreadableIsLowUnconfirmed` | aclfile honoured; unreadable → LOW |
| `TestRedisIncludeWithRequirepassQuiet` / `TestValkeyConfigChecked` | include followed; Valkey covered |
| `TestRedisRootInstancePreferredOverNonRoot` / `TestRedisOnlyNonRootInstanceIsMedium` | root-owned Redis/Valkey preferred over non-root (HIGH vs MEDIUM) |
| `TestMySQLSkipGrantTablesInClientGroupQuiet` | `[client]` ignored |
| `TestMariaDBConfDirAndUnderscoreForm` / `TestMySQLIncludedirFollowed` | mariadb.conf.d, `skip_grant_tables`, `!includedir` |
| `TestMySQLRunningWithSkipGrantTablesFlag` | running mysqld with the flag → HIGH from `/proc` |
| `TestMySQLSkipGrantTablesDisabledValuesQuiet` / `...EnabledValuesReported` | `OFF`/`0`/`FALSE`/`no`/`loose-...=OFF`/`disable-`/`[embedded]`/`[mysqld_safe]` quiet; bare/`ON`/`1`/`TRUE`/`loose-`/`enable-`/`[client-server]`/`[mysqld-8.0]` HIGH |
| `TestMySQLUnincludedConfDirQuiet` / `TestMySQLRHELConfDirIncludedReported` | `/etc/my.cnf.d` read only when `/etc/my.cnf` includes it |
| `TestMySQLLaterSettingWins` / `TestMySQLRunningWithSkipGrantTablesOffQuiet` | last setting wins across files; `--skip-grant-tables=OFF` quiet |
| `TestRedisTCPDisabledSocketOwnerOnlyQuiet` / `...WorldSocketReported` / `TestRedisSocketInPrivateDirQuiet` / `TestRedisLiveSocketModeDecides` | `port 0` + owner-only/umask/group-only socket quiet; world socket reported unless behind a 0700 dir; live socket mode overrides `unixsocketperm` |
| `TestRedisTLSWithoutClientCertReported` / `TestRedisDefaultPortProtectedModeStillReported` | TLS without client certs and default TCP with protected-mode still reported |
| `TestPgHbaTrustShadowedBySupernetQuiet` / `TestPgHbaTrustNotCoveredStillReported` | CIDR/netmask containment, `samehost`/`samenet`, IPv6, host names; undecidable pairs stay reported |
| `TestRedisRootUnknownVersionNotRoot` / `TestRedis7PackageNotRoot` / `TestRedisOldPackageOtherBinaryNotRoot` / `TestRedisProtectedConfigsEnabledIsRoot` / `TestValkeyRootDefaultsNotRoot` | root claim only with protected configs enabled or a known < 7 package binary |
| `TestPgHbaRemoteSubnetTrustQuiet` / `TestPgHbaLocalAddressTrustReported` / `TestPgHbaRemoteSubnetNoAddressTablesReported` | host rules must overlap a local address (fib_trie/if_inet6); unreadable tables keep the rule |
| `TestPgHbaHostgssencAndClientCertQuiet` / `TestPgHbaHostsslNeedsSSL` / `TestPgHbaQuotedAllIsLiteral` | hostgssenc/clientcert quiet; hostssl vs `ssl` (include_dir, auto.conf, unknown → note); quoted `"all"` literal |
| `TestMySQLVersionGroups` / `TestMySQLInvalidBooleanByFlavour` / `TestMySQLDefaultsFileFromCmdline` | version groups vs known/unknown version; invalid boolean per flavour; `--defaults-file`/`--defaults-extra-file`/command-line override |
| `TestMySQLRootServerUDFPostureMedium` / `TestMySQLNonRootServerNoUDFPosture` | root (`uid 0`) server + empty secure_file_priv → MEDIUM, actor a FILE+CREATE FUNCTION account (not "any local user"); a non-root server is quiet |
| `TestMySQLRootServerMariaDBDefaultLowUnconfirmed` / `TestMySQLRootServerUnknownVersionLowUnconfirmed` | unset secure_file_priv on MariaDB / unknown flavour → LOW, unconfirmed (build-dependent default, never a false MEDIUM) |
| `TestMySQLRootServerSecureFilePrivRestrictedQuiet` / `TestMySQLRootServerOldMySQLDefaultOpenMedium` / `TestMySQLRootServerSecureFilePrivCoversPluginDir` | restricted dir / NULL / MySQL >= 5.7 default → quiet; MySQL <= 5.5 default open → MEDIUM; a dir containing `plugin_dir` → open |
| `TestMySQLRootSkipGrantCritical` / `TestMySQLRootSkipGrantRestrictedStaysHigh` / `TestMySQLRootSkipGrantUnknownSFPStaysHigh` | root + skip-grant + open → CRITICAL any-local-user→root; restricted → stays HIGH (UDF blocked); unknown default → stays HIGH with an unconfirmed note |
| `TestMySQLRootUDFNeedsRunningServer` | a configured-but-not-running server has no root-UDF posture (the uid is read from `/proc`) |

## Known limits
- Config and `/proc` only; it does not connect. pg_hba `include` directives (PostgreSQL 16+)
  and `+group`/`@file` user entries are not resolved.
- Redis command restrictions are summarised (all / some / none); with "some" the finding
  asks the reviewer to check whether CONFIG/MODULE are allowed.
- The "server running" test is host-wide (any matching process), not per configuration
  file or instance.
- MySQL: `$MYSQL_HOME` and `~/.my.cnf` are not followed; abbreviated option names are not
  expanded. Flavour/version come from Debian packages and `mysql_upgrade_info` only (RPM
  databases are not read), so on RHEL they are usually unknown: MariaDB-only groups then
  count, and version-group hits are LOW unconfirmed. A server in a container is
  evaluated against the host's option files.
- Redis: the version is known only for the Debian `redis-server` package binary (and
  Valkey); a root Redis 6 from another source is reported MEDIUM, not root (accepted
  false negative). pg_hba: local addresses are those of the scanner's network namespace.
- Redis: without a live socket only a world-writable `unixsocketperm` counts. pg_hba:
  `samehost`/`samenet` are resolved for loopback addresses only.
- MySQL root-UDF: the check never connects, so it cannot confirm that a FILE+CREATE
  FUNCTION account actually exists on the instance; it reports the primitive, not a named
  account. A MariaDB (or MySQL 5.6, or unknown-flavour) server with no `secure_file_priv`
  in its config is LOW unconfirmed even where the real compiled default is empty (open) —
  e.g. a root RHEL MariaDB — because the default is build-dependent and not readable
  statically (accepted under-report, the safe direction). `plugin_dir` is taken from the
  config or the flavour's package default; a build with a non-standard compiled
  `plugin_dir` is not detected. A root `mysqld` inside a container appears in the host
  `/proc` (host pid, host-mapped uid), evaluated against the host's option files.
