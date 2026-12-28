# T-27 — Local databases accepting passwordless connections

ATT&CK: T1552.001 (Unsecured Credentials: Credentials in Files). Package:
`checks/pkg/dbconfig`.

## What it looks for
Local database servers configured to accept a local connection with **no password**. The
check reads configuration files and `/proc` only and **never connects to a database** (gap
item G-10).

1. **PostgreSQL `pg_hba.conf` `trust` rules that a connection can reach.** Searched in
   `/etc/postgresql/<ver>/<cluster>/`, `/var/lib/pgsql/data`, `/var/lib/pgsql/<ver>/data`,
   `/var/lib/postgres/data`. Parsing follows the record format: `local DB USER METHOD`,
   `host* DB USER ADDRESS METHOD`, and the `ADDRESS NETMASK` form; comma lists are split.
   pg_hba is **first-match-wins**, so a `trust` rule is dropped for a user when an earlier
   rule of a covering type, database set, user set and address matches the same
   connections. `all` does not match `replication`. Group (`+role`) and file (`@file`)
   entries are not resolved and never count as covering, so the trust rule is kept.
   - Addresses are compared as sets (2026-12-28, S-07): an earlier CIDR covers a later one
     when it contains it (`127.0.0.0/8` covers `127.0.0.1/32`; host bits are masked as
     PostgreSQL does; the `ADDRESS NETMASK` form is converted to a prefix). IPv4 and IPv6
     entries never cover each other (an IPv4-mapped `::ffff:` entry is IPv6). `all` covers
     everything. `samehost` is known to cover only `127.0.0.1/32` and `::1/128`, and
     `samenet` only addresses inside `127.0.0.0/8` and `::1/128` (other interface addresses
     are not read); `samenet` covers `samehost`. Host names cover only the same name.
     Anything undecidable (a host name against a CIDR, a non-contiguous netmask, `all`
     after a CIDR) keeps the trust rule reachable.
   - **Reachable from this host at all** (round 2). A local client's source address is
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
   `/etc/redis.conf`, `/etc/valkey/valkey.conf`, plus one level of `include` and the
   `aclfile`. The default user (the identity of an unauthenticated client) starts enabled
   with `nopass` and all commands; `requirepass` (non-empty) and `user default` rules are
   applied in order with ACL SETUSER semantics: `on`/`off`, `nopass`, `>pw`/`#hash` (clears
   nopass), `resetpass`, `reset`, `+@all`/`allcommands`, `-@all`/`nocommands`. Reported only
   when the default user ends enabled, without a password, and able to run commands.
   `protected-mode no` or a non-loopback `bind` is noted.
   - **Another local user must be able to connect at all** (2026-12-28, S-06). TCP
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
   - **Root claim (round 2).** A root-run server with an unauthenticated default user is
     root code execution only if CONFIG SET dir/dbfilename or MODULE LOAD is allowed.
     Since Redis 7.0 `enable-protected-configs` and `enable-module-command` default to `no`
     and refuse them (checked live on `redis:7-alpine`). HIGH ("-> root") is claimed only
     when the config sets either to `yes`/`local`, or the server is known to be < 7: the
     installed Debian `redis-server` package version, used only when `/proc/<pid>/exe` is
     `/usr/bin/redis-server` (nothing is executed). Valkey (forked from Redis 7.2) has the
     7.x defaults. Otherwise the finding is MEDIUM unauthenticated access and the effect
     says why root is not claimed.
3. **MySQL/MariaDB `skip-grant-tables`.** Any local user connects as `root@localhost`.
   Option files are read the way the server reads them (2026-12-28, S-04):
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

A configuration finding whose server process (`postgres`/`postmaster`,
`redis-server`/`valkey-server`, `mysqld`/`mariadbd`) is not running is inert and reported
**LOW**; it becomes reachable when the service starts. The effect line then ends with
` - inert while no PostgreSQL server is running (none is)`, `... no
redis-server/valkey-server is running (none is)` or `... no mysqld/mariadbd is running
(none is)`. "Running" is any process with that `comm` in `/proc` (host-wide); under
`hidepid` a low-privileged scan cannot see the server and reports LOW.

## Severity
| Condition | Severity |
|---|---|
| Reachable pg_hba `trust` with superuser access | HIGH |
| Reachable pg_hba `trust` for other roles, or replication-only | MEDIUM |
| Unauthenticated Redis/Valkey, server running as root, all commands, and CONFIG SET dir / MODULE LOAD allowed (known < 7, or enabled in the config) | HIGH |
| Unauthenticated Redis/Valkey otherwise (non-root server, restricted commands, >= 7 or unknown version with default protected configs) | MEDIUM |
| Redis `aclfile` set but unreadable by the scanner | LOW, unconfirmed |
| `skip-grant-tables` in a server group, server running; or on a running server's command line | HIGH |
| `skip-grant-tables` found only through an assumed include (default file unreadable), decided by a version group of unknown applicability, or followed by an invalid value with the flavour unknown | LOW, unconfirmed |
| Any of the above with its server not running | LOW (inert) |

## Expected output
```
[!] /etc/postgresql/14/main/pg_hba.conf has a reachable passwordless trust rule: "local all all trust" (rule 1 of 2)
      severity: HIGH
      effect: connect as the postgres superuser with no password, then run COPY ... TO PROGRAM for code execution as the postgres OS user
[!] /etc/redis/redis.conf leaves the default user enabled with no password (no requirepass, no ACL password)
      severity: HIGH
      effect: connect to the unauthenticated server (PID 812, redis-server running as root) and use CONFIG SET dir/dbfilename or MODULE LOAD for code execution as root
[!] /proc/1430/cmdline running mysqld (PID 1430) was started with --skip-grant-tables, which disables all authentication
      severity: HIGH
```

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
```

## Fix
- PostgreSQL: replace `trust` with `scram-sha-256` (or `peer` for local socket), reload.
- Redis/Valkey: give the default user a password (`requirepass` or `user default on >pw`) or
  disable it (`user default off`); run the server as a non-root user.
- MySQL: remove `skip-grant-tables` and restart; it is a recovery-only option.

## VM verification
- 2026-12-26 and 2026-12-27 (`docs/reviews/VERIFICATION-pending-items-2026-12-27.md`, C2):
  no database server is installed on either lab VM; planted configs were reported by the
  scanner on both VMs (config parsing only). The 2026-12-27 run confirmed the old Redis
  ACL gap (`user default on nopass` beside `user admin on >pw` → 0 findings), now fixed.
- 2026-12-27, CentOS Stream 10 (live server verification against real `postgresql-server`
  `16.16-1.el10`, `valkey` `8.1.10-2.el10`, and `mariadb-server` `10.11.19-2.el10`, with an
  unprivileged `pvlow` account; all temporary RPMs subsequently removed with exact
  package-list **ZERO DRIFT**):
  - **PostgreSQL 16:**
    - `local all all peer` before `local all all trust`: T-27 quiet (`0` hits); `pvlow`
      `psql -U postgres` rejected (`Peer authentication failed`).
    - `local all postgres peer` before `local all all trust`: T-27 **MEDIUM** (role `all`,
      not superuser); `pvlow` denied for `postgres` but connected passwordlessly as `appuser`.
    - `local all all trust` first (running): T-27 **HIGH** (superuser); `pvlow` connected as
      `postgres` with no password and ran `COPY t FROM PROGRAM 'id'` into a temp table,
      returning `uid=26(postgres) gid=26(postgres)` (note: `postgresql.service` sets
      `PrivateTmp=true`, so host `/tmp` redirects fail inside the service mount namespace).
    - Server stopped: T-27 **LOW** (`inert while no PostgreSQL server is running`).
  - **Valkey 8.1 (Redis):**
    - Stopped: `/etc/valkey/valkey.conf` → T-27 **LOW** (`inert`).
    - Running non-root with `user default on nopass ~* +@all` beside
      `user admin on >secretpass ~* +@all`: T-27 **MEDIUM** (old ACL gap confirmed fixed);
      `pvlow` ran `valkey-cli PING` (`PONG`) and `CONFIG GET dir` (`/var/lib/valkey`).
    - With `requirepass`: T-27 quiet (`0` hits); `pvlow` received `NOAUTH Authentication required`.
    - Running `valkey-server` as UID `0` (root):
      - Single root instance (`PID 14406`): T-27 reported **HIGH** (`connect to the
        unauthenticated server (PID 14406, valkey-server running as root)`), and `pvlow`
        connected via `valkey-cli -p 6389` (`PONG`, `CONFIG GET dir` → `/tmp`).
      - Multi-instance root-preference check (`running()` prefers a root-owned instance):
        with packaged non-root `valkey.service` (`PID 14539`, UID `981`) alone, T-27
        reported **MEDIUM**; with both `PID 14539` (non-root) and `PID 14619` (root)
        running simultaneously, T-27 preferred the root PID and reported **HIGH**
        (`PID 14619, valkey-server running as root`).
      - Note: on stock CentOS 10 `/etc/valkey` is `0750 root:valkey`, so an unprivileged
        scan cannot read `/etc/valkey/valkey.conf` (expected for a config-only check).
  - **MariaDB 10.11:**
    - `[client] skip-grant-tables`: T-27 quiet (`0` hits).
    - `[mysqld] skip-grant-tables`, stopped: T-27 **LOW** (`inert`).
    - Running `mariadb.service` with `[mysqld] skip-grant-tables`: T-27 **HIGH**; `pvlow`
      logged in with `mariadb -u root` with no password.
    - Clean config, running `mariadbd --user=mysql --skip-grant-tables` via CLI: T-27
      reported `/proc/<pid>/cmdline` **HIGH**; `pvlow` logged in with `mariadb -u root`
      with no password.
- 2026-12-27, Ubuntu 16.04 (`fulltest.sh` → scan → `fulltest-revert.sh`): with no DB server
  running, all three planted fixtures (`pg_hba.conf`, `redis.conf`, `my.cnf.d/st_t27.cnf`)
  reported **LOW** (`inert`) for both `root` and `stlow`, and revert left **ZERO DRIFT**.
  All compiled `dbconfig` unit tests (`pkg_dbconfig.test`) passed as root on both VMs.

- 2026-12-28, Ubuntu 16.04 and CentOS Stream 10 (`docs/reviews/REVIEW-impacttest-ext.md`
  S-04/S-06/S-07; config parsing only, no database server installed; root and an
  unprivileged account, identical results on both VMs):
  - Before the fix, all three review fixtures fired (LOW, inert) for root and the
    unprivileged user: `127.0.0.0/8 scram-sha-256` above `127.0.0.1/32 trust`; `port 0` +
    `unixsocketperm 700`; `/etc/my.cnf.d/*.cnf` `[mysqld] skip-grant-tables = OFF` with no
    `/etc/my.cnf`.
  - After the fix all three are quiet. Positive controls still fire: `127.0.0.1/32 trust`
    alone; `127.0.0.1/32 scram` above `127.0.0.0/8 trust`; `/etc/redis.conf` `port 6379`
    (`who: any local user`); `port 0` + `unixsocketperm 777` in `/tmp` (`who: any user on
    the system`, evidence `TCP is disabled; reachable through Unix socket ...`).
  - A live listening socket decides over `unixsocketperm 777`: 0700 → quiet; 0777 →
    reported; 0777 inside a 0700 directory → quiet.
  - `/etc/my.cnf.d/val_*_z.cnf` `skip-grant-tables`: quiet with no `/etc/my.cnf`; reported
    once `/etc/my.cnf` has `!includedir /etc/my.cnf.d`; quiet again when a later-sorting
    file sets `skip-grant-tables = OFF`; with `/etc/my.cnf` mode 0600 the unprivileged
    scan reports it LOW with `unconfirmed: /etc/my.cnf could not be read to confirm that it
    includes /etc/my.cnf.d`.
  - `pkg_dbconfig.test` (46 tests) passed as root on both VMs.
- 2026-12-28, round 2 (independent review). `pkg_dbconfig.test` (60 tests) passed as root
  on both VMs. Host fixtures, root and an unprivileged user, both VMs:
  `host all all 10.50.0.0/16 trust` quiet; `192.168.15.0/24 trust` (the VM's subnet)
  reported; `hostgssenc ... trust` and `trust clientcert=verify-full` quiet; `hostssl`
  with `ssl = off` beside it quiet, with no `postgresql.conf` reported with the
  "could not be confirmed" note; `local "all" all peer` does not shadow `local all all
  trust`; `[mysqld-5.7] skip-grant-tables` (version unknown) LOW unconfirmed.
  Live servers in Docker on Ubuntu 16.04 (images removed afterwards):
  - MariaDB 10.11.20 and MySQL 8.0.46, passwordless `root` login as the discriminator:
    `[mysqld] skip-grant-tables` then `skip-grant-tables=yes` → MariaDB OFF, MySQL ON;
    `[mysqld-5.7]` and `[mysqld-8.0]` ignored by MariaDB 10.11; `[mysqld-5.7]` ignored and
    `[mysqld-8.0]` read by MySQL 8.0; `[mariadb-10.6]` ignored and `[mariadb-10.11]` read by
    MariaDB, both ignored by MySQL; `[mysqld] ON` + `[mysqld-5.7] =0` → ON on both;
    `= OFF` → OFF on both.
  - `mysql:8.0` running `mysqld --defaults-file=X` (X benign) with host `/etc/my.cnf`
    enabling skip-grant-tables: T-27 quiet for MySQL; the same image without
    `--defaults-file`: HIGH; no server: LOW (inert).
  - `redis:7-alpine` run as root, no password: an unprivileged user's `CONFIG SET dir
    /tmp` was refused (`can't set protected config`); T-27 MEDIUM with the "root code
    execution is not claimed" effect. With `enable-protected-configs local` (server and
    host config): `CONFIG SET dir /tmp` → `+OK` for the unprivileged user; T-27 HIGH
    `-> root`. `redis:6-alpine` as root: `CONFIG SET dir` → `+OK`, T-27 MEDIUM (version
    unknown - a self-built/container binary; accepted false negative).

## Tests
`dbconfig_test.go` (60 tests). Highlights:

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
| `TestMySQLSkipGrantTablesDisabledValuesQuiet` / `...EnabledValuesReported` | S-04: `OFF`/`0`/`FALSE`/`no`/`loose-...=OFF`/`disable-`/`[embedded]`/`[mysqld_safe]` quiet; bare/`ON`/`1`/`TRUE`/`loose-`/`enable-`/`[client-server]`/`[mysqld-8.0]` HIGH |
| `TestMySQLUnincludedConfDirQuiet` / `TestMySQLRHELConfDirIncludedReported` | S-04: `/etc/my.cnf.d` read only when `/etc/my.cnf` includes it |
| `TestMySQLLaterSettingWins` / `TestMySQLRunningWithSkipGrantTablesOffQuiet` | last setting wins across files; `--skip-grant-tables=OFF` quiet |
| `TestRedisTCPDisabledSocketOwnerOnlyQuiet` / `...WorldSocketReported` / `TestRedisSocketInPrivateDirQuiet` / `TestRedisLiveSocketModeDecides` | S-06: `port 0` + owner-only/umask/group-only socket quiet; world socket reported unless behind a 0700 dir; live socket mode overrides `unixsocketperm` |
| `TestRedisTLSWithoutClientCertReported` / `TestRedisDefaultPortProtectedModeStillReported` | TLS without client certs and default TCP with protected-mode still reported |
| `TestPgHbaTrustShadowedBySupernetQuiet` / `TestPgHbaTrustNotCoveredStillReported` | S-07: CIDR/netmask containment, `samehost`/`samenet`, IPv6, host names; undecidable pairs stay reported |
| `TestRedisRootUnknownVersionNotRoot` / `TestRedis7PackageNotRoot` / `TestRedisOldPackageOtherBinaryNotRoot` / `TestRedisProtectedConfigsEnabledIsRoot` / `TestValkeyRootDefaultsNotRoot` | root claim only with protected configs enabled or a known < 7 package binary |
| `TestPgHbaRemoteSubnetTrustQuiet` / `TestPgHbaLocalAddressTrustReported` / `TestPgHbaRemoteSubnetNoAddressTablesReported` | host rules must overlap a local address (fib_trie/if_inet6); unreadable tables keep the rule |
| `TestPgHbaHostgssencAndClientCertQuiet` / `TestPgHbaHostsslNeedsSSL` / `TestPgHbaQuotedAllIsLiteral` | hostgssenc/clientcert quiet; hostssl vs `ssl` (include_dir, auto.conf, unknown → note); quoted `"all"` literal |
| `TestMySQLVersionGroups` / `TestMySQLInvalidBooleanByFlavour` / `TestMySQLDefaultsFileFromCmdline` | version groups vs known/unknown version; invalid boolean per flavour; `--defaults-file`/`--defaults-extra-file`/command-line override |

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
