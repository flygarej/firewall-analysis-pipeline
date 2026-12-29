# Building a near-real-time router/firewall log extractor

A step-by-step reference installation for [firewall-analysis-pipeline](https://github.com/flygarej/firewall-analysis-pipeline), based on a working UniFi Dream Router and Ubuntu setup.

This is an adaptable example, not a turnkey installer. Adjust the parser and topology to your router. **Validate each component before introducing the next one.**

This draft combines repository inspection and Jonas’s deployment observations. Repository-specific details were checked against commit `f7f1c6813dcb`; a complete fresh installation remains untested.

## 0. Preparation

```text
Router -- syslog --> rsyslog
                        |
                        +--> local NDJSON archive
                        |
                        +--> queued ompgsql action
                                  |
                                  v
                            stream_staging (JSONB)
                                  | transactional promotion
                                  v
                            events --> events_enriched --> fwq
```

Raw archiving is independent of database delivery. PostgreSQL normalizes and enriches staged observations.

| Setting | Meaning | Reference value |
|---|---|---|
| `FW_IP` | Actual source address of router syslog packets | `192.168.2.1` |
| `FW_NAME` | Name assigned by the parser | `dream-router` |
| `LOG_IP` | Collector address | `192.168.2.61` |
| `DB_HOST` | PostgreSQL endpoint | `helper` |
| `DB_PORT` | PostgreSQL port | `31432` |
| Database / schema | Database namespace | `logdb` / `firewall` |
| Timezone | Local timestamp metadata | `Europe/Stockholm` |

Replace reference values and placeholders throughout; do not use `helper:31432` unless it is your own endpoint. Shell variables are local to the shell in which you set them. A local PostgreSQL installation would commonly use `localhost:5432`; Kubernetes is not required. The reference collector used Ubuntu 24.04 with rsyslog 8.2312.0 and UUID support, PostgreSQL 18.4, and PostgreSQL client 18.7. Use compatible versions, including a psql client that understands the schema dump's matching `\restrict` / `\unrestrict` metacommands.

**Command locations:** instructions distinguish the **router**, **collector**, **database administration client** and **analysis workstation**. They can be the same machine, but need not be.

On the collector:

```bash
sudo apt install rsyslog git jq tcpdump postgresql-client
git clone https://github.com/flygarej/firewall-analysis-pipeline.git
cd firewall-analysis-pipeline
```

For repository commands on other machines, obtain a copy of the same revision there.

Prefer wired networking near the router, reliable addressing, synchronized clocks and adequate storage. Restrict plaintext syslog and database access to trusted networks.

**Validate:** record the actual addresses and versions; check that the collector and router share the intended network path, and that your database administration client can reach PostgreSQL.

```bash
rsyslogd -v
psql --version
```

## 1. Receive remote syslog

**Collector:** inspect `/etc/rsyslog.conf` and the files it includes. Add or adapt the network inputs, loading each module only once:

```rsyslog
module(load="imudp")
input(type="imudp" port="514" ruleset="remote")

module(load="imtcp")
input(type="imtcp" port="514" ruleset="remote")
```

Enable only the transports you need. Preserve existing local logging. For this first experiment, create `/etc/rsyslog.d/10-remote-test.conf`:

```rsyslog
ruleset(name="remote") {
    action(type="omfile"
           file="/var/log/remotelogs/remote-test.log")
    stop
}
```

Create the directory if needed. The reference Ubuntu service uses the `syslog` Unix account; adapt owner/group on other systems. Do not overwrite an existing site's directory permissions without reviewing them.

```bash
sudo test -d /var/log/remotelogs ||
    sudo install -d -o syslog -g adm -m 0750 /var/log/remotelogs
sudo rsyslogd -N1
sudo systemctl restart rsyslog
```

If UFW is active, permit only the required source and transport, for example:

```bash
FW_IP=192.168.2.1  # Replace
sudo ufw allow from "$FW_IP" to any port 514 proto udp
# Add a matching TCP rule only if TCP is used.
```

**Router:** configure remote syslog to `LOG_IP:514` and enable logging on the required **drop rules**. General device logging alone may not include firewall drops. On routers using iptables LOG rules, `--log-tcp-sequence` can expose the TCP SEQ field needed for the Mirai-like signature; use it only where appropriate. Router-specific instructions differ.

**Validate on the collector:**

```bash
sudo ss -lunp | grep ':514'
sudo ss -ltnp | grep ':514'  # If TCP is enabled
sudo tail -f /var/log/remotelogs/remote-test.log
```

Confirm actual router firewall drops arrive. Save representative TCP, UDP, ICMP and IPv6 messages if available.

If nothing arrives:

```bash
sudo tcpdump -ni any 'udp port 514 or tcp port 514'
sudo journalctl -u rsyslog -n 30 -o cat
```

No packets suggests a router, routing or firewall problem. Packets without file output suggest an input, ruleset or permission problem. Do not proceed until actual firewall messages are observed.

## 2. Parse and archive structured JSON

**Collector:** use `rsyslog/40-remotelog.conf`. Retire the temporary reception-only ruleset before installing the production definition; never load two definitions of `remote`.

```bash
sudo test -d /var/log/remotelogs/router ||
    sudo install -d -o syslog -g adm -m 0750 /var/log/remotelogs/router
sudo cp rsyslog/40-remotelog.conf /etc/rsyslog.d/40-remotelog.conf
sudoedit /etc/rsyslog.d/40-remotelog.conf
```

Before restarting:

1. Replace `<firewall-ip-address>` with `FW_IP`.
2. Replace `<firewall-name>` and, if present, `<router name as set above>` with the same `FW_NAME`.
3. Adapt the timezone metadata (the reference uses `Europe/Stockholm`).
4. **Disable the complete `firewall_stream` database action temporarily.** It will be enabled in step 5.
5. Adapt the extraction regexes and output paths to your router.

Remove the temporary test file from the active include directory; preserve a copy if desired. Ensure the UDP/TCP inputs still refer to `remote`.

The UniFi parser recognizes tags such as `[WAN_LOCAL-D-123]`. The `-D-` action marker identifies a drop in this format. If the new router uses different rule labels or action syntax, adapt that recognition first or no messages may reach the firewall output branch.

### What the ruleset does

- Extracts addresses, interfaces, protocols, ports, flags and rule details.
- Uses message-local variables (`$.`) for parsing and structured fields (`$!`) for JSON output.
- Preserves the original message alongside its parsed fields.
- Writes each selected drop as an individual JSON line using:

```rsyslog
template(name="fw_json" type="list") {
    property(name="jsonmesg")
    constant(value="\n")
}
```

The JSON archive is `/var/log/remotelogs/router/firewall.log`. Additional human-readable logging actions are optional. Keep the final `stop` after the selected actions.

### Generate UUID before output

Keep these assignments:

```rsyslog
set $!event!kind = "firewall";
set $!event!parser_version = "1";
set $!event!uuid = $uuid;
```

On the tested build, accessing `$uuid` generates the per-message UUID, also exposed as top-level `uuid` in `jsonmesg`. Assign it before both outputs so they receive the **same UUID**.

### Rsyslog parsing pitfalls

- Initialize message-local variables before extraction.
- Check what is actually in `msg`, `rawmsg`, `syslogtag` and other properties. The repository's `FirewallInspect` template is useful here.
- The reference parser takes the rule tag from brackets and recognizes TCP flags with surrounding spaces. Different log formats need different expressions.
- Not every packet has the same fields: UDP lacks TCP sequence/window; ICMP lacks ports; IPv6 can use `HOPLIMIT`; protocols can be numeric.
- Avoid duplicate modules and rulesets. Run `rsyslogd -N1` after changes and inspect its output. Successful syntax validation does not establish successful parsing.

**Validate on the collector:**

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
sudo journalctl -u rsyslog -n 20 -o cat
sudo tail -n 5 /var/log/remotelogs/router/firewall.log |
    jq '{uuid, rawmsg, parsed: ."$!"}'
```

Check addresses, ports, protocol and action against the actual raw messages. Check every UUID in a sample:

```bash
sudo tail -n 100 /var/log/remotelogs/router/firewall.log |
    jq -s '{
      records: length,
      missing_uuid: (map(select(.uuid == null)) | length),
      uuid_mismatches: (map(select(.uuid != ."$!".event.uuid)) | length),
      distinct_uuids: (map(.uuid) | unique | length)
    }'
```

Expect a nonempty sample, zero missing/mismatched UUIDs and normally one distinct UUID per newly captured message.

### Archive rotation

Review and adapt `logrotate/remotelogs`, then install it:

```bash
sudo cp logrotate/remotelogs /etc/logrotate.d/remotelogs
sudo logrotate -d /etc/logrotate.d/remotelogs
```

The shipped policy uses `daily`, `rotate 14` and `notifempty`: fourteen rotated files plus the active file, not a guaranteed fifteen-day recovery window. Confirm that file permissions, paths and the reopen hook suit your distro. After an actual scheduled rotation, verify that new records go into the new active file.

## 3. Create PostgreSQL roles, database and schema

**Database administration client:** use the bootstrap on a new database, not as an upgrade script for an existing installation.

| Role | Responsibility |
|---|---|
| `postgres` | Administrative bootstrap and ownership of some objects |
| `loguser` | Analysis, legacy importer and ownership of the firewall schema and many objects |
| `fw_ingest` | Insert raw JSON payloads only |
| `fw_process` | Promote staged events; invoke the fixed retention function |

Run as the administrative login from a repository checkout. Set the endpoint for this shell:

```bash
export PGHOST='<database-host>' PGPORT='<database-port>' PGUSER=postgres

psql -X -v ON_ERROR_STOP=1 -d postgres -f database/logdb-roles.sql
psql -X -v ON_ERROR_STOP=1 -d postgres -c 'CREATE DATABASE logdb;'
psql -X -v ON_ERROR_STOP=1 -d logdb -f database/database-grants.sql
psql -X -v ON_ERROR_STOP=1 -d logdb -f database/schema.sql
```

Replace the endpoint placeholders before running the commands. Set a different strong password for each project login interactively:

```bash
psql -X -v ON_ERROR_STOP=1 -d logdb
```

In that psql session:

```text
\password fw_ingest
\password fw_process
\password loguser
```

Never commit credentials or password hashes. For a remote server, configure the database listening address, host firewall and `pg_hba.conf` to allow the required clients only. The collector needs the two service roles; the analysis workstation needs its own authorized access as `loguser`. If TLS is configured, use appropriately scoped TLS authentication and verify the server identity. Follow the deployment's own restart/reload procedure rather than interrupting a shared cluster indiscriminately.

### Database structure

- `stream_staging` is the persistent raw JSON inbox.
- `transform_event(jsonb)` normalizes raw messages.
- `insert_event(jsonb)` creates an event or returns the ID of an existing UUID.
- `promote_stream_batch(integer)` atomically inserts/resolves events and records processing state.
- `purge_processed_stream()` implements processed staging retention.
- `classification_rules` and `events_enriched` attach revisable classifications without changing original events.

Unique UUID indexes protect staging and events against repeat delivery of the same captured message. They do not deduplicate independently captured packets.

### Optional classification rules

Review `database/classification-rules.example.sql`, adapt interface names, zones and addresses, and remove irrelevant examples before applying it as an administrator:

```bash
psql -X -v ON_ERROR_STOP=1 -d logdb \
    -f database/classification-rules.example.sql
```

Lower priority numbers win; SQL NULL match criteria are wildcards (empty strings are not). Existing named rules are not overwritten on rerun. Unmatched events receive `unclassified`. The scanner queries retain that fallback so that the optional rules need not be installed for the reports to work.

**Validate in psql as administrator:**

```sql
SELECT tablename, indexname FROM pg_indexes
WHERE schemaname = 'firewall' ORDER BY 1, 2;

SELECT column_name,
       has_column_privilege('fw_ingest', 'firewall.stream_staging',
                            column_name, 'INSERT') AS can_insert
FROM information_schema.columns
WHERE table_schema = 'firewall' AND table_name = 'stream_staging'
ORDER BY ordinal_position;

SELECT rule_name, priority, traffic_class
FROM firewall.classification_rules ORDER BY priority, rule_name;
```

Only `payload` should be directly insertable by `fw_ingest`. Confirm the schema contains the staging and event UUID indexes, processing state constraints, promotion and purge functions, and classification view. Empty classification data is acceptable.

## 4. Set up rsyslog database authentication and AppArmor

**Collector:** install the PostgreSQL output module now, not during the initial reception test.

```bash
sudo apt install rsyslog-pgsql
```

If the package offers to configure a database automatically, decline it. Inspect the active configuration: the tested package installed `/etc/rsyslog.d/pgsql.conf`, which loaded the module and defined a catch-all action. If this is an unused package example, move it outside the active include pattern (for example to `pgsql.conf.disabled`). Preserve unrelated working configuration.

Rsyslog's **ompgsql module uses libpq**, not the psql executable. psql is the independent diagnostic tool.

Create the password file with restrictive permissions before entering the secret. Run the install command only if the file does not exist:

```bash
sudo test -e /etc/rsyslog-pgpass ||
    sudo install -o syslog -g syslog -m 0600 /dev/null /etc/rsyslog-pgpass
sudo chown syslog:syslog /etc/rsyslog-pgpass
sudo chmod 0600 /etc/rsyslog-pgpass
sudoedit /etc/rsyslog-pgpass
```

File contents (adapt the endpoint and password; escape colons/backslashes in passwords according to libpq format):

```text
helper:31432:logdb:fw_ingest:<unique password>
```

Check ownership and mode without displaying its contents:

```bash
ls -l /etc/rsyslog-pgpass
```

### AppArmor

If using Ubuntu’s rsyslog AppArmor profile, append the rule from `apparmor/local/usr.sbin.rsyslogd` to `/etc/apparmor.d/local/usr.sbin.rsyslogd`, preserving existing rules:

```text
/etc/rsyslog-pgpass r,
```

Check that the main profile includes the local file; `#include` is a directive, not a comment. Reload the reference profile:

```bash
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd
```

Do not disable AppArmor or broaden filesystem access to resolve one denied file. Other distributions may use different policy mechanisms.

**Validate:** set `DB_HOST` and `DB_PORT` in the collector shell, then test a real insert under the service account.

```bash
DB_HOST='<database-host>'
DB_PORT='<database-port>'

sudo -u syslog env PGPASSFILE=/etc/rsyslog-pgpass \
    psql -X -w -v ON_ERROR_STOP=1 \
    -h "$DB_HOST" -p "$DB_PORT" -U fw_ingest -d logdb <<'SQL'
SELECT current_user;
BEGIN;
INSERT INTO firewall.stream_staging (payload) VALUES ('{}'::jsonb);
ROLLBACK;
SQL
```

Expect the correct login, one inserted row and rollback. In a separate invocation, a SELECT from staging as `fw_ingest` should be denied. This test proves connectivity, authentication and INSERT privileges—not rsyslog's AppArmor access. The actual confined process is tested next.

## 5. Enable queued streaming to PostgreSQL

**Collector:** install the repository's SQL template and enable the database action in `40-remotelog.conf`.

```bash
sudo cp rsyslog/35-firewall-db.conf /etc/rsyslog.d/
sudoedit /etc/rsyslog.d/40-remotelog.conf
```

The template loads `ompgsql` and inserts the JSON message into staging, including:

```rsyslog
template(name="fw_staging_sql" type="list" option.stdsql="on") {
    constant(value="INSERT INTO firewall.stream_staging (payload) VALUES ('")
    property(name="jsonmesg")
    constant(value="'::jsonb) ON CONFLICT DO NOTHING")
}
```

Preserve SQL escaping; the message content is untrusted. Check `SHOW standard_conforming_strings;` in PostgreSQL (expected on). This is a text SQL template, not a prepared statement.

Uncomment the `firewall_stream` action. Adapt the connection URI:

```rsyslog
conninfo="postgresql://fw_ingest@helper:31432/logdb?passfile=/etc/rsyslog-pgpass&connect_timeout=5"
```

The tested version accepted this URI, but not a whitespace-containing key/value connection string. Keep the action **after the raw file action**, before `stop`.

The reference queue is disk-assisted, with a unique filename, queue size 10,000, disk-space setting 256 MB, save-on-shutdown, indefinite connection retries and zero enqueue timeout. These are queue configuration parameters, not a guarantee of how many messages survive an outage or sudden power loss. Ensure the configured work directory (reference `/var/spool/rsyslog`) is writable by rsyslog.

**Validate on the collector:**

```bash
sudo rsyslogd -N1
sudo systemctl restart rsyslog
sudo journalctl -u rsyslog --since "5 minutes ago" -o cat
sudo journalctl -k --since "5 minutes ago" | grep -i apparmor
```

**Database administration client:**

```sql
SELECT id, ingested_at, payload->>'uuid' AS uuid
FROM firewall.stream_staging ORDER BY id DESC LIMIT 10;
```

IDs and timestamps should advance. Select one UUID from the raw archive and look it up:

```sql
SELECT id, jsonb_pretty(payload)
FROM firewall.stream_staging
WHERE payload->>'uuid' = '<UUID from archive>';
```

Compare the contents; JSON key order is irrelevant. Confirm the archive still grows.

If same-user psql works but rsyslog fails, inspect its journal and AppArmor denials before changing authentication.

## 6. Verify normalization and promotion before automation

**Database administration client:** inspect the actual normalized result:

```sql
SELECT id, jsonb_pretty(firewall.transform_event(payload))
FROM firewall.stream_staging ORDER BY id DESC LIMIT 5;
```

Compare with the raw records. Test TCP, UDP, ICMP and IPv6 where available. Missing protocol-specific values should become NULL; a malformed nonempty value may cause an error.

The processor uses bounded batches and row locking, resolves UUID duplicates, and commits the normalized event and processing markers in the same transaction. Recognized data errors are quarantined; unexpected failures abort the transaction.

### Transaction-only experiment

With no other promotion worker running, start an administrative psql session and select the first pending UUID-bearing row:

```sql
SELECT id AS sample_id
FROM firewall.stream_staging
WHERE processed_at IS NULL AND processed_event_id IS NULL
  AND failed_at IS NULL AND payload->>'uuid' IS NOT NULL
ORDER BY id LIMIT 1
\gset
```

If there is no eligible row, wait for a valid drop. Record this row's state and event association before the experiment:

```sql
SELECT s.id, s.processed_at, s.processed_event_id, e.id AS event_id
FROM firewall.stream_staging s
LEFT JOIN firewall.events e ON e.event_uuid = (s.payload->>'uuid')::uuid
WHERE s.id = :sample_id;
```

On a fresh system `event_id` should be NULL.

```sql
BEGIN;
SET LOCAL ROLE fw_process;
SELECT current_user;
SELECT * FROM firewall.promote_stream_batch(1);
RESET ROLE;

SELECT s.id, s.processed_at, s.processed_event_id, e.id AS event_id,
       (s.payload->>'uuid')::uuid = e.event_uuid AS uuid_matches
FROM firewall.stream_staging s
JOIN firewall.events e ON e.id = s.processed_event_id
WHERE s.id = :sample_id;
```

Expect one processed record, zero failures for valid data, and matching event IDs and UUIDs. Inspect the result **before** rolling back.

```sql
ROLLBACK;
```

Re-run the same association query for `:sample_id`. Both staging markers and the event association must match their pre-transaction values: an event created by the experiment must have disappeared, while a pre-existing event remains. Sequence gaps after rollback are normal.

If this test succeeds, perform a small committed invocation under the actual service login in the next step. Do not proceed to scheduling if the rollback result is unexplained.

## 7. Install the promotion service

**Collector:** create a dedicated account if absent:

```bash
id fw-process || sudo useradd --system --user-group --no-create-home \
    --shell /usr/sbin/nologin fw-process
sudo test -e /etc/fw-process.pgpass ||
    sudo install -o fw-process -g fw-process -m 0600 /dev/null /etc/fw-process.pgpass
sudo chown fw-process:fw-process /etc/fw-process.pgpass
sudo chmod 0600 /etc/fw-process.pgpass
sudoedit /etc/fw-process.pgpass
```

Contents:

```text
helper:31432:logdb:fw_process:<different unique password>
```

Verify owner and mode. Test the actual login from the collector; set `DB_HOST` and `DB_PORT` again if using a new shell:

```bash
sudo -u fw-process env PGPASSFILE=/etc/fw-process.pgpass \
    psql -X -w -v ON_ERROR_STOP=1 \
    -h "$DB_HOST" -p "$DB_PORT" -U fw_process -d logdb \
    -c 'SELECT * FROM firewall.promote_stream_batch(10);'
```

This invocation commits on success. A zero count is normal if no eligible events are waiting.

Install the two units. Adapt the connection settings in the service before activation:

```bash
sudo cp systemd/fw-process.service systemd/fw-process.timer /etc/systemd/system/
sudoedit /etc/systemd/system/fw-process.service
sudo systemd-analyze verify /etc/systemd/system/fw-process.service \
    /etc/systemd/system/fw-process.timer
sudo systemctl daemon-reload
sudo systemctl start fw-process.service
sudo journalctl -u fw-process.service -n 20 -o short-iso
```

The service is oneshot, invokes a bounded batch of 1000 and logs `processed=N failed=M`. It uses the restricted Unix/DB accounts, password file and timeouts.

After a successful manual invocation:

```bash
sudo systemctl enable --now fw-process.timer
systemctl list-timers fw-process.timer
```

The reference timer waits five seconds after completion; an empty batch is not an error.

**Validate:** inspect current backlog and processing state as an authorized database reader:

```sql
SELECT
    count(*) FILTER (WHERE payload->>'uuid' IS NULL) AS legacy,
    count(*) FILTER (WHERE processed_at IS NOT NULL) AS processed,
    count(*) FILTER (WHERE failed_at IS NOT NULL) AS failed,
    count(*) FILTER (
        WHERE payload->>'uuid' IS NOT NULL
          AND processed_at IS NULL AND failed_at IS NULL
    ) AS pending
FROM firewall.stream_staging;

SELECT count(*) AS pending,
       clock_timestamp() - min(ingested_at) AS oldest_pending_age
FROM firewall.stream_staging
WHERE processed_at IS NULL AND processed_event_id IS NULL
  AND failed_at IS NULL AND payload->>'uuid' IS NOT NULL;
```

Expect a bounded backlog and continuous normalized events. Legacy UUID-less rows are excluded. Investigate failures even if the service exits successfully.

## 8. Install retention and establish monitoring

The staging purge function removes **successfully processed rows** more than seven days after processing. It does not delete normalized events, pending work, failed messages or legacy rows. It is a restricted SECURITY DEFINER function; the processing login has permission to call the fixed policy, not unrestricted DELETE.

**Database administration client:** test the function under the processing role before scheduling it:

```sql
BEGIN;
SET LOCAL ROLE fw_process;
SELECT firewall.purge_processed_stream();
ROLLBACK;
```

On a new installation, expect zero removed. A controlled rollback experiment for actual deletion is described in Appendix B.

**Collector:** install and customize the retention units:

```bash
sudo cp systemd/fw-retention.service systemd/fw-retention.timer /etc/systemd/system/
sudoedit /etc/systemd/system/fw-retention.service
sudo systemd-analyze verify /etc/systemd/system/fw-retention.service \
    /etc/systemd/system/fw-retention.timer
sudo systemctl daemon-reload
sudo systemctl start fw-retention.service
sudo journalctl -u fw-retention.service -n 20 -o short-iso
```

Expect a fresh successful invocation containing `purged=N`. Then:

```bash
sudo systemctl enable --now fw-retention.timer
systemctl list-timers 'fw-*'
```

The reference timer runs daily at 03:15 local time with catch-up after missed calendar activations.

**Monitor** failures and space:

```sql
SELECT id, failed_at, failure_sqlstate, failure_message, payload->>'rawmsg'
FROM firewall.stream_staging WHERE failed_at IS NOT NULL
ORDER BY failed_at DESC LIMIT 50;

SELECT pg_size_pretty(pg_total_relation_size('firewall.stream_staging'));
```

Failed records remain for investigation; no automatic failed-row expiry is currently implemented. Archive retention, staging retention and normalized-event retention are separate policies. The manual `fwq cleanup` event-cleanup command is not part of the staging timer; review its SQL and your own event retention requirements before using it.

## 9. Analyze traffic with fwq

**Analysis workstation:** obtain the repository, create your local configuration from the example if needed, and set `DB_HOST`, `DB_PORT`, `DB_NAME` and `DB_USER` (normally `loguser`):

```bash
test -e config.env || cp config.env.example config.env
nano config.env
(umask 077; touch ~/.pgpass)
chmod 600 ~/.pgpass
nano ~/.pgpass
```

Add the appropriate endpoint and unique loguser password entry to the password file. Do not commit the local config if it contains sensitive deployment settings.

At commit `f7f1c6813dcb`, `bin/fwq` incorrectly uses `-p pager=off`. Change that argument to **`-P pager=off`** in your working copy; leave the separate `-p "$DB_PORT"` port argument unchanged. Check whether this has already been corrected in your revision.

Try:

```bash
bin/fwq
bin/fwq top-scanners
bin/fwq top-ports
bin/fwq top-mirai
bin/fwq fingerprints
bin/fwq strong-fingerprints
bin/fwq tcp-fingerprints
```

Other useful investigations include `bin/fwq ports-by-source 203.0.113.5`, `bin/fwq latest-raw 203.0.113.0/24` and `bin/fwq abuse-report 203.0.113.5`; substitute addresses from your own observations.

### Top scanners and ports

`top-scanners` ranks up to 30 sources over seven days. It shows hit count, number of distinct targeted ports, traffic classifications and activity dates. `top-ports` distinguishes TCP and UDP port numbers and shows the number of sources.

These reports retain suspected/known scanners and both unclassified classes, while excluding recognized discovery, multicast and probable STUN noise. A high count is **not proof** of scanning. Generic unclassified traffic may include unfamiliar internal activity until you establish appropriate rules.

### Top Mirai

`top-mirai` ranks up to 30 matching sources over fourteen days, ordered by hits in the shipped query. It includes internal and external traffic: known infrastructure is not inherently immune from compromise. The generated signature compares the TCP SYN sequence number to the numerical IPv4 destination address. This is a useful fingerprint, not definitive malware attribution. IPv6 and portless protocols can return false or NULL.

For a recency-focused variant, change the ordering to `ORDER BY last_seen DESC, hits DESC`.

**Validate:** compare one source's report with its raw messages. Examine classifications:

```sql
SELECT traffic_class, count(*) AS records
FROM firewall.events_enriched
WHERE received_at >= now() - interval '30 minutes'
GROUP BY 1 ORDER BY 2 DESC;
```

A fresh installation with no rules should still return unclassified observations. An empty Mirai report can simply mean no matching traffic. The optional synthetic test in Appendix A can exercise the entire pipeline.

## Acceptance checklist

- [ ] Real router drop messages received and archived as valid JSON.
- [ ] Top-level and nested UUIDs agree; one UUID traced from archive to staging to events.
- [ ] Restricted service credentials work and negative permission tests pass.
- [ ] Actual rsyslog delivery works with security enforcement enabled.
- [ ] Normalization checked against representative raw messages.
- [ ] Promotion transaction inspected before and after rollback.
- [ ] Both services manually validated before enabling timers.
- [ ] Pending count/age bounded; failed state investigated; retention configured.
- [ ] fwq works with unclassified data as well as adapted classification rules.
- [ ] No credentials, private keys or raw production logs in the repository.

---

## Appendix A — Optional synthetic end-to-end acceptance test

Prefer a disposable collector/database configuration, not a production pipeline. Allow the test sender through the collector firewall and temporarily configure the **test parser** to recognize that sender as the firewall device. The reserved documentation IPs below are payload values; do not configure those addresses as actual Internet hosts.

On the test sender, replace the collector address:

```bash
LOG_IP=192.168.2.61  # Adapt
logger -n "$LOG_IP" -P 514 -d --rfc3164 -t router_name \
    '[WAN_LOCAL-D-1] IN=eth3 OUT= SRC=203.0.113.5 DST=198.51.100.1 LEN=40 TTL=240 PROTO=TCP SPT=40000 DPT=23 SEQ=3325256705 ACK=0 WINDOW=1024 SYN URGP=0'
```

The sequence value is exactly the integer representation of destination IPv4 address 198.51.100.1. The arithmetic has been checked; the synthetic message has **not** been verified end to end against the actual parser. Adjust it to satisfy the installed parser's rule-tag and field expectations if necessary.

Trace the assigned UUID through the archive and staging. Check the normalized event directly as an authorized database reader:

```sql
SELECT event_uuid, net_src_ip, net_dst_ip, net_seq, net_flag_syn, mirai_signature
FROM firewall.events
WHERE event_uuid = '<UUID from archive>'::uuid;
```

Expect the test fields and `mirai_signature = true`. Check `top-mirai` too, but a low-volume source may fall outside its top 30. Restore the test network and parser settings afterwards. Avoid broad source-address-based cleanup in production: even an exact-UUID database cleanup leaves its raw archived observation and affects reconciliation. Prefer discarding the disposable test environment.

## Appendix B — Recovery, reconciliation and controlled experiments

### Reconcile a closed archive

Extract its UUIDs directly, not via the legacy jq normalization filter. First check that the archive is nonempty and contains no missing or empty UUIDs; do not silently exclude records and then claim complete coverage:

```bash
jq -s '{records: length,
        missing_uuid: (map(select(.uuid == null or .uuid == "")) | length)}' \
    /path/to/rotated/firewall.log
```

Proceed only if `records` is nonzero and `missing_uuid` is zero. For large files, use a streaming count instead of `jq -s`.

```bash
set -o pipefail
uuidfile=$(mktemp)
if ! tr -d '\000' < /path/to/rotated/firewall.log |
    jq -r '.uuid // empty' | sort -u > "$uuidfile"; then
    echo "UUID extraction failed" >&2
    exit 1
fi
wc -l "$uuidfile"
printf 'UUID file: %s\n' "$uuidfile"
```

Use a gzip decompressor for compressed archives. From one psql session on the client containing the temporary file, create:

```sql
CREATE TEMP TABLE archive_uuid_check (event_uuid uuid PRIMARY KEY);
```

Then use psql's client-side command with the actual filename:

```text
\copy archive_uuid_check FROM '/path/to/uuidfile'
```

```sql
SELECT count(*) AS archive_records,
       count(e.event_uuid) AS matching_events,
       count(*) - count(e.event_uuid) AS missing_events
FROM archive_uuid_check a
LEFT JOIN firewall.events e ON e.event_uuid = a.event_uuid;
```

Zero missing establishes normalized UUID coverage for that archived set, not equality of all payload fields or coverage of messages never delivered. Invalid UUIDs or duplicate UUID values after PostgreSQL normalization cause the temporary-table import to fail and require investigation. When finished, remove the specific temporary file:

```bash
rm -f -- "$uuidfile"
```

### Controlled failure tests

Use a disposable installation or an agreed maintenance window. Do not shut down a shared production PostgreSQL instance merely to test these examples.

- Temporarily interrupt database delivery while confirming the raw archive advances; restore connectivity and reconcile the captured UUIDs. Bounded queue/power-loss limits are not a lossless-delivery guarantee.
- Stop only the promotion timer, observe pending rows grow, then resume and verify catch-up.
- In a rollback transaction, temporarily corrupt a numeric field on one of several pending test rows; invoke promotion, verify one failure and successful neighbouring rows, then roll back and verify the payload and markers are restored. SQLSTATE 22P02 was observed for a malformed bigint.
- In a rollback transaction, temporarily age one processed test row beyond seven days, call the purge as `fw_process`, verify the staging row disappears but its event remains, and roll back. Verify the original row and timestamp return.
- Test parallel workers and actual forced duplicate delivery separately; these were not established by the original sequential tests.

### Legacy importer

The optional historical batch process uses `bin/import-firewall-log` and `jqfilter.jq`. In its current UUID-aware form it can handle overlapping records that survive the filter, but `tonumber?` / `ascii_downcase?` inside jq object constructors can emit no output rather than NULL. Entire messages with absent fields may be silently suppressed. This particularly affected non-IPv4/TCP traffic.

Do **not** present it as a complete archive-recovery utility. A general replay mechanism using `transform_event()` and original UUIDs remains future work. The original archive path is under `/var/log/remotelogs/router/`; check the actual rotated filename (and any example/default configuration path).

## Appendix C — Observed deployment results and troubleshooting

These are operator-reported observations from the reference deployment, not independently reproduced on a fresh machine or promised results for other installations.

| Experiment | Observation |
|---|---|
| UUIDs | Uppercase, 32 hexadecimal characters; file and database UUIDs matched in sampled records |
| Normalization and rollback | Both event insertion and its processing markers rolled back |
| Poison record | Malformed field quarantined; neighbouring records continued processing |
| Throughput | 5,000-record batch in 1.85 seconds |
| Latency | 123-record sample: 10.3 ms average DB ingestion, 3.10 s average total, 5.90 s maximum |
| Archive reconciliation | 46,698 unique archived UUIDs, zero missing normalized events |
| Network outage | About three hours absent in both collector archive and database; resumed automatically |

The last observation establishes the reliability boundary: a collector cannot recover packets which never reached it. Downstream queues and staging do not fix a disconnected or unaddressed syslog receiver.

| Symptom | First check |
|---|---|
| No packets | Router destination, network path, firewall, listener port |
| Packets but no JSON | Router IP/name, drop-tag format, active ruleset, output permissions |
| Missing UUID | rsyslog build support, assignment before fan-out |
| Archive grows but staging does not | Actual rsyslog journal, password file mode/owner, AppArmor, database connection |
| Staging grows but events do not | Timer, processor journal, pending UUID presence and failed rows |
| Empty scanner reports | Check `unclassified` fallback is included; review classification rules |
| Empty Mirai report | Check logged SEQ and SYN fields, IPv4 destination; absence may be normal |
| Retention runs but staging persists | Age, processed vs pending/failed/legacy state, fresh service journal |

**Repository checkpoint:** at commit `f7f1c6813dcb`, the classification constraint includes the source-port criterion and all five relevant reports retain `unclassified`. The `fwq` pager option and both legacy-import path defaults still need the corrections described above. Recheck these details against the revision you install.

The final tutorial should be exercised from start to finish on a fresh installation. The essential method is to verify the observed result of each step, not merely that the command exited successfully.
