\pset pager off
\x off

\echo
\echo Firewall Incident Report
\echo

\pset format unaligned
\pset tuples_only on

SELECT
'Generated: '
|| to_char(
       current_timestamp AT TIME ZONE 'UTC',
       'YYYY-MM-DD"T"HH24:MI:SS'
   )
|| 'Z';

SELECT
'Database:  '
|| current_database();

SELECT
'Source:    '
|| :'subnet';

SELECT
'Period:    Last 7 days';

SELECT
repeat('-', 60);

\echo

\pset tuples_only off
\pset format aligned

SELECT
    :'subnet' AS reported_source,
    count(*) AS total_events,
    count(DISTINCT net_src_ip) AS source_ips,
    count(DISTINCT net_dst_ip) AS target_ips,
    count(DISTINCT net_dst_port) AS target_ports,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
AND reported_at >= now() - interval '7 days';

\echo
\echo Target ports (top 30)
\echo

SELECT
    net_dst_port,
    count(*) AS hits,
    count(DISTINCT net_src_ip) AS source_ips,
    count(DISTINCT net_dst_ip) AS target_ips,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
AND reported_at >= now() - interval '7 days'
GROUP BY net_dst_port
ORDER BY hits DESC, net_dst_port
LIMIT 30;

\echo
\echo Source IP breakdown
\echo

SELECT
    net_src_ip,
    count(*) AS hits,
    count(DISTINCT net_dst_port) AS target_ports,
    count(DISTINCT net_dst_ip) AS target_ips,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
AND reported_at >= now() - interval '7 days'
GROUP BY net_src_ip
ORDER BY hits DESC
LIMIT 50;

\echo
\echo TCP fingerprints
\echo

SELECT
    net_ttl,
    net_window,
    net_flag_syn,
    net_flag_ack,
    net_flag_rst,
    count(*) AS hits
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
  AND net_protocol = 'tcp'
  AND reported_at >= now() - interval '7 days'
GROUP BY
    net_ttl,
    net_window,
    net_flag_syn,
    net_flag_ack,
    net_flag_rst
ORDER BY hits DESC
LIMIT 20;

\echo
\echo Mirai-like activity (last 7 days)
\echo

SELECT
    count(*) AS mirai_like_hits,
    count(DISTINCT net_src_ip) AS source_ips,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
  AND mirai_signature
  AND reported_at >= now() - interval '7 days';

\echo
\echo Mirai-like sources (last 7 days)
\echo

SELECT
    net_src_ip,
    count(*) AS hits,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
  AND mirai_signature
  AND reported_at >= now() - interval '7 days'
GROUP BY net_src_ip
ORDER BY hits DESC;


\echo
\echo Latest event samples
\echo

\pset format unaligned
\pset tuples_only on

SELECT
    E'\n---\n'
    || 'Reported:    ' || to_char(
       reported_at AT TIME ZONE 'UTC',
       'YYYY-MM-DD"T"HH24:MI:SS'
   )|| 'Z (UTC)' || E'\n'
    || 'Connection:        '
    || net_src_ip || ':' || coalesce(net_src_port::text, '-')
    || ' -> '
    || net_dst_ip || ':' || coalesce(net_dst_port::text, '-')
    || ' (' || coalesce(net_protocol, '-') || ')' || E'\n'
    || 'Flags:       '
    || concat_ws(' ',
        CASE WHEN net_flag_syn THEN 'SYN' END,
        CASE WHEN net_flag_ack THEN 'ACK' END,
        CASE WHEN net_flag_fin THEN 'FIN' END,
        CASE WHEN net_flag_rst THEN 'RST' END,
        CASE WHEN net_flag_psh THEN 'PSH' END,
        CASE WHEN net_flag_urg THEN 'URG' END
    ) || E'\n'
    || 'TTL/Window:  '
    || coalesce(net_ttl::text, '-') || ' / '
    || coalesce(net_window::text, '-') || E'\n'
    || 'Mirai-like:  '
    || CASE WHEN mirai_signature THEN 'yes' ELSE 'no' END || E'\n'
    || 'Raw log:' || E'\n'
    || regexp_replace(raw_message, ' (SRC=)', E'\n\\1')
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
AND reported_at >= now() - interval '7 days'
ORDER BY reported_at DESC
LIMIT 10;

\pset tuples_only off
\pset format aligned
