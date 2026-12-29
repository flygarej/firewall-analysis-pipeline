SELECT
    net_src_ip AS host_ip,
    count(*) AS hits,
    count(DISTINCT net_src_ip) AS source_ips,
    count(DISTINCT net_dst_port) AS target_ports,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE reported_at >= :'day'::date
  AND reported_at <  (:'day'::date + interval '1 day')
  AND family(net_src_ip) = 4
GROUP BY net_src_ip
ORDER BY hits DESC;

