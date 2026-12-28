SELECT
    network(set_masklen(net_src_ip, 24)) AS src_subnet,
    count(*) AS hits,
    count(DISTINCT net_src_ip) AS source_ips,
    count(DISTINCT net_dst_port) AS target_ports,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events
WHERE reported_at >= :'day'::date
  AND reported_at <  (:'day'::date + interval '1 day')
  AND family(net_src_ip) = 4
GROUP BY src_subnet
ORDER BY hits DESC;

