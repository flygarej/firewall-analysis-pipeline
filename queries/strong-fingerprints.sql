SELECT
    net_src_ip,
    net_ip_family,
    net_seq,
    net_ttl,
    net_window,
    count(*) AS hits,
    count(DISTINCT net_dst_ip) AS dst_ips,
    count(DISTINCT net_dst_port) AS dst_ports,
    string_agg(
        DISTINCT traffic_class, ', '
        ORDER BY traffic_class
    ) AS traffic_class,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events_enriched
WHERE net_protocol = 'tcp'
  AND net_flag_syn IS TRUE
  AND net_seq IS NOT NULL
  AND net_ttl IS NOT NULL
  AND net_window IS NOT NULL
  AND reported_at >= now() - interval '7 days'
  AND traffic_class IN (
      'suspected_port_scanner',
      'known_external_scanner',
      'unclassified_external',
      'unclassified'
  )
GROUP BY
    net_src_ip,
    net_ip_family,
    net_seq,
    net_ttl,
    net_window
HAVING count(*) >= 3
ORDER BY hits DESC;

