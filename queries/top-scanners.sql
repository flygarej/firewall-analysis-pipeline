
SELECT
    net_src_ip,
    count(*) AS hits,
    count(DISTINCT net_dst_port) AS target_ports,
    string_agg(
        DISTINCT traffic_class, ', '
        ORDER BY traffic_class
    ) AS traffic_class,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events_enriched
WHERE reported_at >= now() - interval '7 days'
  AND traffic_class IN (
      'suspected_port_scanner',
      'known_external_scanner',
      'unclassified_external',
      'unclassified'
  )
GROUP BY net_src_ip
ORDER BY hits DESC
LIMIT 30;
