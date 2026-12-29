SELECT
    net_protocol,
    net_dst_port,
    count(*) AS hits,
    count(DISTINCT net_src_ip) AS sources,
    string_agg(
        DISTINCT traffic_class, ', '
        ORDER BY traffic_class
    ) AS traffic_class
FROM firewall.events_enriched
WHERE reported_at >= now() - interval '7 days'
  AND net_dst_port IS NOT NULL
  AND traffic_class IN (
      'suspected_port_scanner',
      'known_external_scanner',
      'unclassified_external',
      'unclassified'
  )
GROUP BY net_protocol, net_dst_port
ORDER BY hits DESC
LIMIT 30;
