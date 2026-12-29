SELECT
    net_src_ip,
    net_ip_family,
    net_protocol,
    net_dst_port,
    net_ttl,
    net_window,
    net_flag_syn,
    net_flag_ack,
    net_flag_rst,
    count(*) AS hits,
    string_agg(
        DISTINCT traffic_class, ', '
        ORDER BY traffic_class
    ) AS traffic_class
FROM firewall.events_enriched
WHERE reported_at >= now() - interval '7 days'
  AND traffic_class IN (
      'suspected_port_scanner',
      'known_external_scanner',
      'unclassified_external',
      'unclassified'
  )
GROUP BY
    net_src_ip,
    net_ip_family,
    net_protocol,
    net_dst_port,
    net_ttl,
    net_window,
    net_flag_syn,
    net_flag_ack,
    net_flag_rst
ORDER BY hits DESC
LIMIT 50;

