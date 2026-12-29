SELECT
    net_src_ip AS source_ip,
    count(*) AS hits,
    count(DISTINCT net_dst_port) AS target_ports,
    string_agg(
        DISTINCT fw_zone, ', ' ORDER BY fw_zone
    ) AS zones,
    string_agg(
        DISTINCT net_iface, ', ' ORDER BY net_iface
    ) AS interfaces,
    string_agg(
        DISTINCT traffic_class, ', ' ORDER BY traffic_class
    ) AS traffic_class,
    min(reported_at) AS first_seen,
    max(reported_at) AS last_seen
FROM firewall.events_enriched
WHERE reported_at >= now() - interval '14 days'
  AND mirai_signature IS TRUE
GROUP BY net_src_ip
ORDER BY hits DESC
LIMIT 30;

	    
