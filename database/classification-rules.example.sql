-- Example classification rules for firewall.events_enriched.
--
-- Apply after database/schema.sql; the rules are optional.
-- Adapt interface names, firewall zones and addresses to your own router.
-- The examples below use the reference UniFi Dream Router topology.
-- Do not treat these examples as verified observations on your network.
--
-- Smaller priority numbers win. NULL match fields act as wildcards.
-- The WAN rules are fallbacks; more specific rules take precedence.
-- Classification never changes or discards the original firewall events.
--
-- Running this file again leaves existing named rules unchanged.
-- To revise an installed rule, use an explicit UPDATE.
-- verified_at remains NULL until the operator verifies a rule locally.

BEGIN;

INSERT INTO firewall.classification_rules (
    rule_name,
    priority,
    src_network,
    dst_network,
    net_iface,
    fw_zone,
    net_protocol,
    net_src_port,
    net_dst_port,
    net_ttl,
    traffic_class,
    confidence,
    reason,
    evidence
)
VALUES
    -- WAN ingress fallbacks. Replace eth3 and zone names as required.
    (
        'unclassified-wan-local', 1000,
        NULL, NULL, 'eth3', 'WAN_LOCAL', NULL,
        NULL, NULL, NULL,
        'unclassified_external', 'medium',
        'Traffic entering the router from the WAN without a more specific classification',
        'Example topology; confirm that the interface and zone represent WAN ingress'
    ),
    (
        'unclassified-wan-lan', 1000,
        NULL, NULL, 'eth3', 'WAN_LAN', NULL,
        NULL, NULL, NULL,
        'unclassified_external', 'medium',
        'WAN traffic directed towards the LAN without a more specific classification',
        'Example topology; confirm local interface and zone mapping'
    ),
    (
        'unclassified-wan-dmz', 1000,
        NULL, NULL, 'eth3', 'WAN_DMZ', NULL,
        NULL, NULL, NULL,
        'unclassified_external', 'medium',
        'WAN traffic directed towards the DMZ without a more specific classification',
        'Example topology; confirm local interface and zone mapping'
    ),

    -- Optional local multicast control example. Remove if not applicable.
    (
        'dmz-igmp-query', 10,
        '0.0.0.0/32', '224.0.0.1/32', 'br6', 'DMZ_LOCAL', 'igmp',
        NULL, NULL, 1,
        'expected_multicast_control', 'medium',
        'Probable local IGMP membership query',
        'Consistent with RFC 4541 proxy query behaviour; verify periodicity and local origin'
    ),

    -- Optional UniFi discovery example. Replace the gateway address and
    -- bridge/zone names. Do not apply to arbitrary UDP port 10001 traffic.
    (
        'dmz-ubiquiti-discovery', 10,
        '192.168.7.1/32', '255.255.255.255/32', 'br6', 'DMZ_LOCAL', 'udp',
        NULL, 10001, 64,
        'expected_discovery', 'medium',
        'Probable Ubiquiti device discovery broadcast',
        'Reference deployment exhibited repeated three-packet bursts; verify on this network'
    )
ON CONFLICT (rule_name) DO NOTHING;

COMMIT;

-- Optional inspection:
-- SELECT rule_name, priority, traffic_class, confidence, verified_at
-- FROM firewall.classification_rules
-- ORDER BY priority, rule_name;
