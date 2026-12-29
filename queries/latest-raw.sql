SELECT raw_message
FROM firewall.events
WHERE net_src_ip <<= :'subnet'
   OR net_dst_ip <<= :'subnet'
ORDER BY reported_at DESC, id DESC
LIMIT 1;
