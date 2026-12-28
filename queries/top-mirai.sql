SELECT
	net_src_ip AS source_ip,
	count(*) AS hits,
	min(reported_at) as first_seen,
	max(reported_at) as last_seen
            FROM firewall.events
            WHERE reported_at >= now() - interval '14 days'
	    AND mirai_signature = true
            GROUP BY net_src_ip
            ORDER BY hits DESC
            LIMIT 30;
	    
