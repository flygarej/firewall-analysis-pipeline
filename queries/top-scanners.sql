SELECT net_src_ip, count(*) AS hits,
       min(reported_at) as first_seen,
       max(reported_at) as last_seen
            FROM firewall.events
            WHERE reported_at >= now() - interval '7 days'
            GROUP BY net_src_ip
            ORDER BY hits DESC
            LIMIT 30;
	    
