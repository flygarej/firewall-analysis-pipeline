--
-- PostgreSQL database dump
--

\restrict JidSeUWQLXh8DXnkXlCir7pbEafySsnwDGMdIQveB94gutmzUhME0edhtsvfMGq

-- Dumped from database version 18.4 (Debian 18.4-1.pgdg13+1)
-- Dumped by pg_dump version 18.7 (Ubuntu 18.7-0ubuntu0.26.04.1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: firewall; Type: SCHEMA; Schema: -; Owner: loguser
--

CREATE SCHEMA firewall;


ALTER SCHEMA firewall OWNER TO loguser;

--
-- Name: insert_event(jsonb); Type: FUNCTION; Schema: firewall; Owner: loguser
--

CREATE FUNCTION firewall.insert_event(j jsonb) RETURNS bigint
    LANGUAGE plpgsql
    AS $$

DECLARE
    v_event_id bigint;

BEGIN
INSERT INTO firewall.events (
    event_type, event_uuid, parser_version,
    reported_at, received_at,
    reported_tz, received_tz,
    observer_host, observer_ip, observer_name,
    fw_rule_key, fw_rule_id, fw_zone, fw_action,
    net_iface, net_ip_family,
    net_src_ip, net_dst_ip, net_protocol,
    net_src_port, net_dst_port,
    net_ttl, net_seq, net_window,
    net_flag_syn, net_flag_ack, net_flag_fin,
    net_flag_rst, net_flag_psh, net_flag_urg,
    raw_message
)
SELECT
    j->>'event_type',
    (j->>'event_uuid')::uuid,
    (j->>'parser_version')::integer,
    (j->>'reported_at')::timestamptz,
    (j->>'received_at')::timestamptz,
    j->>'reported_tz',
    j->>'received_tz',
    j->>'observer_host',
    (j->>'observer_ip')::inet,
    j->>'observer_name',
    j->>'fw_rule_key',
    (j->>'fw_rule_id')::bigint,
    j->>'fw_zone',
    j->>'fw_action',
    j->>'net_iface',
    j->>'net_ip_family',
    (j->>'net_src_ip')::inet,
    (j->>'net_dst_ip')::inet,
    j->>'net_protocol',
    (j->>'net_src_port')::integer,
    (j->>'net_dst_port')::integer,
    (j->>'net_ttl')::integer,
    (j->>'net_seq')::bigint,
    (j->>'net_window')::integer,
    ((j->>'net_flag_syn')::integer)::boolean,
    ((j->>'net_flag_ack')::integer)::boolean,
    ((j->>'net_flag_fin')::integer)::boolean,
    ((j->>'net_flag_rst')::integer)::boolean,
    ((j->>'net_flag_psh')::integer)::boolean,
    ((j->>'net_flag_urg')::integer)::boolean,
    j->>'raw_message'
ON CONFLICT (event_uuid)
    WHERE event_uuid IS NOT NULL
    DO NOTHING
RETURNING id INTO v_event_id;

IF v_event_id IS NULL THEN

    SELECT e.id INTO v_event_id
    FROM firewall.events AS e
    WHERE e.event_uuid = (j->>'event_uuid')::uuid;

    IF v_event_id IS NULL THEN
        RAISE EXCEPTION 'Unable to resolve event UUID %', j->>'event_uuid';
    END IF;

END IF;

RETURN v_event_id;

END;
$$;


ALTER FUNCTION firewall.insert_event(j jsonb) OWNER TO loguser;

--
-- Name: ipv4_to_bigint(inet); Type: FUNCTION; Schema: firewall; Owner: loguser
--

CREATE FUNCTION firewall.ipv4_to_bigint(ip inet) RETURNS bigint
    LANGUAGE sql IMMUTABLE
    AS $$
SELECT
      split_part(host(ip), '.', 1)::bigint * 16777216
    + split_part(host(ip), '.', 2)::bigint * 65536
    + split_part(host(ip), '.', 3)::bigint * 256
    + split_part(host(ip), '.', 4)::bigint;
$$;


ALTER FUNCTION firewall.ipv4_to_bigint(ip inet) OWNER TO loguser;

--
-- Name: promote_stream_batch(integer); Type: FUNCTION; Schema: firewall; Owner: postgres
--

CREATE FUNCTION firewall.promote_stream_batch(p_limit integer) RETURNS TABLE(processed integer, failed integer)
    LANGUAGE plpgsql
    AS $$
DECLARE
    r record;
    v_event_id bigint;
    v_sqlstate text;
    v_message text;
BEGIN
    IF p_limit IS NULL OR p_limit < 1 THEN
        RAISE EXCEPTION 'Invalid batch size: %', p_limit;
    END IF;

    processed := 0;
    failed := 0;

    FOR r IN
        SELECT s.id, s.payload
        FROM firewall.stream_staging AS s
        WHERE s.processed_at IS NULL
          AND s.processed_event_id IS NULL
          AND s.failed_at IS NULL
          AND s.payload->>'uuid' IS NOT NULL
        ORDER BY s.id
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    LOOP
        v_event_id := NULL;
        v_sqlstate := NULL;
        v_message := NULL;

        BEGIN
            v_event_id := firewall.insert_event(
                firewall.transform_event(r.payload)
            );

        EXCEPTION
            WHEN data_exception
              OR not_null_violation
              OR check_violation
            THEN
                GET STACKED DIAGNOSTICS
                    v_sqlstate = RETURNED_SQLSTATE,
                    v_message = MESSAGE_TEXT;
        END;

        IF v_sqlstate IS NULL THEN
            UPDATE firewall.stream_staging
            SET processed_at = clock_timestamp(),
                processed_event_id = v_event_id
            WHERE id = r.id;

            processed := processed + 1;
        ELSE
            UPDATE firewall.stream_staging
            SET failed_at = clock_timestamp(),
                failure_sqlstate = v_sqlstate,
                failure_message = v_message
            WHERE id = r.id;

            failed := failed + 1;
        END IF;
    END LOOP;

    RETURN NEXT;
END;
$$;


ALTER FUNCTION firewall.promote_stream_batch(p_limit integer) OWNER TO postgres;

--
-- Name: purge_processed_stream(); Type: FUNCTION; Schema: firewall; Owner: loguser
--

CREATE FUNCTION firewall.purge_processed_stream() RETURNS bigint
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
    WITH removed AS (
        DELETE FROM firewall.stream_staging
        WHERE processed_at < now() - interval '7 days'
        RETURNING 1
    )
    SELECT count(*) FROM removed;
$$;


ALTER FUNCTION firewall.purge_processed_stream() OWNER TO loguser;

--
-- Name: transform_event(jsonb); Type: FUNCTION; Schema: firewall; Owner: postgres
--

CREATE FUNCTION firewall.transform_event(j jsonb) RETURNS jsonb
    LANGUAGE sql
    AS $_$

WITH extracted AS (
    SELECT
        COALESCE(
            NULLIF(j #>> '{$!,network,protocol}', ''),
            lower(substring(j->>'rawmsg' FROM ' PROTO=([A-Za-z0-9]+)'))
        ) AS protocol,

        j #>> '{$!,network,ip_family}' AS ip_family
)

SELECT jsonb_build_object(

    'event_uuid',       j->>'uuid',
    'event_type',       j #>> '{$!,event,kind}',
    'parser_version',   NULLIF(j #>> '{$!,event,parser_version}', '')::integer,
    'reported_at',      j->>'timereported',
    'received_at',      j->>'timegenerated',
    'reported_tz',      j #>> '{$!,event,reported_tz}',
    'received_tz',      j #>> '{$!,event,received_tz}',
    'observer_host',    j->>'hostname',
    'observer_ip',      NULLIF(j->>'fromhost-ip', ''),
    'observer_name',    j #>> '{$!,observer,name}',
    'fw_rule_key',      j #>> '{$!,firewall,rule_key}',
    'fw_rule_id',       NULLIF(j #>> '{$!,firewall,rule_id}', ''),
    'fw_zone',          j #>> '{$!,firewall,zone}',
    'fw_action',        j #>> '{$!,firewall,action}',
    'net_iface',       j #>> '{$!,network,iface}',
    'net_ip_family',   ip_family,
    'net_src_ip',       NULLIF(j #>> '{$!,network,src_ip}', ''),
    'net_dst_ip',       NULLIF(j #>> '{$!,network,dst_ip}', ''),
    'net_protocol',    CASE
                           WHEN protocol = '2' THEN 'igmp'
                           ELSE lower(protocol)
                       END,
    'net_src_port',    NULLIF(j #>> '{$!,network,src_port}', '')::integer,
    'net_dst_port',    NULLIF(j #>> '{$!,network,dst_port}', '')::integer,
    'net_ttl',         COALESCE(
                           NULLIF(j #>> '{$!,network,ttl}', ''),
                           CASE WHEN ip_family = 'ipv6' THEN
                               substring(j->>'rawmsg' FROM ' HOPLIMIT=([0-9]+)')
                           END
                       )::integer,
    'net_seq',         NULLIF(j #>> '{$!,network,seq}', '')::bigint,
    'net_window',      NULLIF(j #>> '{$!,network,window}', '')::integer,
    'net_flag_syn',    CASE WHEN lower(protocol) = 'tcp'
                           THEN NULLIF(j #>> '{$!,network,tcp_flags,syn}', '')::integer END,
    'net_flag_ack',    CASE WHEN lower(protocol) = 'tcp'
                           THEN NULLIF(j #>> '{$!,network,tcp_flags,ack}', '')::integer END,
    'net_flag_fin',    CASE WHEN lower(protocol) = 'tcp'
                           THEN NULLIF(j #>> '{$!,network,tcp_flags,fin}', '')::integer END,
    'net_flag_rst',    CASE WHEN lower(protocol) = 'tcp'
                           THEN NULLIF(j #>> '{$!,network,tcp_flags,rst}', '')::integer END,
    'net_flag_psh',    CASE WHEN lower(protocol) = 'tcp'
                           THEN NULLIF(j #>> '{$!,network,tcp_flags,psh}', '')::integer END,
    'net_flag_urg',    CASE WHEN lower(protocol) = 'tcp'
                           THEN NULLIF(j #>> '{$!,network,tcp_flags,urg}', '')::integer END,
    'raw_message',     j->>'rawmsg'

)
FROM extracted;

$_$;


ALTER FUNCTION firewall.transform_event(j jsonb) OWNER TO postgres;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: classification_rules; Type: TABLE; Schema: firewall; Owner: postgres
--

CREATE TABLE firewall.classification_rules (
    id bigint NOT NULL,
    rule_name text NOT NULL,
    priority integer DEFAULT 100 NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    src_network cidr,
    dst_network cidr,
    net_iface text,
    fw_zone text,
    net_protocol text,
    net_dst_port integer,
    net_ttl integer,
    traffic_class text NOT NULL,
    source_name text,
    organization text,
    confidence text NOT NULL,
    reason text NOT NULL,
    evidence text,
    verified_at timestamp with time zone,
    net_src_port integer,
    CONSTRAINT classification_rules_check CHECK ((num_nonnulls(src_network, dst_network, net_iface, fw_zone, net_protocol, net_src_port, net_dst_port, net_ttl) > 0)),
    CONSTRAINT classification_rules_confidence_check CHECK ((confidence = ANY (ARRAY['high'::text, 'medium'::text, 'low'::text]))),
    CONSTRAINT classification_rules_net_src_port_check CHECK (((net_src_port >= 0) AND (net_src_port <= 65535)))
);


ALTER TABLE firewall.classification_rules OWNER TO postgres;

--
-- Name: classification_rules_id_seq; Type: SEQUENCE; Schema: firewall; Owner: postgres
--

ALTER TABLE firewall.classification_rules ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME firewall.classification_rules_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: event_staging; Type: TABLE; Schema: firewall; Owner: loguser
--

CREATE TABLE firewall.event_staging (
    line text NOT NULL
);


ALTER TABLE firewall.event_staging OWNER TO loguser;

--
-- Name: events; Type: TABLE; Schema: firewall; Owner: loguser
--

CREATE TABLE firewall.events (
    id bigint NOT NULL,
    event_type text NOT NULL,
    parser_version integer NOT NULL,
    reported_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone NOT NULL,
    observer_host text,
    observer_ip inet,
    observer_name text,
    fw_rule_key text,
    fw_rule_id bigint,
    fw_zone text,
    fw_action text,
    net_iface text,
    net_ip_family text,
    net_src_ip inet,
    net_dst_ip inet,
    net_protocol text,
    net_src_port integer,
    net_dst_port integer,
    net_ttl integer,
    net_seq bigint,
    net_window integer,
    net_flag_syn boolean,
    net_flag_ack boolean,
    net_flag_fin boolean,
    net_flag_rst boolean,
    net_flag_psh boolean,
    net_flag_urg boolean,
    raw_message text,
    inserted_at timestamp with time zone DEFAULT now() NOT NULL,
    received_tz text,
    reported_tz text,
    mirai_signature boolean GENERATED ALWAYS AS ((net_flag_syn AND (family(net_dst_ip) = 4) AND (net_seq = firewall.ipv4_to_bigint(net_dst_ip)))) STORED,
    event_uuid uuid,
    CONSTRAINT events_event_type_check CHECK ((event_type = 'firewall'::text)),
    CONSTRAINT events_fw_action_check CHECK ((fw_action = ANY (ARRAY['drop'::text, 'accept'::text, 'reject'::text, 'other'::text]))),
    CONSTRAINT events_net_protocol_check CHECK ((net_protocol ~ '^[a-z0-9][a-z0-9_-]*$'::text))
);


ALTER TABLE firewall.events OWNER TO loguser;

--
-- Name: events_enriched; Type: VIEW; Schema: firewall; Owner: postgres
--

CREATE VIEW firewall.events_enriched AS
 SELECT e.id,
    e.event_type,
    e.parser_version,
    e.reported_at,
    e.received_at,
    e.observer_host,
    e.observer_ip,
    e.observer_name,
    e.fw_rule_key,
    e.fw_rule_id,
    e.fw_zone,
    e.fw_action,
    e.net_iface,
    e.net_ip_family,
    e.net_src_ip,
    e.net_dst_ip,
    e.net_protocol,
    e.net_src_port,
    e.net_dst_port,
    e.net_ttl,
    e.net_seq,
    e.net_window,
    e.net_flag_syn,
    e.net_flag_ack,
    e.net_flag_fin,
    e.net_flag_rst,
    e.net_flag_psh,
    e.net_flag_urg,
    e.raw_message,
    e.inserted_at,
    e.received_tz,
    e.reported_tz,
    e.mirai_signature,
    e.event_uuid,
    COALESCE(r.traffic_class, 'unclassified'::text) AS traffic_class,
    r.rule_name AS classification_rule,
    r.source_name,
    r.organization AS source_organization,
    r.confidence AS classification_confidence,
    r.reason AS classification_reason
   FROM (firewall.events e
     LEFT JOIN LATERAL ( SELECT r_1.id,
            r_1.rule_name,
            r_1.priority,
            r_1.enabled,
            r_1.src_network,
            r_1.dst_network,
            r_1.net_iface,
            r_1.fw_zone,
            r_1.net_protocol,
            r_1.net_dst_port,
            r_1.net_ttl,
            r_1.traffic_class,
            r_1.source_name,
            r_1.organization,
            r_1.confidence,
            r_1.reason,
            r_1.evidence,
            r_1.verified_at,
            r_1.net_src_port
           FROM firewall.classification_rules r_1
          WHERE (r_1.enabled AND ((r_1.src_network IS NULL) OR (e.net_src_ip <<= (r_1.src_network)::inet)) AND ((r_1.dst_network IS NULL) OR (e.net_dst_ip <<= (r_1.dst_network)::inet)) AND ((r_1.net_iface IS NULL) OR (e.net_iface = r_1.net_iface)) AND ((r_1.fw_zone IS NULL) OR (e.fw_zone = r_1.fw_zone)) AND ((r_1.net_protocol IS NULL) OR (e.net_protocol = r_1.net_protocol)) AND ((r_1.net_src_port IS NULL) OR (e.net_src_port = r_1.net_src_port)) AND ((r_1.net_dst_port IS NULL) OR (e.net_dst_port = r_1.net_dst_port)) AND ((r_1.net_ttl IS NULL) OR (e.net_ttl = r_1.net_ttl)))
          ORDER BY r_1.priority, (masklen((r_1.src_network)::inet)) DESC NULLS LAST, r_1.id
         LIMIT 1) r ON (true));


ALTER VIEW firewall.events_enriched OWNER TO postgres;

--
-- Name: events_id_seq; Type: SEQUENCE; Schema: firewall; Owner: loguser
--

CREATE SEQUENCE firewall.events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE firewall.events_id_seq OWNER TO loguser;

--
-- Name: events_id_seq; Type: SEQUENCE OWNED BY; Schema: firewall; Owner: loguser
--

ALTER SEQUENCE firewall.events_id_seq OWNED BY firewall.events.id;


--
-- Name: imported_files; Type: TABLE; Schema: firewall; Owner: loguser
--

CREATE TABLE firewall.imported_files (
    id bigint NOT NULL,
    source_host text NOT NULL,
    source_path text NOT NULL,
    source_size bigint,
    source_sha256 text NOT NULL,
    imported_at timestamp with time zone DEFAULT now() NOT NULL,
    row_count bigint NOT NULL
);


ALTER TABLE firewall.imported_files OWNER TO loguser;

--
-- Name: imported_files_id_seq; Type: SEQUENCE; Schema: firewall; Owner: loguser
--

CREATE SEQUENCE firewall.imported_files_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


ALTER SEQUENCE firewall.imported_files_id_seq OWNER TO loguser;

--
-- Name: imported_files_id_seq; Type: SEQUENCE OWNED BY; Schema: firewall; Owner: loguser
--

ALTER SEQUENCE firewall.imported_files_id_seq OWNED BY firewall.imported_files.id;


--
-- Name: mirai_events; Type: VIEW; Schema: firewall; Owner: loguser
--

CREATE VIEW firewall.mirai_events AS
 SELECT id,
    event_type,
    parser_version,
    reported_at,
    received_at,
    observer_host,
    observer_ip,
    observer_name,
    fw_rule_key,
    fw_rule_id,
    fw_zone,
    fw_action,
    net_iface,
    net_ip_family,
    net_src_ip,
    net_dst_ip,
    net_protocol,
    net_src_port,
    net_dst_port,
    net_ttl,
    net_seq,
    net_window,
    net_flag_syn,
    net_flag_ack,
    net_flag_fin,
    net_flag_rst,
    net_flag_psh,
    net_flag_urg,
    raw_message,
    inserted_at,
    received_tz,
    reported_tz,
    mirai_signature
   FROM firewall.events
  WHERE mirai_signature;


ALTER VIEW firewall.mirai_events OWNER TO loguser;

--
-- Name: stream_staging; Type: TABLE; Schema: firewall; Owner: loguser
--

CREATE TABLE firewall.stream_staging (
    id bigint NOT NULL,
    ingested_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    payload jsonb NOT NULL,
    processed_at timestamp with time zone,
    processed_event_id bigint,
    failed_at timestamp with time zone,
    failure_sqlstate text,
    failure_message text,
    CONSTRAINT stream_staging_failure_state_check CHECK ((((failed_at IS NULL) AND (failure_sqlstate IS NULL) AND (failure_message IS NULL)) OR ((failed_at IS NOT NULL) AND (failure_sqlstate IS NOT NULL) AND (failure_message IS NOT NULL) AND (processed_at IS NULL) AND (processed_event_id IS NULL)))),
    CONSTRAINT stream_staging_processing_state_check CHECK (((processed_at IS NULL) = (processed_event_id IS NULL)))
);


ALTER TABLE firewall.stream_staging OWNER TO loguser;

--
-- Name: stream_staging_id_seq; Type: SEQUENCE; Schema: firewall; Owner: loguser
--

ALTER TABLE firewall.stream_staging ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME firewall.stream_staging_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: telnet_scans; Type: VIEW; Schema: firewall; Owner: loguser
--

CREATE VIEW firewall.telnet_scans AS
 SELECT id,
    event_type,
    parser_version,
    reported_at,
    received_at,
    observer_host,
    observer_ip,
    observer_name,
    fw_rule_key,
    fw_rule_id,
    fw_zone,
    fw_action,
    net_iface,
    net_ip_family,
    net_src_ip,
    net_dst_ip,
    net_protocol,
    net_src_port,
    net_dst_port,
    net_ttl,
    net_seq,
    net_window,
    net_flag_syn,
    net_flag_ack,
    net_flag_fin,
    net_flag_rst,
    net_flag_psh,
    net_flag_urg,
    raw_message,
    inserted_at
   FROM firewall.events
  WHERE (net_dst_port = ANY (ARRAY[23, 2323]));


ALTER VIEW firewall.telnet_scans OWNER TO loguser;

--
-- Name: events id; Type: DEFAULT; Schema: firewall; Owner: loguser
--

ALTER TABLE ONLY firewall.events ALTER COLUMN id SET DEFAULT nextval('firewall.events_id_seq'::regclass);


--
-- Name: imported_files id; Type: DEFAULT; Schema: firewall; Owner: loguser
--

ALTER TABLE ONLY firewall.imported_files ALTER COLUMN id SET DEFAULT nextval('firewall.imported_files_id_seq'::regclass);


--
-- Name: classification_rules classification_rules_pkey; Type: CONSTRAINT; Schema: firewall; Owner: postgres
--

ALTER TABLE ONLY firewall.classification_rules
    ADD CONSTRAINT classification_rules_pkey PRIMARY KEY (id);


--
-- Name: classification_rules classification_rules_rule_name_key; Type: CONSTRAINT; Schema: firewall; Owner: postgres
--

ALTER TABLE ONLY firewall.classification_rules
    ADD CONSTRAINT classification_rules_rule_name_key UNIQUE (rule_name);


--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: firewall; Owner: loguser
--

ALTER TABLE ONLY firewall.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (id);


--
-- Name: imported_files imported_files_pkey; Type: CONSTRAINT; Schema: firewall; Owner: loguser
--

ALTER TABLE ONLY firewall.imported_files
    ADD CONSTRAINT imported_files_pkey PRIMARY KEY (id);


--
-- Name: imported_files imported_files_source_host_source_path_source_sha256_key; Type: CONSTRAINT; Schema: firewall; Owner: loguser
--

ALTER TABLE ONLY firewall.imported_files
    ADD CONSTRAINT imported_files_source_host_source_path_source_sha256_key UNIQUE (source_host, source_path, source_sha256);


--
-- Name: stream_staging stream_staging_pkey; Type: CONSTRAINT; Schema: firewall; Owner: loguser
--

ALTER TABLE ONLY firewall.stream_staging
    ADD CONSTRAINT stream_staging_pkey PRIMARY KEY (id);


--
-- Name: events_action_time_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_action_time_idx ON firewall.events USING btree (fw_action, reported_at DESC);


--
-- Name: events_dst_port_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_dst_port_idx ON firewall.events USING btree (net_dst_port);


--
-- Name: events_dst_port_time_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_dst_port_time_idx ON firewall.events USING btree (net_dst_port, reported_at);


--
-- Name: events_mirai_signature_time_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_mirai_signature_time_idx ON firewall.events USING btree (reported_at) WHERE mirai_signature;


--
-- Name: events_reported_at_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_reported_at_idx ON firewall.events USING btree (reported_at);


--
-- Name: events_src_ip_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_src_ip_idx ON firewall.events USING btree (net_src_ip);


--
-- Name: events_src_ip_time_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX events_src_ip_time_idx ON firewall.events USING btree (net_src_ip, reported_at);


--
-- Name: events_uuid_uq; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE UNIQUE INDEX events_uuid_uq ON firewall.events USING btree (event_uuid) WHERE (event_uuid IS NOT NULL);


--
-- Name: stream_staging_pending_idx; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE INDEX stream_staging_pending_idx ON firewall.stream_staging USING btree (id) WHERE ((processed_at IS NULL) AND (processed_event_id IS NULL) AND (failed_at IS NULL) AND ((payload ->> 'uuid'::text) IS NOT NULL));


--
-- Name: stream_staging_uuid_uq; Type: INDEX; Schema: firewall; Owner: loguser
--

CREATE UNIQUE INDEX stream_staging_uuid_uq ON firewall.stream_staging USING btree ((((payload ->> 'uuid'::text))::uuid)) WHERE ((payload ->> 'uuid'::text) IS NOT NULL);


--
-- Name: SCHEMA firewall; Type: ACL; Schema: -; Owner: loguser
--

GRANT USAGE ON SCHEMA firewall TO fw_ingest;
GRANT USAGE ON SCHEMA firewall TO fw_process;


--
-- Name: FUNCTION insert_event(j jsonb); Type: ACL; Schema: firewall; Owner: loguser
--

GRANT ALL ON FUNCTION firewall.insert_event(j jsonb) TO fw_process;


--
-- Name: FUNCTION promote_stream_batch(p_limit integer); Type: ACL; Schema: firewall; Owner: postgres
--

REVOKE ALL ON FUNCTION firewall.promote_stream_batch(p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION firewall.promote_stream_batch(p_limit integer) TO loguser;
GRANT ALL ON FUNCTION firewall.promote_stream_batch(p_limit integer) TO fw_process;


--
-- Name: FUNCTION purge_processed_stream(); Type: ACL; Schema: firewall; Owner: loguser
--

REVOKE ALL ON FUNCTION firewall.purge_processed_stream() FROM PUBLIC;
GRANT ALL ON FUNCTION firewall.purge_processed_stream() TO fw_process;


--
-- Name: FUNCTION transform_event(j jsonb); Type: ACL; Schema: firewall; Owner: postgres
--

GRANT ALL ON FUNCTION firewall.transform_event(j jsonb) TO fw_process;


--
-- Name: TABLE classification_rules; Type: ACL; Schema: firewall; Owner: postgres
--

GRANT SELECT ON TABLE firewall.classification_rules TO loguser;


--
-- Name: COLUMN events.id; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT SELECT(id) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.event_type; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(event_type) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.parser_version; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(parser_version) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.reported_at; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(reported_at) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.received_at; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(received_at) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.observer_host; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(observer_host) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.observer_ip; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(observer_ip) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.observer_name; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(observer_name) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.fw_rule_key; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(fw_rule_key) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.fw_rule_id; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(fw_rule_id) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.fw_zone; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(fw_zone) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.fw_action; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(fw_action) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_iface; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_iface) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_ip_family; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_ip_family) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_src_ip; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_src_ip) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_dst_ip; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_dst_ip) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_protocol; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_protocol) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_src_port; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_src_port) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_dst_port; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_dst_port) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_ttl; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_ttl) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_seq; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_seq) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_window; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_window) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_flag_syn; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_flag_syn) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_flag_ack; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_flag_ack) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_flag_fin; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_flag_fin) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_flag_rst; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_flag_rst) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_flag_psh; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_flag_psh) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.net_flag_urg; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(net_flag_urg) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.raw_message; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(raw_message) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.received_tz; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(received_tz) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.reported_tz; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(reported_tz) ON TABLE firewall.events TO fw_process;


--
-- Name: COLUMN events.event_uuid; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT SELECT(event_uuid),INSERT(event_uuid) ON TABLE firewall.events TO fw_process;


--
-- Name: TABLE events_enriched; Type: ACL; Schema: firewall; Owner: postgres
--

GRANT SELECT ON TABLE firewall.events_enriched TO loguser;


--
-- Name: SEQUENCE events_id_seq; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT USAGE ON SEQUENCE firewall.events_id_seq TO fw_process;


--
-- Name: COLUMN stream_staging.id; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT SELECT(id) ON TABLE firewall.stream_staging TO fw_process;


--
-- Name: COLUMN stream_staging.payload; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT INSERT(payload) ON TABLE firewall.stream_staging TO fw_ingest;
GRANT SELECT(payload) ON TABLE firewall.stream_staging TO fw_process;


--
-- Name: COLUMN stream_staging.processed_at; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT SELECT(processed_at),UPDATE(processed_at) ON TABLE firewall.stream_staging TO fw_process;


--
-- Name: COLUMN stream_staging.processed_event_id; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT SELECT(processed_event_id),UPDATE(processed_event_id) ON TABLE firewall.stream_staging TO fw_process;


--
-- Name: COLUMN stream_staging.failed_at; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT SELECT(failed_at),UPDATE(failed_at) ON TABLE firewall.stream_staging TO fw_process;


--
-- Name: COLUMN stream_staging.failure_sqlstate; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT UPDATE(failure_sqlstate) ON TABLE firewall.stream_staging TO fw_process;


--
-- Name: COLUMN stream_staging.failure_message; Type: ACL; Schema: firewall; Owner: loguser
--

GRANT UPDATE(failure_message) ON TABLE firewall.stream_staging TO fw_process;


--
-- PostgreSQL database dump complete
--

\unrestrict JidSeUWQLXh8DXnkXlCir7pbEafySsnwDGMdIQveB94gutmzUhME0edhtsvfMGq

