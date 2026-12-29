--
-- PostgreSQL database cluster dump
--

\restrict IRC6lmDTbYofGG8eVEX9VsGgQ7eepdQ9QdzQrhNbe1ROrkZezBaEbLovFgrvjBc

SET default_transaction_read_only = off;

SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;

--
-- Roles
--

CREATE ROLE fw_ingest;
ALTER ROLE fw_ingest WITH NOSUPERUSER INHERIT NOCREATEROLE NOCREATEDB LOGIN NOREPLICATION NOBYPASSRLS;
CREATE ROLE loguser;
ALTER ROLE loguser WITH NOSUPERUSER INHERIT NOCREATEROLE NOCREATEDB LOGIN NOREPLICATION NOBYPASSRLS;

CREATE ROLE fw_process;
ALTER ROLE fw_process WITH
    NOSUPERUSER
    INHERIT
    NOCREATEROLE
    NOCREATEDB
    LOGIN
    NOREPLICATION
    NOBYPASSRLS;
    
--
-- User Configurations
--






\unrestrict IRC6lmDTbYofGG8eVEX9VsGgQ7eepdQ9QdzQrhNbe1ROrkZezBaEbLovFgrvjBc

--
-- PostgreSQL database cluster dump complete
--

