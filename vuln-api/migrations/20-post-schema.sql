-- Crear hypertable para wazuh_vulnerabilities (ejecutar después de crear la tabla)
-- \c vulnerabilidades_db;
-- Crear hypertable con columna de tiempo: detected_at

--

ALTER TABLE vulnerability_history
    DROP CONSTRAINT IF EXISTS vulnerability_history_vulnerability_id_fkey;



ALTER TABLE wazuh_vulnerabilities DROP CONSTRAINT IF EXISTS uniq_wazuh_vuln;
ALTER TABLE wazuh_vulnerabilities DROP CONSTRAINT IF EXISTS wazuh_vulnerabilities_pkey;

-- crear hypertable
SELECT create_hypertable('wazuh_vulnerabilities', 'detected_at',
    chunk_time_interval => INTERVAL '7 days',
    migrate_data => TRUE, if_not_exists => TRUE);

-- Índices para acelerar filtros y ordenamientos frecuentes
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_first_seen ON wazuh_vulnerabilities (first_seen);
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_last_seen ON wazuh_vulnerabilities (last_seen);
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_agent_id ON wazuh_vulnerabilities (agent_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_cve_id ON wazuh_vulnerabilities (cve_id);
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_package_name ON wazuh_vulnerabilities (package_name);
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_severity ON wazuh_vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS idx_wazuh_vuln_status ON wazuh_vulnerabilities (status);


CREATE OR REPLACE FUNCTION dwell_days(first_seen timestamptz, last_seen timestamptz)
RETURNS double precision LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT EXTRACT(EPOCH FROM (last_seen - first_seen)) / 86400.0;
$$;

-- Dias desde que se detectó hasta ahora
CREATE OR REPLACE FUNCTION total_age_days(first_seen timestamptz)
RETURNS double precision LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT EXTRACT(EPOCH FROM (now() - first_seen)) / 86400.0;
$$;

-- marcar casilla
CREATE OR REPLACE FUNCTION vulns_in_range(
    p_start timestamptz,
    p_end timestamptz,
    p_connection_id integer DEFAULT NULL,
    p_severity text DEFAULT NULL
)
RETURNS SETOF wazuh_vulnerabilities
LANGUAGE plpgsql STABLE AS $$
BEGIN
    RETURN QUERY
    SELECT *
    FROM wazuh_vulnerabilities v
    WHERE v.detected_at >=p_start
        AND v.detected_at < p_end
        AND (p_connection_id IS NULL OR v.connection_id = p_connection_id)
        AND (p_severity IS NULL OR v.severity = p_severity);
END;
$$;
