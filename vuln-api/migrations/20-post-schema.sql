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
RETURNS double precision LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
BEGIN
    RETURN EXTRACT(EPOCH FROM (last_seen - first_seen)) / 86400.0;
END;
$$;

CREATE OR REPLACE FUNCTION total_age_days(first_seen timestamptz)
RETURNS double precision LANGUAGE plpgsql STABLE PARALLEL SAFE AS $$
BEGIN
    RETURN EXTRACT(EPOCH FROM (now() - first_seen)) / 86400.0;
END;
$$;
