-- Los scripts de /docker-entrypoint-initdb.d solo se ejecutan al crear el volumen.
-- Asegurar la extensión también en bases existentes antes de usar sus funciones.
-- IF NOT EXISTS permite volver a ejecutar la migración en cada arranque.
CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Identificar los agentes por conexión y nombre antes de quitar el ID de Wazuh.
-- Esto conserva agents.id y las relaciones de agent_groups, que usan ese ID local.
CREATE UNIQUE INDEX IF NOT EXISTS uniq_agent_connection_name ON agents (connection_id, name);
ALTER TABLE agents DROP COLUMN IF EXISTS agent_id;

-- Estado operacional del agente (active, disconnected, pending, never_connected).
-- create_all no modifica tablas existentes, por eso se agrega aquí de forma idempotente.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS status VARCHAR(32) NOT NULL DEFAULT 'unknown';

-- Último escaneo exitoso del Indexer, para cerrar los intervalos de la línea de tiempo.
ALTER TABLE wazuh_connections ADD COLUMN IF NOT EXISTS last_sync_at TIMESTAMPTZ;

-- La hypertable se particiona por detected_at. Antes de convertirla hay que
-- quitar la FK que apunta a ella y las claves únicas que no incluyen esa fecha.
ALTER TABLE vulnerability_history
    DROP CONSTRAINT IF EXISTS vulnerability_history_vulnerability_id_fkey;



ALTER TABLE wazuh_vulnerabilities DROP CONSTRAINT IF EXISTS uniq_wazuh_vuln;
ALTER TABLE wazuh_vulnerabilities DROP CONSTRAINT IF EXISTS wazuh_vulnerabilities_pkey;

-- Convertir la tabla existente en una hypertable con intervalos de siete días.
-- migrate_data conserva y migra sus filas; if_not_exists tolera conversiones previas.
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
