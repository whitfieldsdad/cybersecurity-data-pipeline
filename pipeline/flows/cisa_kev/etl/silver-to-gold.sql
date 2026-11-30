CREATE OR REPLACE TABLE _vulnerabilities AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/cisa-kev/vulnerabilities.parquet'
);

CREATE OR REPLACE TABLE _cve_to_cwe AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/cisa-kev/cve-to-cwe.parquet'
);

-- Vulnerabilities
-- * TODO: add weakness names
CREATE OR REPLACE TABLE vulnerabilities AS (
    SELECT
        *,
        len(weakness_ids) > 0 AS has_weakness_ids
    FROM (
        SELECT 
            v.cve_id,
            v.vulnerability_name,
            v.product,
            v.project,
            v.date_added,
            v.due_date,
            v.known_ransomware_campaign_use,
            coalesce(list(c2c.cwe_id ORDER BY c2c.cwe_id) FILTER (WHERE c2c.cwe_id IS NOT NULL), []) AS weakness_ids
        FROM _vulnerabilities v
        LEFT JOIN _cve_to_cwe c2c ON v.cve_id = c2c.cve_id
        GROUP BY *
        ORDER BY v.date_added DESC
    )
);

-- TODO: add weakness names
CREATE OR REPLACE TABLE vulnerabilities_to_weaknesses AS (
    SELECT 
        v.cve_id,
        v.vulnerability_name,
        v.product,
        v.project,
        v.date_added,
        v.due_date,
        v.known_ransomware_campaign_use,
        c2c.cwe_id AS weakness_id
    FROM _vulnerabilities v
    LEFT JOIN _cve_to_cwe c2c ON v.cve_id = c2c.cve_id
    GROUP BY *
    ORDER BY v.date_added DESC
);

COPY vulnerabilities TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/cisa-kev/vulnerabilities.parquet';
COPY vulnerabilities_to_weaknesses TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/cisa-kev/vulnerabilities-to-weaknesses.parquet';