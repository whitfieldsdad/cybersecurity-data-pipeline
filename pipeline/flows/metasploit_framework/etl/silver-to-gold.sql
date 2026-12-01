CREATE OR REPLACE TABLE _modules AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/metasploit-framework/modules.parquet'
);

CREATE OR REPLACE TABLE _modules_to_cves AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/metasploit-framework/modules-to-cves.parquet'
);

CREATE OR REPLACE TABLE _modules_to_cwes AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/metasploit-framework/modules-to-cwes.parquet'
);

CREATE OR REPLACE TABLE _modules_to_attack AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/metasploit-framework/modules-to-attack.parquet'
);

-- Modules
CREATE OR REPLACE TABLE modules AS (
    SELECT * FROM _modules
);

-- Modules to CVEs
CREATE OR REPLACE TABLE modules_to_cves AS (
    SELECT * FROM _modules_to_cves
);

-- Modules to CWEs
CREATE OR REPLACE TABLE modules_to_cwes AS (
    SELECT * FROM _modules_to_cwes
);

-- Modules to ATT&CK
CREATE OR REPLACE TABLE modules_to_attack AS (
    SELECT * FROM _modules_to_attack
);

COPY modules TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/metasploit-framework/modules.parquet';
COPY modules_to_cves TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/metasploit-framework/modules-to-cves.parquet';
COPY modules_to_cwes TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/metasploit-framework/modules-to-cwes.parquet';
COPY modules_to_attack TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/metasploit-framework/modules-to-attack.parquet';