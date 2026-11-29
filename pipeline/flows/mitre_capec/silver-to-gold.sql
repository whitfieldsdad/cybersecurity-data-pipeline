SET preserve_insertion_order = false;

CREATE OR REPLACE TABLE _techniques AS (
    SELECT * FROM '/home/tyler/src/whitfieldsdad/data/layers/silver/relational/mitre-capec/techniques.parquet'
);

COPY _techniques TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/mitre-capec/techniques.parquet';