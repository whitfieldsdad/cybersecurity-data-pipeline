-- Memory notes:
--   * Nothing is materialized: every statement streams parquet -> parquet, so the
--     multi-GB silver files are never loaded into the (in-memory) database.
--   * "Latest row per CVE" = semi-join against max("date") per CVE. The only state
--     held is a ~500k-entry hash table, instead of a full sort for ROW_NUMBER().
--   * threads = 1: with multiple threads the VARCHAR-keyed aggregate over the
--     date-ordered epss-scores file OOMs even at 4GB; single-threaded it peaks ~250MB.
SET preserve_insertion_order = false;
SET temp_directory = '/var/tmp/duckdb';
SET memory_limit = '512MB';
SET threads = 1;

COPY (FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-scores.parquet'))
    TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/epss-scores/epss-scores.parquet' (FORMAT PARQUET, COMPRESSION SNAPPY);

COPY (FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-score-changelog.parquet'))
    TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/epss-scores/epss-score-changelog.parquet' (FORMAT PARQUET, COMPRESSION SNAPPY);

COPY (FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-score-history.parquet'))
    TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/epss-scores/epss-score-history.parquet' (FORMAT PARQUET, COMPRESSION SNAPPY);

-- Most recent score per CVE
COPY (
    SELECT s.*
    FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-scores.parquet') AS s
    SEMI JOIN (
        SELECT cve, max("date") AS "date"
        FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-scores.parquet')
        GROUP BY cve
    ) AS m USING (cve, "date")
) TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/epss-scores/latest-epss-scores.parquet' (FORMAT PARQUET, COMPRESSION SNAPPY);

-- Most recent changelog entry per CVE
COPY (
    SELECT c.*
    FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-score-changelog.parquet') AS c
    SEMI JOIN (
        SELECT cve, max("date") AS "date"
        FROM read_parquet('/home/tyler/src/whitfieldsdad/data/layers/silver/relational/epss-scores/epss-score-changelog.parquet')
        GROUP BY cve
    ) AS m USING (cve, "date")
) TO '/home/tyler/src/whitfieldsdad/data/layers/gold/analyst/epss-scores/latest-epss-score-changelog.parquet' (FORMAT PARQUET, COMPRESSION SNAPPY);