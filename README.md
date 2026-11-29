# Data pipeline

## Datasets

External datasets:

| Name | Pipeline stage | Description | Notes |
| --- | --- | --- | --- |
| MITRE Adversarial Tactics, Techniques, and Common Knowledge (ATT&CK) | `stix2` | Knowledge base of adversary tactics, techniques, and procedures (TTPs) with real-world examples. | |
| MITRE Common Attack Pattern Enumeration (CAPEC) | `stix2` | Catalog of common attack patterns used by adversaries. | |
| MITRE Common Weakness Enumeration (CWE) | `stix2` | Taxonomy of common software and hardware weaknesses. | |
| MITRE Common Vulnerabilities and Exposures (CVE) | `mitre_cve` | Catalog of publicly disclosed cybersecurity vulnerabilities. | MITRE CVE references MITRE CWE. |
| Common Vulnerability Scoring System (CVSS) | `cvss_vectors` | Standard for characterizing and assessing the severity of cybersecurity vulnerabilities. | CVSS vectors are extracted from MITRE CVE and expanded. |
| CISA Known Exploited Vulnerabilities (KEV) | `cisa_kev` | List of known exploited vulnerabilities maintained by CISA. | CISA KEV references MITRE CVE and CWE. |
| Exploit Prediction Scoring System (EPSS) | `epss` | Probabilistic model used for predicting the likelihood of a given cybersecurity vulnerability being exploited somewhere in the wild over the next 30 days. | EPSS references MITRE CVE. |
| Metasploit Framework | `metasploit_framework` | Modular penetration testing framework and exploit development platform. | Generated from the [Metasploit Framework module database](https://raw.githubusercontent.com/rapid7/metasploit-framework/refs/heads/master/db/modules_metadata_base.json). The Metasploit Framework references MITRE ATT&CK and CVE. |

Internal datasets:

| Name | Pipeline stage | Description | Notes |
| --- | --- | --- | --- |
| Vulnerability database | `vulnerability_database` | References MITRE CVE, MITRE CWE, CISA KEV, EPSS, and Metasploit Framework. | |
| Threat intelligence database | `threat_intelligence_database` | References MITRE ATT&CK. | |

## Cross dataset references

References between external datasets:

![Cross dataset references](docs/external-dataset-references.png):

| Source dataset | Target dataset | Notes |
| --- | --- | --- |
| MITRE ATT&CK | MITRE CAPEC | |
| MITRE ATT&CK | MITRE CVE | |
| MITRE ATT&CK | Metasploit Framework | |
| MITRE CAPEC | MITRE ATT&CK | |
| MITRE CAPEC | MITRE CWE | |
| MITRE CVE | Metasploit Framework | |
| MITRE CVE | MITRE CWE | |
| CISA KEV | MITRE CVE | |
| CISA KEV | MITRE CWE | |
| EPSS | MITRE CVE | |
| Metasploit Framework | MITRE ATT&CK | |
| Metasploit Framework | MITRE CVE | |
| Metasploit Framework | MITRE CWE | |

References between internal and external datasets:

![Cross dataset references](docs/internal-dataset-references.png):

| Source dataset | Target dataset | Notes |
| --- | --- | --- |
| Vulnerability Database | CISA KEV | |
| Vulnerability Database | EPSS | |
| Vulnerability Database | Metasploit Framework | |
| Vulnerability Database | MITRE CVE | |

## Data partitioning - layers, sub-layers, and buckets

Data is partitioned into layers, sub-layers, and buckets.

The layers and sub-layers are as follows:

| Layer | Sub-layer | Description |
| --- | --- | --- |
| bronze | git | Git repositories partitioned by organization name and repository name. |
| bronze | raw | Raw data ingested from various sources (e.g. REST APIs). |
| silver | hive | Data partitioned in a Hive-compatible format to improve the performance and efficiency of querying and processing. |
| silver | relational | Data transformed into relational format for further processing. |
| gold | analyst | Data curated and structured for analyst consumption. |

The buckets are as follows:

| Layer | Sub-layer | Bucket | Description | Notes |
| --- | --- | --- | --- | --- |
| bronze | git | CVEProject/cvelistV5 | | Mirror of [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5). |
| bronze | git | rapid7/metasploit-framework | | Mirror of [rapid7/metasploit-framework](https://github.com/rapid7/metasploit-framework). |
| bronze | git | mitre/cti | | Mirror of [mitre/cti](https://github.com/mitre/cti). |
| bronze | git | empiricalsec/epss_scores | | Mirror of [empiricalsec/epss_scores](https://github.com/empiricalsec/epss_scores). |
| bronze | git | mitre-attack/attack-stix-data | | Mirror of [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data). |
| bronze | git | redcanaryco/atomic-red-team | | Mirror of [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team). |
| bronze | raw | cisa-kev | | Local copy of the [CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) dataset in [JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) format ([CSV](https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv) format is also available). |
| bronze | raw | mitre-cwe | Local copy of the [MITRE Common Weakness Enumeration (CWE)](https://cwe.mitre.org/data/index.html) dataset in [XML](https://cwe.mitre.org/data/xml/cwec_latest.xml.zip) format. | |
| bronze | raw | metasploit-framework | Metasploit Framework [module database](https://raw.githubusercontent.com/rapid7/metasploit-framework/refs/heads/master/db/modules_metadata_base.json) in JSON format. | |
| bronze | raw | mitre-cve | Local copy of the [MITRE Common Vulnerabilities and Exposures (CVE)](https://cve.mitre.org/data/downloads/index.html) dataset in GZIP compressed JSONL and snappy compressed Parquet format. | |
| silver | hive | epss-scores | EPSS scores partitioned by date. | |
| silver | processed | mitre-cwe | MITRE CWE dataset converted from XML to JSON format. | |
| silver | stix2 | mitre-attack-enterprise | MITRE ATT&CK for Enterprise dataset in STIX 2 format. | STIX 2 objects are partitioned by type and ID with one STIX 2 bundle per dataset, object type, and ID (e.g. `mitre-attack-enterprise/stix2-bundle.json`, `mitre-attack-enterprise/attack-pattern/stix2-bundle.json`, `mitre-attack-enterprise/attack-pattern/attack-pattern--0a3ead4e-6d47-4ccb-854c-a6a4f9d96b22.json`). |
| silver | stix2 | mitre-attack-mobile | MITRE ATT&CK for Mobile dataset in STIX 2 format. | STIX 2 objects are partitioned by type and ID with one STIX 2 bundle per dataset, object type, and ID. |
| silver | stix2 | mitre-attack-ics | MITRE ATT&CK for ICS dataset in STIX 2 format. | STIX 2 objects are partitioned by type and ID with one STIX 2 bundle per dataset, object type, and ID. |
| silver | stix2 | mitre-attack-capec | MITRE CAPEC dataset in STIX 2 format. | STIX 2 objects are partitioned by type and ID with one STIX 2 bundle per dataset, object type, and ID. |
| silver | relational | cisa-kev | CISA KEV in relational format. | Includes mappings between CVE and CWE entries. |
| silver | relational | cvss-vectors | CVSS vectors extracted from MITRE CVE entries. In relational format. | |
| silver | relational | epss-scores | EPSS scores in relational format. | The scores file includes all EPSS scores - scores are not deduplicated by date. The score changelog file contains entries where the EPSS score or percentile rank of the EPSS score changed by at least 1% (reduces the size of the dataset by ~99%.). The score history file includes the earliest, latest, minimum, and maximum EPSS scores for each CVE. |
| silver | relational | metasploit-framework | List of Metasploit modules in relational format. | Includes mappings between Metasploit Modules, ATT&CK techniques, CVE entries, and CWE entries. The Metasploit Framework, MITRE ATT&CK, and MITRE CVE reference each other. |
| silver | relational | mitre-attack| MITRE ATT&CK dataset in relational format. | |
| silver | relational | mitre-capec | MITRE CAPEC dataset in relational format.| |
| silver | relational | mitre-cve | MITRE CVE dataset in relational format. | MITRE CVE includes references to Metasploit Framework, MITRE CWE, and CISA SSVC entries. |
| gold | analyst | mitre-attack | MITRE ATT&CK in wide table format. | Includes ATT&CK tactics, techniques, campaigns, intrusion sets, malware, tools, courses of action, detection strategies, data analytics, and data components. |
| gold | analyst | mitre-capec | MITRE CAPEC in wide table format. | Includes CAPEC techniques. |
| gold | analyst | vulnerability-database | Vulnerability database in wide table format. | Includes CVE entries from MITRE CVE, expanded CVSS 2, 3, 3.1, 4 vectors, earliest, latest, min, max EPSS score, mappings between vulnerabilities and Metasploit modules. |

![Data lineage](docs/data-lineage.png)

## Usage

To run the data pipeline:

```sh
poetry run pipeline
```

To run a specific pipeline stage (e.g. `git`):

```sh
poetry run pipeline git
```
