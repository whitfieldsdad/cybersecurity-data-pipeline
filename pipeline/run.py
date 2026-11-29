from typing import List

import click
from metaflow import Runner

FLOWS = [
    "git", 
    "stix2", 
    "mitre_attack", 
    "mitre_capec", 
    "mitre_cwe", 
    "metasploit_framework", 
    "cisa_kev", 
    "mitre_cve",
    "cvss_vectors", 
    "epss",
    "vulnerability_database",
    "schemas",
]


@click.command()
@click.argument("stages", nargs=-1, required=False, default=FLOWS)
def main(stages: List[str]):
    stages = list(stages) if stages else FLOWS
    stages = [stage.replace('-', '_') for stage in stages]

    # Ensure that all specified stages are valid
    invalid_stages = [stage for stage in stages if stage not in FLOWS]
    if invalid_stages:
        raise SystemExit(f"Invalid stages specified: {', '.join(invalid_stages)}")

    for name in stages:
        with Runner(f"pipeline/flows/{name}/flow.py").run() as running:
            print(f"{name}: {running.status}")
            if running.status != "successful":
                raise SystemExit(f"{name} failed")


if __name__ == "__main__":
    main()
