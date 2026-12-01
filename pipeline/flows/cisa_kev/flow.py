import glob
import json
import os

from metaflow import step
from pipeline.flows.base.flow import BaseFlow
import requests
from pipeline import util
from pipeline.constants import SILVER_PROCESSED_DIR, DATA_DIR, GOLD_ANALYST_DIR, SILVER_RELATIONAL_DIR

DIR = os.path.dirname(os.path.abspath(__file__))

ETL_DIR = os.path.join(DIR, "etl")
ETL_A = os.path.join(ETL_DIR, "bronze-to-silver.sql.j2")
ETL_B = os.path.join(ETL_DIR, "silver-to-gold.sql.j2")

WORKBOOKS_DIR = os.path.join(DIR, "workbooks")
WORKBOOK_TEMPLATES = glob.glob(os.path.join(WORKBOOKS_DIR, '*.json.j2'))

DOWNLOAD_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
DOWNLOAD_PATH = os.path.join(SILVER_PROCESSED_DIR, 'cisa-kev', 'known_exploited_vulnerabilities.json')


class Flow(BaseFlow):
    @step
    def start(self):
        self.next(self.download)

    @step
    def download(self):
        url = DOWNLOAD_URL
        path = DOWNLOAD_PATH

        print(f'Downloading CISA KEV from {url} to {path}')
        with requests.get(url) as response:
            response.raise_for_status()

            data = response.json()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)

        self.next(self.process)

    @step
    def process(self):
        for directory in [SILVER_RELATIONAL_DIR, GOLD_ANALYST_DIR]:
            os.makedirs(os.path.join(directory, 'cisa-kev'), exist_ok=True)

        steps = [
            ETL_A, ETL_B
        ]
        for step in steps:
            util.run_sql_template_file(step, data_dir=DATA_DIR)

        self.next(self.build_workbooks)
    
    @step
    def build_workbooks(self):
        output_dir = os.path.join(GOLD_ANALYST_DIR, 'cisa-kev')
        for input_path in WORKBOOK_TEMPLATES:
            output_path = os.path.join(output_dir, os.path.basename(input_path).replace('.json.j2', '.xlsx'))
            util.build_workbook_from_template(
                template_path=input_path,
                output_path=output_path,
                generate_config=False,
                data_dir=DATA_DIR
            )

        self.next(self.end)

    @step
    def end(self):
        pass


if __name__ == "__main__":
    Flow()
