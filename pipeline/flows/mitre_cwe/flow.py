from metaflow import step
from pipeline.flows.base.flow import BaseFlow
from pipeline.constants import BRONZE_RAW_DIR, DATA_DIR, SILVER_PROCESSED_DIR, SILVER_RELATIONAL_DIR
from pipeline import util

import cwe.client
import os

DIR = os.path.dirname(os.path.abspath(__file__))

ETL_A = os.path.join(DIR, "etl", "bronze-to-silver.sql.j2")

RAW_CWE_PATH = os.path.join(BRONZE_RAW_DIR, "mitre-cwe/weakness-catalog.xml")
PROCESSED_CWE_PATH = os.path.join(SILVER_PROCESSED_DIR, "mitre-cwe/weakness-catalog.json")


class Flow(BaseFlow):
    @step
    def start(self):
        self.next(self.download)

    @step
    def download(self):
        for output_dir in [BRONZE_RAW_DIR, SILVER_PROCESSED_DIR, SILVER_RELATIONAL_DIR]:
            output_dir = os.path.join(output_dir, "mitre-cwe")
            os.makedirs(output_dir, exist_ok=True)

        cwe.client.download_weakness_catalog(RAW_CWE_PATH)
        cwe.client.convert_from_xml_to_json(RAW_CWE_PATH, PROCESSED_CWE_PATH)

        self.next(self.process)

    @step
    def process(self):
        for file in [ETL_A]:
            util.run_sql_template_file(file, data_dir=DATA_DIR)

        self.next(self.end)

    @step
    def end(self):
        pass


if __name__ == "__main__":
    Flow()
