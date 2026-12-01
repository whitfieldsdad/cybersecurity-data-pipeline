import glob
import json
import os

from metaflow import step
from pipeline.flows.base.flow import BaseFlow
from pipeline import util

from pipeline.constants import DATA_DIR, BRONZE_GIT_DIR, SILVER_PROCESSED_DIR, GOLD_ANALYST_DIR, SILVER_RELATIONAL_DIR

DIR = os.path.dirname(os.path.abspath(__file__))

ETL_DIR = os.path.join(DIR, "etl")
ETL_A = os.path.join(ETL_DIR, "bronze-to-silver.sql.j2")
ETL_B = os.path.join(ETL_DIR, "silver-to-gold.sql.j2")

WORKBOOKS_DIR = os.path.join(DIR, "workbooks")
WORKBOOK_TEMPLATES = glob.glob(os.path.join(WORKBOOKS_DIR, '*.json.j2'))

MODULE_METADATA_PATH = os.path.join(BRONZE_GIT_DIR, 'rapid7', 'metasploit-framework', 'db', 'modules_metadata_base.json')
UNPACKED_MODULE_METADATA_PATH = os.path.join(SILVER_PROCESSED_DIR, 'metasploit-framework', 'modules.jsonl')


class Flow(BaseFlow):
    @step
    def start(self):
        self.next(self.unpack)

    @step
    def unpack(self):
        for directory in [BRONZE_GIT_DIR, SILVER_PROCESSED_DIR, SILVER_RELATIONAL_DIR]:
            subdirectory = os.path.join(directory, 'metasploit-framework')
            os.makedirs(subdirectory, exist_ok=True)
        
        with open(MODULE_METADATA_PATH, "r") as input_file:
            with open(UNPACKED_MODULE_METADATA_PATH, "w") as output_file:
                db = json.load(input_file)
                for module in db.values():
                    output_file.write(json.dumps(module) + "\n")

        self.next(self.process)

    @step
    def process(self):
        for directory in [SILVER_RELATIONAL_DIR, GOLD_ANALYST_DIR]:
            os.makedirs(os.path.join(directory, 'metasploit-framework'), exist_ok=True)

        steps = [
            ETL_A, ETL_B
        ]
        for step in steps:
            util.run_sql_template_file(step, data_dir=DATA_DIR)

        self.next(self.build_workbooks)
    
    @step
    def build_workbooks(self):
        output_dir = os.path.join(GOLD_ANALYST_DIR, 'metasploit-framework')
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
