from metaflow import step
from pipeline.flows.base.flow import BaseFlow
from pipeline import util
import glob
import os

from pipeline.constants import DATA_DIR, GOLD_ANALYST_DIR, SILVER_HIVE_DIR, SILVER_RELATIONAL_DIR

DIR = os.path.dirname(os.path.abspath(__file__))

ETL_DIR = os.path.join(DIR, "etl")
ETL_A = os.path.join(ETL_DIR, "bronze-to-silver.sql.j2")
ETL_B = os.path.join(ETL_DIR, "silver-to-gold.sql.j2")

WORKBOOKS_DIR = os.path.join(DIR, "workbooks")
WORKBOOK_TEMPLATES = glob.glob(os.path.join(WORKBOOKS_DIR, '*.json.j2'))


class Flow(BaseFlow):
    @step
    def start(self):
        self.next(self.process)

    @step
    def process(self):
        print('Processing EPSS scores')
        for directory in [SILVER_HIVE_DIR, SILVER_RELATIONAL_DIR, GOLD_ANALYST_DIR]:
            os.makedirs(os.path.join(directory, 'epss-scores'), exist_ok=True)

        util.run_sql_template_file(ETL_A, data_dir=DATA_DIR)
        util.run_sql_template_file(ETL_B, data_dir=DATA_DIR)

        self.next(self.build_workbooks)

    @step
    def build_workbooks(self):
        output_dir = os.path.join(GOLD_ANALYST_DIR, 'epss-scores')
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
