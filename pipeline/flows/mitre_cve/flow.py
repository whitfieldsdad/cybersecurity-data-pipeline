import os

from pipeline import util
from metaflow import step
from pipeline.flows.base.flow import BaseFlow

from pipeline.constants import DATA_DIR, SILVER_RELATIONAL_DIR

DIR = os.path.dirname(os.path.abspath(__file__))

ETL_A = os.path.join(DIR, "etl", "bronze-to-silver.sql.j2")


class Flow(BaseFlow):
    @step
    def start(self):
        self.next(self.process)

    @step
    def process(self):
        for directory in [SILVER_RELATIONAL_DIR]:
            output_dir = os.path.join(directory, 'mitre-cve')
            os.makedirs(output_dir, exist_ok=True)
        
        for file in [ETL_A]:
            util.run_sql_template_file(file, data_dir=DATA_DIR)
        
        self.next(self.end)

    @step
    def end(self):
        pass


if __name__ == "__main__":
    Flow()
