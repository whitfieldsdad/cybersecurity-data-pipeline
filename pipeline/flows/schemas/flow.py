from hodgepodge.json_encoder import JSONEncoder
from metaflow import step
from pipeline.flows.base.flow import BaseFlow
from pipeline.constants import SILVER_PROCESSED_DIR, SILVER_PROCESSED_DIR, \
    SILVER_RELATIONAL_DIR, SILVER_STIX2_DIR

import fnmatch
import glob
import hodgepodge.json_schema
import json
import os

MAX_THREADS = 4

INPUT_FILE_PATTERNS = [
    #f'{BRONZE_RAW_DIR}/*/*.json',
    f'{SILVER_PROCESSED_DIR}/*/*.jsonl',
    #f'{SILVER_PROCESSED_DIR}/*/*.json',
    #f'{SILVER_PROCESSED_DIR}/*/*.parquet',
    #f'{SILVER_PROCESSED_DIR}/*/*.jsonl.gz',
    #f'{SILVER_RELATIONAL_DIR}/*/*.json',
    #f'{SILVER_RELATIONAL_DIR}/*/*.parquet',
    #f'{SILVER_RELATIONAL_DIR}/*/*.jsonl.gz',
    #f'{SILVER_STIX2_DIR}/*/stix2-bundle.json',
    #f'{SILVER_STIX2_DIR}/*/*/stix2-bundle.json',
]
IGNORED_FILE_PATTERNS = [
    '*.json-schema.json'
]


class Flow(BaseFlow):
    @step
    def start(self):
        self.next(self.generate_and_visualize_json_schemas)

    @step
    def generate_and_visualize_json_schemas(self):
        input_files = set()
        for pattern in INPUT_FILE_PATTERNS:
            for input_file in glob.glob(pattern):
                if any(fnmatch.fnmatch(input_file, pattern) for pattern in IGNORED_FILE_PATTERNS):
                    continue

                input_files.add(input_file)

        for input_file in input_files:
            try:
                self.generate_and_visualize_json_schema(input_file)
            except Exception as e:
                print(f"Failed to process file {input_file}: {e}", flush=True)

        self.next(self.end)

    def generate_and_visualize_json_schema(self, input_file):
        output_dir = os.path.dirname(input_file)
        json_schema_json_file = os.path.join(output_dir, f"{os.path.basename(input_file)}.json-schema.json")
        json_schema_dot_file = os.path.join(output_dir, f"{os.path.basename(input_file)}.json-schema.dot")
        json_schema_png_file = os.path.join(output_dir, f"{os.path.basename(input_file)}.json-schema.png")
        
        # Generate a JSON schema and save it to a file.
        print(f'Generating JSON schema for file: {input_file}', flush=True)
        json_schema = hodgepodge.json_schema.get_json_schema_from_file(input_file)
        with open(json_schema_json_file, "w") as f:
            json.dump(json_schema, f, cls=JSONEncoder)

        # Visualize the JSON schema as a GraphViz DOT file and PNG image (TODO: only generate the DAG once per input file).
        print(f'Visualizing JSON schema: {json_schema_json_file}', flush=True)
        hodgepodge.json_schema.json_schema_to_dot_file(json_schema, json_schema_dot_file)
        hodgepodge.json_schema.json_schema_to_image_file(json_schema, json_schema_png_file)

    @step
    def end(self):
        pass


if __name__ == "__main__":
    Flow()
