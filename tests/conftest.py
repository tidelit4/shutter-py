import json
import pathlib

FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "test-data.json"


def load_vectors(kind=None):
    data = json.loads(FIXTURE.read_text())
    return [v for v in data if kind is None or v["type"] == kind]
