import unittest
from main import run_pipeline


class PipelineTest(unittest.TestCase):
    def test_sample_logs(self):
        found = {i.ip: i.severity for i in run_pipeline("tests/sample_logs.jsonl")}
        self.assertEqual(found, {"203.0.113.10": "HIGH", "198.51.100.7": "MEDIUM"})


if __name__ == "__main__":
    unittest.main()
