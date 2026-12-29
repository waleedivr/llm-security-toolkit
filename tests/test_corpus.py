import unittest
from pathlib import Path

from llmsec.corpus import load_corpus, run_corpus

CORPUS = Path(__file__).resolve().parent.parent / "data" / "attack_corpus.json"


class TestCorpus(unittest.TestCase):
    def setUp(self):
        self.report = run_corpus(load_corpus(str(CORPUS)))

    def test_corpus_loads(self):
        self.assertGreaterEqual(self.report.total, 50)

    def test_recall_holds(self):
        self.assertGreaterEqual(self.report.recall, 0.9)

    def test_false_positive_rate_holds(self):
        self.assertLessEqual(self.report.false_positive_rate, 0.1)

    def test_report_serialises(self):
        payload = self.report.as_dict()
        self.assertIn("recall", payload)
        self.assertIn("false_positive_rate", payload)


if __name__ == "__main__":
    unittest.main()
