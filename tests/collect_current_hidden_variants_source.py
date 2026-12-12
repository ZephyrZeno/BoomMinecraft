"""Pure projection guards, not native observation coverage."""
from pathlib import Path
import importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('collector_projection_suite',ROOT/'scripts/collect-current-hidden-variants.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

class Projection(unittest.TestCase):
    def test_whole_source_inverse(self):
        original="from pathlib import Path\nH=Path(__file__).resolve().parent;ROOT=H.parents[1]\nassert original_entry()\n"
        result,proof=M.project_driver(original,ROOT)
        self.assertTrue(proof['whole_Source_inverse']);self.assertEqual(result.replace(proof['after'],proof['before'],1),original)
        self.assertIn('assert original_entry()',result)
    def test_missing_root_rejected(self):
        with self.assertRaises(ValueError):M.project_driver('pass\n',ROOT)
    def test_ambiguous_root_rejected(self):
        with self.assertRaises(ValueError):M.project_driver('ROOT=H.parents[1]\nROOT=H.parents[1]\n',ROOT)

if __name__=='__main__':unittest.main()
