"""Keep strict capture behavior while isolating concurrent file metadata."""
from pathlib import Path
import importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('outcome_collection_source',ROOT/'scripts/collect-current-hidden-outcomes.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

class Collection(unittest.TestCase):
    def source(self):
        return "from pathlib import Path\nROOT=H.parents[1]\nfor name,ref in inputs:(project/name).hardlink_to(P.checked(ref))\nP.save(out/'plan.json',plan);watch=PostStore(plan,abi,observation)"+M.G.GUARD+'\n'
    def test_default_ordinals(self):self.assertEqual(M.observation_indices(4),[0,1,2,3])
    def test_retained_observation_is_excluded_from_continuation(self):
        remaining=[index for index in range(16)if index!=2]
        self.assertEqual(M.observation_indices(15,remaining),remaining);self.assertNotIn(2,remaining)
    def test_invalid_plans_rejected(self):
        for count,indices in [(2,[0,0]),(2,[0]),(1,[-1]),(1,[32]),(1,[True]),(0,[]),(33,list(range(33)))]:
            with self.subTest(count=count,indices=indices):
                with self.assertRaises(ValueError):M.observation_indices(count,indices)
    def test_full_capture_source_inverse(self):
        source=self.source()
        text,proof=M.project_capture_driver(source);inverse=text
        for edit in reversed(proof['file_materialization_edits']):inverse=inverse.replace(edit['after'],edit['before'],1)
        inverse=inverse.replace(proof['root']['after'],proof['root']['before'],1)
        self.assertEqual(inverse,source)
        self.assertEqual(M.G.capture_guard_line(text),M.G.capture_guard_line(source)+1)
        self.assertTrue(proof['original_capture_and_readonly_guards_unchanged'])
    def test_source_changes_outside_known_projection_rejected(self):
        source=self.source()
        for original,replacement in [('from pathlib import Path','from pathlib import PurePath'),('hardlink_to','another_copy')]:
            with self.assertRaises(ValueError):M.project_capture_driver(source.replace(original,replacement))

if __name__=='__main__':unittest.main()
