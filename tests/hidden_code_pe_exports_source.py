"""Portable checks for export-budget policy, not game startup evidence."""
from pathlib import Path
import importlib.util,unittest
ROOT=Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('export_policy_tests',ROOT/'scripts/hidden-code-pe-exports-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
def input_():return dict(slots=[dict(methods=[dict(id=7),dict(id=8)])]),dict(exports=['boom_m7','boom_m7_body','boom_m8','boom_m8_body'])
class ExportTests(unittest.TestCase):
    def test_parent_surface_and_nonexport_link_symbols_are_retained(self):
        ns,unit=input_();lines=['/OUT:game.exe','/EXPORT:boom_entry','"all-code.obj"'];out,p=M.project(lines,ns,unit,required=['boom_entry'])
        self.assertEqual(out,lines);self.assertEqual(p['link_public_only_Code_symbols'],sorted(unit['exports']));self.assertTrue(p['all_Code_objects_and_bindings_retained'])
    def test_near_capacity_does_not_require_one_export_per_method(self):
        ns,unit=input_();lines=['/EXPORT:e'+str(i)for i in range(M.MAX_EXPORTS)];out,p=M.project(lines,ns,unit);self.assertEqual(out,lines);self.assertEqual(p['export_count'],M.MAX_EXPORTS)
    def test_explicit_consumers_are_not_silently_dropped(self):
        ns,unit=input_();out,p=M.project(['/EXPORT:boom_entry'],ns,unit,required=['boom_m7_body']);self.assertIn('/EXPORT:boom_m7_body',out);self.assertNotIn('boom_m7_body',p['link_public_only_Code_symbols'])
        with self.assertRaises(ValueError):M.project(['/EXPORT:e'+str(i)for i in range(M.MAX_EXPORTS)],ns,unit,required=['boom_m7_body'])
    def test_incomplete_or_aliased_Code_sets_are_rejected(self):
        ns,unit=input_()
        for exports in(unit['exports'][:-1],unit['exports']+[unit['exports'][0]],unit['exports'][:-1]+['foreign']):
            with self.assertRaises(ValueError):M.project([],ns,dict(exports=exports))
    def test_ambiguous_parent_or_required_names_are_rejected(self):
        ns,unit=input_()
        for lines,required in[(['/EXPORT:e','/EXPORT:e'],[]),(['/EXPORT:e,@1'],[]),([],["e\n/EXPORT:other"])]:
            with self.assertRaises(ValueError):M.project(lines,ns,unit,required=required)
if __name__=='__main__':unittest.main()
