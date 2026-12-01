"""Explicit locked-Source tests. No Java/assembler/linker/runtime is started."""
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest

ROOT=next(p for p in Path(__file__).resolve().parents if(p/'Cargo.toml').is_file())
API=Path(__file__).resolve().parents[1]/'scripts/verify-normal-lambda-shared-cp-source.py'
if not API.is_file():API=ROOT/'scripts/verify-normal-lambda-shared-cp-source.py'
spec=importlib.util.spec_from_file_location('shared_cp_source_test_verifier',API)
V=importlib.util.module_from_spec(spec);sys.modules[spec.name]=V;spec.loader.exec_module(V)
X=V.X


def suite(sources,host,contract,record,selection,prefix):
    class SharedOriginalCP(unittest.TestCase):
        def test_real_ProviderUtil_two_original_methods_share_one_factory(self):
            rows=X.verify_contract(sources,contract)
            self.assertEqual([(r['method'],r['pc'])for r in rows],[(510913,31),(510916,28)])
            self.assertEqual([r['code_sha256']for r in rows],[
                '5cf7b5a934ce12891c82367219aad7ab940835fe86f584f4f43decbe0f3c9b96',
                'dfb3f78dfe3cb562eaebb236a1c3200653c734ff16080007ccaeba52b0d0193e'])
            self.assertEqual(contract['binding_label'],'boom_batch_call_52048_43_186')
            self.assertEqual(X.site(sources,host,43),contract)

        def test_real_interface_Z_to_V_and_Provider_cast_semantics(self):
            proof=V.verify_record(sources,record,selection)
            self.assertTrue(proof['verified'])
            self.assertEqual(proof['generated_Class']['invocation_opcode'],185)
            self.assertEqual(proof['generated_Class']['discarded_implementation_result'],'Z')
            self.assertEqual(len(proof['selected_original_callers']),2)
            self.assertEqual(contract['captures'],['Ljava/util/Collection;'])

        def test_wrong_secondary_Code_rejected(self):
            bad=copy.deepcopy(contract);bad['source_instructions'][1]['code_sha256']='0'*64
            with self.assertRaises(ValueError):X.verify_contract(sources,bad)

        def test_missing_secondary_occurrence_rejected(self):
            bad=copy.deepcopy(contract);bad['source_instructions'].pop()
            with self.assertRaises(ValueError):X.verify_contract(sources,bad)

        def test_duplicate_occurrence_rejected(self):
            bad=copy.deepcopy(contract);bad['source_instructions'].append(copy.deepcopy(bad['source_instructions'][0]))
            with self.assertRaises(ValueError):X.verify_contract(sources,bad)

        def test_missing_all_occurrence_list_rejected(self):
            bad=copy.deepcopy(contract);del bad['source_instructions']
            with self.assertRaises(ValueError):X.verify_contract(sources,bad)

        def test_wrong_secondary_PC_rejected(self):
            bad=copy.deepcopy(contract);bad['source_instructions'][1]['pc']+=1
            with self.assertRaises(ValueError):X.verify_contract(sources,bad)

        def test_origin_must_include_both_Code_PC_identities(self):
            bad=copy.deepcopy(record['origin']['generated']);bad['host_instructions'].pop()
            with self.assertRaises(ValueError):X.verify_instruction_origin(sources,contract,bad)

        def test_secondary_selected_original_caller_cannot_be_omitted(self):
            bad=dict(selection,selected_methods=dict(selection['selected_methods']))
            bad['selected_methods'].pop(str(contract['source_instructions'][1]['method']))
            with self.assertRaises(ValueError):X.selected_callers(sources,contract,bad)

        def test_existing_single_site_contract_and_Class_bytes_unchanged(self):
            prior=next(g for g in prefix['generated']if g['contract']['rule']==X.BASE.RULE and
                g['contract']['implementation']['reference_kind']in(5,9))
            old=prior['contract'];owner=sources.classes[old['host']['class_id']]
            expected=X.BASE.site(sources,owner,old['constant']);actual=X.site(sources,owner,old['constant'])
            self.assertEqual(actual,expected)
            self.assertEqual(actual,old)
            self.assertNotIn('source_instructions',actual)
            blob=X.generated_class(actual)
            self.assertEqual(blob,X.BASE.generated_class(expected))
            self.assertEqual(blob,Path(prior['class_file']['path']).read_bytes())

        def test_resealed_generated_pop_omission_rejected(self):
            blob=Path(record['class_file']['path']).read_bytes();raw=X.I.Source(blob)
            code=raw.code(raw.methods[-1])['bytes'];self.assertEqual(code[-2:],bytes([87,177]))
            self.assertEqual(blob.count(code),1);at=blob.index(code)+len(code)-2
            bad=blob[:at]+bytes([0])+blob[at+1:]
            with self.assertRaises(ValueError):V.semantics(bad,contract)

        def test_original_source_inverse_has_only_two_declared_seams(self):
            self.assertTrue(X.SOURCE_INVERSE['complete_original_function_inverse'])
            self.assertEqual(len(X.SOURCE_INVERSE['edits']),2)
            self.assertTrue(X.SOURCE_INVERSE['all_receiver_access_module_loader_arity_cast_return_and_annotation_guards_unchanged'])

    return unittest.defaultTestLoader.loadTestsFromTestCase(SharedOriginalCP)


def run(sources,host,contract,record,selection,prefix):
    output=io.StringIO();result=unittest.TextTestRunner(stream=output,verbosity=2).run(
        suite(sources,host,contract,record,selection,prefix))
    return dict(verified=result.wasSuccessful(),tests=result.testsRun,failures=len(result.failures),
        errors=len(result.errors),output=output.getvalue(),locked_actual_Class_source=True,
        no_ML_LINK_Native_Java_Guest=True)


if __name__=='__main__':
    raise SystemExit('Run through the explicit Source input driver; this test never discovers unpinned inputs.')
