"""Tests for joining disjoint original batches without combining their stop evidence."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('group_link', Path(__file__).resolve().parents[1] / 'scripts/original-entry-group-link.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def example(tag, uid):
    flags = dict(verified=True, actual_build='image', actual_PE='pe', linked=False,
                 executed=False, full_game_ready=False, actual_graph_installed=False)
    obs = dict(flags, natural_termination=True, timed_out=False, process_exit=86, main_called=True,
               main_returned=False, Main_stages=[1, 1, 0], System_stages=[1, 1, 1], context_row_drops=0,
               execution=dict(path='F:/' + tag), original_Context=dict(UID=4), first_diagnostic_row=uid,
               main_source_row=uid, class_failures=dict(rows=[], failed=0, active=0))
    group = {tag: tag}
    stop = dict(flags, corroboration=group, target=dict(UID=uid), diagnostic=dict(row=uid))
    signature = dict(name='read', descriptor='()I')
    digest = sha256(bytes.fromhex('04ac')).hexdigest()
    root = dict(signature, ClassID=23, UID=uid, Code_length=2, origin=dict(sha256='class'),
                Code_SHA256=digest, already_selected_Code=False)
    request = dict(signature, class_id=23, method_id=uid, class_sha256='class', code_sha256=digest)
    plan = dict(flags, entry=tag, stop='s' + tag, selection='selected', original_method_roots=[root],
                compiler_requests=[request], direct_method_ids=[uid], calls=[], virtual_sites=[],
                verified_interface_calls=[], dispatch_sources=[], deferred_UIDs=[], additional_virtual_ids=[],
                required_interface_tables=[], pending_interface_targets=[], dispatch_rows_pruned=False)
    method = dict(signature, UID=uid, Class=23, Class_SHA256='class', Code_hex='04ac', Code_SHA256=digest,
                  assembly_SHA256='asm', emitted_PCs=[0, 1], deferred_types=[])
    replay = dict(flags, plan='q' + tag, compiler='compiler', observed_source='s' + tag, observations=group,
                  original_methods=[method], failed_methods=[])
    label = 'boom_m' + str(uid)
    asm = dict(digest=dict(sha256='asm'))
    unit = dict(UID=uid, complete_COFF_equal=True, exports=[label], imports=['trace'], assembly=asm,
                canonical_assembly=asm)
    machine = dict(flags, qualified_source='r' + tag, units=[unit], complete_COFF_equal=True,
                   original_PCs=2, Code_bytes=2, assembly_emitted=1, available_imports=['trace'],
                   diagnostic_imports=[], absent_imports=[], all_imports_resolved=True,
                   diagnostic_replacements_required=[label])
    return {tag: obs, 's' + tag: stop, 'q' + tag: plan, 'r' + tag: replay, 'm' + tag: machine}


class Join(unittest.TestCase):
    def setUp(self):
        self.refs = [['qa', 'ra', 'ma'], ['qb', 'rb', 'mb']]
        self.data = example('a', 9) | example('b', 1)

    def join(self):
        return M.join(self.refs, self.data.__getitem__)

    def reject(self):
        with self.assertRaises(ValueError):
            self.join()

    def test_sorted_pairs_preserve_independent_requests(self):
        q, r, m = self.join()
        self.assertEqual(q['direct_method_ids'], [9, 1])
        self.assertEqual(q['stops'], ['sa', 'sb'])
        self.assertEqual([v['UID'] for v in r['original_methods']], [1, 9])
        self.assertEqual([v['UID'] for v in m['units']], [1, 9])
        self.assertEqual(m['available_imports'], ['trace'])
        self.assertEqual((m['Code_bytes'], m['original_PCs']), (4, 4))
        self.assertFalse(m['linked'] or m['executed'] or m['full_game_ready'])
        self.assertEqual(self.data, example('a', 9) | example('b', 1))

    def test_keep_missing_adapter(self):
        self.data['mb'].update(absent_imports=['adapter'], all_imports_resolved=False)
        self.data['mb']['units'][0]['imports'].append('adapter')
        m = self.join()[2]
        self.assertEqual(m['absent_imports'], ['adapter'])
        self.assertFalse(m['all_imports_resolved'])

    def test_mixed_compiler(self):
        self.data['rb']['compiler'] = 'other'
        self.reject()

    def test_mixed_image(self):
        self.data['b']['actual_PE'] = 'other'
        self.reject()

    def test_shared_execution(self):
        self.data['b']['execution'] = dict(path='f:\\A')
        self.reject()

    def test_changed_observation_partition(self):
        self.data['b'].update(first_diagnostic_row=9, main_source_row=9)
        self.data['sb']['diagnostic']['row'] = 9
        self.reject()

    def test_overlapping_uid(self):
        self.data.update(example('b', 9))
        self.reject()

    def test_incomplete_machine(self):
        self.data['ma']['units'] = []
        self.reject()

    def test_changed_bytecode(self):
        self.data['ra']['original_methods'][0]['Code_hex'] = '05ac'
        self.reject()

    def test_mixed_pair(self):
        self.data['ma']['units'][0]['canonical_assembly'] = dict(digest=dict(sha256='different'))
        self.reject()

    def test_disagreeing_owner(self):
        self.data['mb'].update(available_imports=[], absent_imports=['trace'], all_imports_resolved=False)
        self.reject()

    def test_shared_export(self):
        self.data['mb']['units'][0]['exports'].append('boom_m9')
        self.reject()

    def test_unrelated_retirement(self):
        self.data['mb']['diagnostic_replacements_required'].append('boom_m9')
        self.reject()

    def test_unrelated_calls(self):
        self.data['qa']['calls'].append(dict(caller=1))
        self.reject()

    def test_incomplete_program_counters(self):
        self.data['mb']['original_PCs'] = 1
        self.reject()

    def test_changed_selection(self):
        self.data['qb']['selection'] = 'other'
        self.reject()

    def test_reject_pruned_receivers(self):
        self.data['qb']['dispatch_rows_pruned'] = True
        self.reject()

    def test_reject_linked_input(self):
        self.data['ma']['linked'] = True
        self.reject()
