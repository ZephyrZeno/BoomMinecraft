"""Check original static interface factories created before the first interface invocation."""
import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from management_library import load


INSTALL = load('original-interface-callback-install')
TABLE = load('original-callback-table-install')
MIXED = INSTALL.STATIC.M


class OriginalRoots(unittest.TestCase):
    def setUp(self):
        digest = 'a' * 64
        self.owner = dict(class_id=8, name='p/A', diagnostic=None, source_sha256=digest)
        self.prior = dict(selected_classes=[], selected_methods={})
        self.root = dict(UID=12, ClassID=8, Class='p/A', owner='p/A', loader='app', name='of',
                         descriptor='()Lp/A;', access=9, Code_SHA256='b' * 64, already_selected_Code=False,
                         origin=dict(loader='app', sha256=digest))
        self.request = dict(original_method_roots=[self.root], required_class_states=[self.owner],
                            compiler_requests=INSTALL.AUTO.LAMBDA._requests([self.root]))
        self.method = dict(self.root, Class=8, Class_SHA256=digest, assembly_SHA256='c' * 64)
        self.unit = dict(UID=12, complete_COFF_equal=True, exports=['boom_m12', 'boom_m12_body'],
                         assembly=dict(digest=dict(sha256='c' * 64)))
        self.machine = dict(assembly_emitted=1, units=[self.unit])

    def select(self):
        return INSTALL._roots(self.request, [self.method], self.machine, self.prior)

    def test_new_class(self):
        methods, entries = self.select()
        self.assertEqual(methods['12']['class_id'], 8)
        self.assertEqual(entries[0]['symbol'], 'boom_m12')
        self.assertFalse(self.prior['selected_methods'])

    def test_existing_class(self):
        self.prior['selected_classes'] = self.request.pop('required_class_states')
        self.assertEqual(self.select()[0]['12']['code_sha256'], 'b' * 64)

    def test_duplicate_owner(self):
        self.prior['selected_classes'].append(self.owner)
        self.assertRaises(ValueError, self.select)

    def test_mismatched_compiler_request(self):
        self.request['compiler_requests'][0]['method_id'] = 19
        self.assertRaises(ValueError, self.select)

    def test_stale_code(self):
        self.method['Code_SHA256'] = 'd' * 64
        self.assertRaises(ValueError, self.select)

    def test_changed_class(self):
        self.owner['source_sha256'] = 'd' * 64
        self.assertRaises(ValueError, self.select)

    def test_changed_object(self):
        self.unit['assembly']['digest']['sha256'] = 'e' * 64
        self.assertRaises(ValueError, self.select)

    def test_already_selected(self):
        self.prior['selected_methods']['12'] = {}
        self.assertRaises(ValueError, self.select)

    def test_transformed_class(self):
        self.root['origin']['transformed'] = True
        self.assertRaises(ValueError, self.select)

    def test_missing_body(self):
        self.unit['exports'].pop()
        self.assertRaises(ValueError, self.select)


def stub(symbol, row):
    return (f'PUBLIC {symbol}\n{symbol} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{symbol} ENDP\n')


def data(row, values):
    return (f'boom_diagnostic_row{row} DWORD {row},{values}\n'
            f' QWORD OFFSET boom_diagnostic_label{row},OFFSET boom_diagnostic_source{row},0\n')


class Retirement(unittest.TestCase):
    def setUp(self):
        self.factory = 'boom_batch_call_8_19_186'
        self.initializer = 'boom_batch_initialize_11'
        self.diag = dict(row=4, canonical_symbol=self.factory, canonical_stop=stub(self.factory, 4),
                         DWORDs=[4, 3, 8, 12, 19, 186])
        self.pending = [self.factory, self.initializer, 'boom_m15']
        self.retained = data(4, '3,8,12,19,186') + data(5, '5,11,0,0,0') + stub('boom_m15', 6)
        self.text = stub(self.factory, 4) + self.retained + stub(self.initializer, 5)

    def retire(self):
        return INSTALL._retire(self.text, self.diag, {self.initializer: 11}, self.pending)

    def test_preserve_other_stops_and_replay(self):
        after, proof = self.retire()
        self.assertEqual(after, self.retained)
        self.assertEqual(INSTALL.READY.DIAGNOSTICS.restore(after, proof), self.text)

    def test_wrong_constant(self):
        self.text = self.text.replace(',19,186', ',21,186')
        self.assertRaises(ValueError, self.retire)

    def test_wrong_initialization_owner(self):
        self.text = self.text.replace('5,5,11,', '5,5,13,')
        self.assertRaises(ValueError, self.retire)

    def test_duplicate_class_row(self):
        self.text += data(5, '5,11,0,0,0')
        self.assertRaises(ValueError, self.retire)

    def test_aliased_diagnostic_pointer(self):
        self.text = self.text.replace('diagnostic_source5', 'diagnostic_source4')
        self.assertRaises(ValueError, self.retire)

    def test_missing_pending_entry(self):
        self.pending.remove(self.factory)
        self.assertRaises(ValueError, self.retire)


class Initializer(unittest.TestCase):
    def setUp(self):
        self.init = dict(class_id=8, method=12, owner='p/A', name='<clinit>', descriptor='()V', access=8,
                         class_sha256='a' * 64, code_sha256='b' * 64)
        self.state = dict(class_id=8, name='p/A', source_sha256='a' * 64, diagnostic=None,
                          initializer=dict(method=12, code_sha256='b' * 64, assembly_emitted=True))
        method = dict(class_id=8, name='<clinit>', descriptor='()V', source_sha256='a' * 64, code_sha256='b' * 64)
        self.selection = dict(selected_methods={'12': method}, selected_classes=[self.state],
                              selected_function_sha256={'boom_batch_initialize_8': 'c' * 64, 'boom_m12_body': 'd' * 64},
                              unprovided_diagnostic_symbols=[])

    def check(self):
        return MIXED.selected_initializer(self.init, self.selection)

    def test_thunk_without_public_method(self):
        self.assertEqual(self.check()['initializer_thunk'], 'boom_batch_initialize_8')
        self.assertNotIn('boom_m12', self.selection['selected_function_sha256'])

    def test_factory_in_initializer(self):
        sources = SimpleNamespace(classes={8: {}})
        plan = dict(host=dict(class_id=8), host_initializer=self.init, sam_result='Lp/R;')
        with (patch.object(MIXED, 'verify_contract', return_value=True),
              patch.object(MIXED, 'instructions', return_value=[self.init]),
              patch.object(MIXED.C, 'source_member', return_value=self.init)):
            occurrence, = MIXED.selected_callers(sources, plan, self.selection)
        self.assertEqual(occurrence['selected_original'], self.check())

    def test_stale_class(self):
        self.state['source_sha256'] = 'e' * 64
        self.assertRaises(ValueError, self.check)

    def test_diagnostic_thunk(self):
        self.selection['unprovided_diagnostic_symbols'].append('boom_batch_initialize_8')
        self.assertRaises(ValueError, self.check)

    def test_initializer_has_no_body(self):
        del self.selection['selected_function_sha256']['boom_m12_body']
        self.assertRaises(ValueError, self.check)

    def test_wrong_owner_method(self):
        self.state['initializer']['method'] = 19
        self.assertRaises(ValueError, self.check)

    def test_nonstatic_initializer(self):
        self.init['access'] = 1
        self.assertRaises(ValueError, self.check)


class DeclarationTable(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.index, self.unit = root / 'dispatch.zip', root / 'unit.asm'
        self.table = dict(id=35, interface=True, resolved_method=15, rows=[], array_target=None, array_error=13,
                          assembly_unit=0, diagnostic=None)
        self.decl = dict(UID=15, name='apply', holder=8, descriptor='()Lp/R;', original_Class_SHA256='a' * 64)
        self.site = dict(table=35, resolved_method=15, opcode=185, label='boom_batch_call_20_12_185',
                         caller_class=20, constant=12, caller_methods=[89], descriptor='()Lp/R;',
                         dispatch=dict(interface=True, symbolic_owner=8, receiver_constraint=8, resolved_owner=8),
                         diagnostic=None, assembly_unit=1, class_sha256='b' * 64)
        self.current = dict(selected_dispatch_sites={}, selected_dispatch_tables={}, selected_methods={},
                            selected_function_sha256={}, selected_dispatch_data_sha256={},
                            unprovided_diagnostic_symbols=[])
        self.host = dict(id=20, origin=dict(sha256='b' * 64, loader='app'), method_ids=[89])
        self.owner = dict(id=8, origin=dict(sha256='a' * 64))
        raw = SimpleNamespace(methods=[{}], member=lambda cp: dict(owner='p/A', name='apply', descriptor='()Lp/R;'),
                              code=lambda method: dict(bytes=bytes.fromhex('2a b9 00 0c 01 00 b0')))
        contract = dict(index=self.index, units=[dict(assembly=self.unit)])
        self.sources = SimpleNamespace(summary=dict(dispatch=contract), classes={20: self.host},
                                       raw=lambda host: raw, lookup=lambda loader, name: self.owner)
        self.receivers = [dict(receiver=23, target=90)]
        self.tables = [self.table]
        self.sites = [self.site]
        self.owned = set()
        self.unit.write_bytes(TABLE.DATA.D.table_source(self.table).encode('ascii'))

    def select(self):
        with zipfile.ZipFile(self.index, 'w') as z:
            for name, rows in [('tables', self.tables), ('sites', self.sites)]:
                z.writestr(name + '.jsonl', ''.join(json.dumps(r) + '\n' for r in rows))
        with patch.object(TABLE, '_bridges', return_value={15: (self.decl, self.receivers)}):
            return TABLE.select_declaration(self.sources, self.current, [], {}, self.owned, checked=lambda ref: ref)

    def test_only_table_added(self):
        original = copy.deepcopy(self.current)
        selected, move = self.select()
        self.assertEqual(original, self.current)
        self.assertEqual(selected['selected_dispatch_tables'], {'35': self.table})
        self.assertEqual(selected['selected_dispatch_data_sha256'], {'boom_batch_vtable35': move['sha256']})
        self.assertFalse(selected['selected_dispatch_sites'])
        self.assertFalse(selected['selected_methods'])
        self.assertFalse(move['sites'])
        self.assertEqual(move['unselected_callers'][0]['PCs'], [1])
        self.assertEqual(move['receivers'], self.receivers)

    def test_selected_caller_requires_normal_path(self):
        self.current['selected_methods']['89'] = {}
        self.assertRaises(ValueError, self.select)

    def test_duplicate_table_for_same_method(self):
        self.tables.append(dict(self.table, id=37))
        self.assertRaises(ValueError, self.select)

    def test_missing_consumer(self):
        self.sites.clear()
        self.assertRaises(ValueError, self.select)

    def test_selected_site(self):
        self.current['selected_dispatch_sites'][self.site['label']] = self.site
        self.assertRaises(ValueError, self.select)

    def test_stale_class(self):
        self.owner['origin']['sha256'] = 'c' * 64
        self.assertRaises(ValueError, self.select)

    def test_different_caller(self):
        self.site['caller_methods'] = [90]
        self.assertRaises(ValueError, self.select)

    def test_different_index_and_assembly(self):
        self.unit.write_text('END\n')
        self.assertRaises(ValueError, self.select)

    def test_nonempty_table(self):
        self.table['rows'].append(dict(receiver=38, target=121, error=0))
        self.unit.write_bytes(TABLE.DATA.D.table_source(self.table).encode('ascii'))
        self.assertRaises(ValueError, self.select)

    def test_table_already_owned(self):
        self.owned.add('boom_batch_vtable35')
        self.assertRaises(ValueError, self.select)

    def test_unrelated_site_shares_table(self):
        self.sites.append(dict(self.site, label='boom_batch_call_20_13_185', constant=13, resolved_method=2))
        self.assertRaises(ValueError, self.select)

    def test_missing_bytecode_use(self):
        self.site.update(label='boom_batch_call_20_13_185', constant=13)
        self.assertRaises(ValueError, self.select)
