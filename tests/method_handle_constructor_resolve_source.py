"""Constructor source projection and refusal boundaries; no native execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('constructor_resolve_source',
    ROOT/'scripts/method-handle-constructor-resolve-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def model():
    return API.project(void_type=dict(type_id=109944, name='void', descriptor='V',
        kind='primitive', loader='bootstrap'), source_epoch=17)


def proc(source, name):
    match = re.search(r'^'+name+r' PROC(?: PRIVATE)?(?: FRAME)?\n.*?^'+name+r' ENDP\n',
                      source, re.M | re.S)
    if match is None:
        raise AssertionError('Procedure missing: '+name)
    return match[0]


def routing(newline='\n'):
    # Only a source-composition fixture: no claim to original Class/COFF data.
    text = ('option casemap:none\nEXTERN boom_mhn_invoke_basic_resolve_external:PROC\n'
        'EXTERN boom_mhn_invoke_basic_vm_info_external:PROC\nMHRG_NATIVE_COUNT EQU 13\n'
        'boom_mhn_bindings_cells BYTE 312 DUP(?)\n.const\n')
    for uid, handler in ((47023, 'boom_mhn_invoke_basic_resolve_external'),
                          (47027, 'boom_mhn_invoke_basic_vm_info_external')):
        text += (' DWORD '+str(uid)+',4966,0,1\n QWORD OFFSET boom_m'+str(uid)+
                 '_native,OFFSET '+handler+',OFFSET boom_trace_method'+str(uid)+'\n')
    return (text+'.code\nuntouched PROC\n ret\nuntouched ENDP\n').replace('\n', newline)


class ConstructorResolveSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel = API.DEFAULT_KERNEL.read_text(encoding='utf-8')
        cls.static = API.STATIC_HELPERS.read_text(encoding='utf-8')
        cls.lookup = API.LOOKUP_HELPERS.read_text(encoding='utf-8')
        cls.error = API.ERROR_HELPERS.read_text(encoding='utf-8')
        cls.assembly, cls.proof = API.render_runtime(model())

    def test_pure_model_does_not_mutate_original_type(self):
        v = dict(type_id=109944, name='void', descriptor='V', kind='primitive', loader='bootstrap')
        before = copy.deepcopy(v)
        result = API.project(void_type=v, source_epoch=17)
        self.assertEqual(v, before)
        self.assertFalse(result['target_initialized'])
        self.assertFalse(result['target_allocated'])
        self.assertEqual(result['new_oop_roots'], [])

    def test_nonvoid_and_nonbootstrap_source_types_rejected(self):
        for key, value in (('name', 'int'), ('descriptor', 'I'), ('kind', 'reference'),
                           ('loader', 'application')):
            v = model()['void_type']; v[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                API.project(void_type=v, source_epoch=17)

    def test_numeric_abi_domain_rejected(self):
        for value in (-1, 2**32, True, '109944'):
            v = model()['void_type']; v['type_id'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                API.project(void_type=v, source_epoch=17)
        for value in (0, -1, 2**64, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                API.project(void_type=model()['void_type'], source_epoch=value)

    def test_exact_64_byte_rom_and_no_constructor_rows_copied(self):
        text = API.render_rom(model()).decode()
        self.assertIn('DWORD 05243484Dh,1,64,109944\n', text)
        self.assertEqual(sum(len(line.split(' ', 2)[2].split(','))*width
            for line in text.splitlines() for word, width in (('DWORD', 4), ('QWORD', 8))
            if re.match(r'^(?:'+API.POOL+r' | )'+word+r' ', line)), 64)
        self.assertEqual(text.count('OFFSET boom_provider_constructor_pool'), 1)
        self.assertNotIn('provider_ctor_rows', text)
        self.assertNotIn('.data', text)

    def test_render_rejects_mutated_contract(self):
        for key, value in (('target_initialized', True), ('target_allocated', True),
                           ('declared_holder_only', False), ('source_modifier_mask', 0xffff),
                           ('canonical_constructor_kind', 0x08020000), ('new_oop_roots', ['extra'])):
            value_model = model(); value_model[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                API.render_rom(value_model)

    def test_all_helpers_complete_inverse(self):
        _, facts = API.shared_helpers(static_source=self.static, lookup_source=self.lookup,
                                     error_source=self.error)
        self.assertEqual(len(facts), 6)
        self.assertTrue(all(f['exact_complete_source_inverse'] for f in facts))
        self.assertTrue(all(not f['private_helpers_linked_as_external'] for f in facts))
        # The copied access/loader semantics are not silently simplified.
        copied = proc(self.assembly, 'mhcr_member_access')
        self.assertEqual(copied.replace('mhcr_', 'mhmm_'), API.procedure(self.static, 'mhmm_member_access'))

    def test_incomplete_or_duplicate_private_helper_rejected(self):
        before = API.procedure(self.static, 'mhmm_pool_valid')
        for changed in (self.static.replace('mhmm_pool_valid ENDP', 'wrong ENDP'), self.static+before):
            with self.subTest(), self.assertRaises(ValueError):
                API.shared_helpers(static_source=changed, lookup_source=self.lookup, error_source=self.error)

    def test_error_helper_frame_offsets_are_exact_not_guessed(self):
        facts = [f for f in self.proof['helpers'] if f['original_name'] == 'mhbi_throw'][0]
        self.assertEqual(facts['stack_offset_edits'], [
            dict(before='[rsp+2816]', after='[rsp+1584]', occurrences=3),
            dict(before='[rsp+2848]', after='[rsp+1616]', occurrences=1)])
        self.assertEqual(self.proof['error_scratch_helper_offset']-144,
                         self.proof['error_scratch_caller_offset'])
        with self.assertRaisesRegex(ValueError, 'scratch ABI'):
            API.shared_helpers(static_source=self.static, lookup_source=self.lookup,
                               error_source=self.error.replace('[rsp+2816]', '[rsp+2817]', 1))

    def test_source_inputs_remain_unchanged(self):
        paths = (API.DEFAULT_KERNEL, API.STATIC_HELPERS, API.LOOKUP_HELPERS, API.ERROR_HELPERS)
        before = [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
        API.render_runtime(model()); API.render_runtime(model())
        self.assertEqual(before, [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths])

    def test_only_public_helpers_are_imported(self):
        imported = set(re.findall(r'^EXTERN (\w+):PROC$', self.assembly, re.M))
        self.assertEqual(imported, API.PUBLIC_IMPORTS)
        self.assertFalse(any(n.startswith(('mhmm_', 'mhbi_', 'mhci_', 'mhcr_')) for n in imported))
        self.assertIn('boom_mhn_constructor_owner_intern', imported)
        self.assertNotIn('boom_mhn_method_owner_intern', imported)

    def test_new_public_or_unknown_import_rejected(self):
        for changed in (self.kernel+'PUBLIC extra\n',
                        self.kernel.replace('call boom_heap_contains', 'call boom_unknown', 1),
                        'EXTERN mhmm_pool_valid:PROC\n'+self.kernel):
            with self.subTest(), self.assertRaises(ValueError):
                API.render_runtime(model(), kernel=changed)

    def test_classifier_only_ref8_or_existing_ctor_views(self):
        route = proc(self.kernel, API.ENTRY)
        self.assertIn('cmp eax,08020000h\n je mhcr_route_service', route)
        self.assertIn('cmp eax,07020000h\n jne mhcr_route_legacy', route)
        self.assertIn('cmp QWORD PTR [r10+rcx],0\n je mhcr_route_legacy', route)
        self.assertIn('mov r8,rdi\n call boom_mhn_invoke_basic_resolve_external', route)
        self.assertFalse(re.search(r'\bmov (?:DWORD|QWORD) PTR \[rbx', route))

    def test_declared_constructor_lookup_never_searches_parent_or_nmth_rows(self):
        lookup = proc(self.kernel, 'mhcr_lookup')
        self.assertIn('mov r10,QWORD PTR [boom_mhn_constructor_resolve_pool+24]', lookup)
        self.assertIn('add rax,QWORD PTR [r10+32]', lookup)
        self.assertIn('add r12,QWORD PTR [r10+40]', lookup)
        self.assertIn('call mhcr_type_text_equal', lookup)
        self.assertNotIn('mhmm_lookup', lookup)
        self.assertNotIn('add rax,QWORD PTR [rbx+64]', lookup)
        self.assertNotRegex(lookup, r'\b(call|jmp) boom_')

    def test_ctor_name_void_source_and_duplicate_rows_checked(self):
        lookup = proc(self.kernel, 'mhcr_lookup')
        self.assertIn('cmp DWORD PTR [rsi+8],6', lookup)
        self.assertIn('cmp eax,DWORD PTR [boom_mhn_constructor_resolve_pool+12]', lookup)
        self.assertIn('cmp QWORD PTR [rsp+32],0\n jne mhcr_lu_unsupported', lookup)
        self.assertIn('cmp DWORD PTR [r12+36],0\n jne mhcr_lu_unsupported', lookup)

    def test_source_flags_uid_and_actual_row_bounds_checked(self):
        identity = proc(self.kernel, 'mhcr_row_identity')
        self.assertIn('sub rax,QWORD PTR [r11+40]', identity)
        self.assertIn('mov ecx,80\n div rcx', identity)
        self.assertIn('add edx,DWORD PTR [r11]', identity)
        self.assertIn('cmp edx,DWORD PTR [r10+212]', identity)
        self.assertIn('test r8d,0508h', identity)
        self.assertIn('or r8d,07020000h', identity)
        self.assertNotIn('08020000h', identity)

    def test_signature_prefix_is_independent_of_new_class_capacity(self):
        service = proc(self.kernel, 'mhcr_service')
        self.assertIn('mov DWORD PTR [rsp+88],eax\n cmp eax,DWORD PTR [r13+208]', service)
        self.assertIn('mov DWORD PTR [rsp+180],eax\n cmp eax,DWORD PTR [r13+12]', service)
        self.assertIn('cmp eax,DWORD PTR [r13+12]\n jae mhcr_unsupported\n mov DWORD PTR [rsp+r15*4+400]', service)

    def test_domain_and_epoch_checks_precede_any_root_publication(self):
        service = proc(self.kernel, 'mhcr_service')
        self.assertLess(service.index('call boom_mhn_method_owner_enter'), service.index('call mhcr_authority_valid'))
        self.assertLess(service.index('call mhcr_authority_valid'), service.index('call boom_mhn_method_scratch_acquire'))
        authority = proc(self.kernel, 'mhcr_authority_valid')
        for check in ('cmp QWORD PTR [r11+16],rax', 'cmp QWORD PTR [r11+80],rax',
                      'cmp QWORD PTR [r11+88],rax', 'cmp QWORD PTR [r11+120],rax',
                      'cmp QWORD PTR [r10+64],rax',
                      'cmp QWORD PTR [boom_mhn_constructor_resolve_pool+40],rax'):
            self.assertIn(check, authority)

    def test_access_before_constraints_before_rmn_publication(self):
        service = proc(self.kernel, 'mhcr_service')
        positions = [service.index(value) for value in ('call mhcr_lookup', 'call mhcr_member_access',
            'mhcr_constraints:', 'mhcr_parameter_identity:', 'call boom_class_ensure32',
            'call boom_mhn_constructor_owner_intern')]
        self.assertEqual(positions, sorted(positions))

    def test_mn_caller_rooted_before_callbacks_no_native_stack_root_claim(self):
        service = proc(self.kernel, 'mhcr_service')
        set_pos = service.index('call boom_mhn_method_scratch_set')
        self.assertLess(set_pos, service.index('call boom_java_class_load'))
        self.assertLess(set_pos, service.index('call boom_class_ensure32'))
        self.assertIn('mov r8,r14\n mov r9,QWORD PTR [rsp+104]\n call boom_mhn_method_scratch_set', service)
        self.assertIn('call boom_mhn_method_scratch_release', service)
        self.assertLess(service.index('mhcr_done_error_scratch:'), service.index('call boom_mhn_method_owner_leave'))

    def test_resolution_sentinel_not_read_or_restricted(self):
        # MHRM.D240 is the resolution offset. Clone may point at the original
        # MemberName, so NULL/self checks would incorrectly reject real Java.
        for source in (self.kernel, self.assembly):
            self.assertNotRegex(source, r'\[r13\+240\]')
        stores = re.findall(r'^ mov (?:DWORD|QWORD) PTR \[r14\+rcx\],.*$', self.kernel, re.M)
        self.assertEqual(len(stores), 3)  # clazz, method and canonical flags only.

    def test_target_is_never_initialized_allocated_or_called(self):
        service = proc(self.kernel, 'mhcr_service')
        self.assertEqual(service.count('call boom_class_ensure32'), 1)
        self.assertIn('mov rcx,QWORD PTR [r13+160]\n mov rdx,rbx\n call boom_class_ensure32', service)
        self.assertIn('mov rdx,QWORD PTR [r13+168]\n mov r8,rbx\n call boom_object_new', service)
        self.assertNotRegex(service, r'call QWORD')
        self.assertNotIn('boom_constructor_invoke', service)

    def test_no_callback_between_fresh_rmn_and_strong_commit(self):
        service = proc(self.kernel, 'mhcr_service')
        allocation = service.index('call boom_object_new')
        commit = service.index('call boom_mhn_constructor_owner_intern', allocation)
        self.assertEqual(re.findall(r'^ *call (\w+)', service[allocation:commit], re.M), ['boom_object_new'])
        self.assertIn('lea r8,boom_mhn_constructor_init_pool', service[allocation:commit])

    def test_existing_view8_converts_only_for_comparison(self):
        part = self.kernel[self.kernel.index('mhcr_existing:'):self.kernel.index('mhcr_missing:')]
        self.assertIn('sub ecx,01000000h', part)
        self.assertIn('cmp edx,ecx', part)
        self.assertIn('call mhcr_row_identity', part)
        self.assertNotRegex(part, r'mov (?:DWORD|QWORD) PTR \[r14')

    def test_context_vmplan_opaque_and_pending_input_preserved(self):
        service = proc(self.kernel, 'mhcr_service')
        self.assertIn('cmp QWORD PTR [rbx+16],0\n jne mhcr_done', service)
        self.assertNotRegex(self.assembly, r'(?:mov|and|or) (?:DWORD|QWORD) PTR \[rbx\+24\]')

    def test_all_direct_private_calls_and_branches_have_unique_local_targets(self):
        names = re.findall(r'^(\w+)(?::| PROC(?: PRIVATE)?(?: FRAME)?$)', self.assembly, re.M)
        self.assertEqual(len(names), len(set(names)))
        targets = set(re.findall(r'^\s*(?:call|j\w+) (mhcr_\w+)\s*$', self.assembly, re.M))
        self.assertFalse(targets-set(names), sorted(targets-set(names)))

    def test_routing_only_resolve_symbol_changes_and_whole_inverse(self):
        for newline in ('\n', '\r\n'):
            before = routing(newline); after = API.routing_assembly(before)
            self.assertEqual(after.replace(API.ENTRY, 'boom_mhn_invoke_basic_resolve_external'), before)
            self.assertEqual(after.count('boom_mhn_invoke_basic_vm_info_external'), 2)
        for changed in (routing().replace('47023,4966', '47024,4966'),
                        routing().replace('47027,4966', '47028,4966'),
                        routing().replace('EQU 13', 'EQU 14'),
                        routing()+'; boom_mhn_invoke_basic_resolve_external\n'):
            with self.subTest(), self.assertRaises(ValueError):
                API.routing_assembly(changed)


if __name__ == '__main__':
    unittest.main()
