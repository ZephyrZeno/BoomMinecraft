"""Clean application requests must never inherit bootstrap identities."""
from pathlib import Path
import copy
import importlib.util
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'proxy_request_tests', ROOT / 'scripts/named-proxy-request-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ProxyRequestTests(unittest.TestCase):
    def fixture(self, loader=2):
        oop = 0 if loader == 0 else 4096
        index = 1 if loader == 0 else 2
        name = f'jdk/proxy{index}/$Proxy11'
        package = name.rpartition('/')[0]
        cf = dict(path='locked/definition.class', digest=dict(size=73, sha256='a' * 64))
        build, pe = dict(key='actual-build'), dict(key='actual-PE')
        module = dict(module_id=65 if loader == 0 else 66, loader_id=loader,
                      loader_oop=oop, Module=dict(oop=8192),
                      name=dict(text=f'jdk.proxy{index}'),
                      packages=[dict(name=package)], actual_loader_matches_request=True)
        capture = dict(
            verified=True, argv=[oop, 1, 2, 0, 73, 0, 0],
            Context_kind=0, pending_clear=True, Context_UID=50646, Context_PC=122,
            only_debug_registers_changed=True, Context_or_Java_or_code_writes=False,
            ClassLoader_NULL=loader == 0, ClassLoader_object=dict(oop=oop),
            actual_loader_root_matches=[loader], ProtectionDomain=dict(oop=0),
            offset=0, length=73, original_generated_Classfile=cf,
            class_name=dict(text=name.replace('/', '.')),
            published_dynamic_Modules=[copy.deepcopy(module)])
        boundary = dict(verified=True, actual_build=build, actual_PE=pe,
                        current_named_classes=11,
                        requested_class_absent_from_current_named_Source=True,
                        writer_procedure='boom_class_bytes_match', requested_loader=loader,
                        requested_module=module['module_id'], requested_class=name,
                        requested_Classfile=cf, caller_UID=50646, caller_PC=122)
        return boundary, capture, module, dict(actual_build=build, actual_PE=pe,
                                              Classfile=cf, current_named_classes=11)

    def test_bootstrap_and_application_keep_distinct_policies(self):
        for loader, policy in ((0, 6), (2, 7)):
            boundary, capture, module, args = self.fixture(loader)
            before = copy.deepcopy((boundary, capture, module, args))
            qualified, canonical, proof = M.qualify(boundary, capture, module, **args)
            self.assertEqual(qualified['bootstrap_loader_key'], loader)
            self.assertEqual(canonical['loader_id'], loader)
            self.assertEqual(proof['definition_policy'], policy)
            self.assertFalse(proof['Class_defined'])
            self.assertEqual((boundary, capture, module, args), before)

    def test_application_request_with_NULL_loader_rejected(self):
        b, c, m, a = self.fixture()
        c['ClassLoader_NULL'] = True
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_wrong_canonical_loader_root_rejected(self):
        b, c, m, a = self.fixture()
        c['actual_loader_root_matches'] = [0]
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_wrong_Module_loader_rejected(self):
        b, c, m, a = self.fixture()
        m['loader_id'] = 0
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_unobserved_Module_rejected(self):
        b, c, m, a = self.fixture()
        c['published_dynamic_Modules'] = []
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_changed_package_list_rejected(self):
        b, c, m, a = self.fixture()
        m['packages'].append(dict(name='unobserved/package'))
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_stale_graph_and_PE_rejected(self):
        for key in ('actual_build', 'actual_PE'):
            b, c, m, a = self.fixture()
            a[key] = dict(key='stale')
            with self.assertRaises(ValueError):
                M.qualify(b, c, m, **a)

    def test_stale_named_count_rejected(self):
        b, c, m, a = self.fixture()
        a['current_named_classes'] = 10
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_already_present_Class_rejected(self):
        b, c, m, a = self.fixture()
        b['requested_class_absent_from_current_named_Source'] = False
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_changed_Classfile_and_name_rejected(self):
        for mutate in (lambda c: c['original_generated_Classfile']['digest'].update(size=74),
                       lambda c: c['class_name'].update(text='jdk.proxy2.Other')):
            b, c, m, a = self.fixture()
            c = copy.deepcopy(c)
            mutate(c)
            with self.assertRaises(ValueError):
                M.qualify(b, c, m, **a)

    def test_dirty_Context_and_pending_rejected(self):
        for key, value in (('Context_kind', 20), ('pending_clear', False),
                           ('Context_UID', 99), ('Context_PC', 0)):
            b, c, m, a = self.fixture()
            c[key] = value
            with self.assertRaises(ValueError):
                M.qualify(b, c, m, **a)

    def test_code_or_Java_writes_rejected(self):
        b, c, m, a = self.fixture()
        c['Context_or_Java_or_code_writes'] = True
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_missing_or_boolean_caller_identity_rejected(self):
        for key, value in (('caller_UID', None), ('caller_PC', None),
                           ('caller_UID', True), ('caller_PC', False)):
            b, c, m, a = self.fixture()
            b[key] = value
            with self.assertRaises(ValueError):
                M.qualify(b, c, m, **a)

    def test_nonNULL_raw_PD_rejected(self):
        b, c, m, a = self.fixture()
        c['argv'][5] = c['ProtectionDomain']['oop'] = 1234
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_nonwhole_Classfile_slice_rejected(self):
        b, c, m, a = self.fixture()
        c['argv'][3] = c['offset'] = 1
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)

    def test_unqualified_loader_profile_rejected(self):
        b, c, m, a = self.fixture()
        b['requested_loader'] = 1
        with self.assertRaises(ValueError):
            M.qualify(b, c, m, **a)


if __name__ == '__main__':
    unittest.main()
