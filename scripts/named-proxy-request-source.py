"""Join pinned clean Proxy requests without confusing loader 0 and loader 2.

The caller rehashes the supplied artifacts and separately decodes/compiles the
Classfile. This pure Source join grants neither a VM definition nor executable
admission. The existing canonical loader/Module/package qualifier is retained.
"""
from pathlib import Path
import importlib.util
import re


spec = importlib.util.spec_from_file_location(
    'proxy_request_namespace', Path(__file__).with_name('named-generated-class-namespace-source.py'))
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)
need = N.need


def qualify(boundary, capture, module, *, actual_build, actual_PE,
            Classfile, current_named_classes):
    digest = Classfile.get('digest', {})
    need(isinstance(Classfile.get('path'), str) and bool(Classfile['path'])
         and type(digest.get('size')) is int and digest['size'] > 0
         and isinstance(digest.get('sha256'), str)
         and re.fullmatch('[0-9a-f]{64}', digest['sha256']) is not None,
         'Explicit pinned Classfile identity required')
    need(boundary.get('verified') is True and capture.get('verified') is True
         and boundary.get('actual_build') == actual_build
         and boundary.get('actual_PE') == actual_PE
         and type(current_named_classes) is int and current_named_classes > 0
         and boundary.get('current_named_classes') == current_named_classes
         and boundary.get('requested_class_absent_from_current_named_Source') is True
         and boundary.get('writer_procedure') == 'boom_class_bytes_match',
         'Actual current missing-Proxy boundary required')
    loader = boundary.get('requested_loader')
    need(type(loader) is int and loader in (0, 2),
         'Source-qualified bootstrap/application Proxy profile required')
    name = boundary.get('requested_class')
    need(isinstance(name, str) and name.startswith('jdk/proxy')
         and boundary.get('requested_Classfile') == Classfile
         and capture.get('original_generated_Classfile') == Classfile
         and capture.get('class_name', {}).get('text') == name.replace('/', '.'),
         'Same observed Proxy bytes and binary name required')
    argv = capture.get('argv')
    need(isinstance(argv, list) and len(argv) == 7
         and all(type(value) is int and 0 <= value < 1 << 64 for value in argv)
         and type(capture.get('Context_kind')) is int and capture['Context_kind'] == 0
         and capture.get('pending_clear') is True
         and type(boundary.get('caller_UID')) is int and boundary['caller_UID'] > 0
         and type(boundary.get('caller_PC')) is int and boundary['caller_PC'] >= 0
         and type(capture.get('Context_UID')) is int
         and type(capture.get('Context_PC')) is int
         and capture.get('Context_UID') == boundary.get('caller_UID')
         and capture.get('Context_PC') == boundary.get('caller_PC')
         and capture.get('only_debug_registers_changed') is True
         and capture.get('Context_or_Java_or_code_writes') is False
         and capture.get('ProtectionDomain', {}).get('oop') == argv[5] == 0
         and capture.get('offset') == argv[3] == 0
         and capture.get('length') == argv[4] == digest['size'],
         'Same clean, bounded, raw-NULL-PD native request required')
    need(type(module.get('module_id')) is int and 0 <= module['module_id'] < 128
         and module['module_id'] == boundary.get('requested_module')
         and module.get('loader_id') == loader,
         'Observed Module must belong to the requested loader domain')
    qualified = dict(capture, bootstrap_loader_key=loader, expected_Classfile=Classfile,
                     legacy_loader_key_name_not_bootstrap_semantics=loader != 0)
    canonical = dict(loader_id=loader, module_id=module['module_id'],
                     canonical_Module=module.get('Module', {}).get('oop'),
                     loader_oop=module.get('loader_oop'),
                     name=module.get('name', {}).get('text'),
                     packages=[row['name'] for row in module.get('packages', [])],
                     publication_observed_in_clean_request=True)
    N.qualify_clean_module(qualified, canonical, loader=loader, raw_class_name=name)
    return qualified, canonical, dict(
        verified=True, Source_only=True, loader=loader,
        definition_policy={0: 6, 2: 7}[loader], module=module['module_id'],
        raw_PD_NULL=True, clean_request_and_Module_joined=True,
        Class_defined=False, executable_admission_granted=False)
