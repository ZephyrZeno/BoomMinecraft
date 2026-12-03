"""Check loaded-class Source expectations; execute registry fixtures only on opt-in.

Source-only example (no ML, LINK, DLL, JVM or guest execution):
  python -B -I scripts/test-class-loading.py --source-only --source-facts FACTS --output .boom/loaded-contract-a

Native execution requires --execute-native and --component-build pointing to
the completed class_loading_component_build_v1 receipt. Its frozen actual /
canonical COFF, LINK and complete physical checkpoint must all agree.
The driver never assembles/links or invokes a development JVM. Registry tests
use opaque tokens and explicitly leave Java/loading/array integration pending.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


T = module('class_loading_independent_expectations', ROOT / 'tests/class_loading.py')


def registry_component(build_file, abi_ref):
    """Read-only provenance join; never repeats normalization/materialization."""
    build_ref = T.artifact(build_file)
    build = json.loads(T.checked(build_ref).read_bytes())
    T.require(build['schema'] == 'class_loading_component_build_v1' and build['verified'] and
        build['findings'] == [] and build['ABI'] == abi_ref and
        build['complete_actual_canonical_nondebug_COFF'] and build['actual_DLL_object_materialization'] and
        build['inputs_before_after_equal'] and build['FRAME_count'] == 3 and build['materialized_objects'] == 1 and
        set(build['exports']) == set(T.EXPORTS), 'Complete actual registry component build')
    T.require(T.checked(build['source']) == (ROOT / 'native/runtime/class_loading.asm').resolve(), 'Current assembly source')
    rows = {name: json.loads(T.checked(build[name]).read_bytes()) for name in
        ('plan', 'object_pair', 'link_checkpoint', 'physical_checkpoint')}
    plan, pair, link, physical = (rows[name] for name in ('plan', 'object_pair', 'link_checkpoint', 'physical_checkpoint'))
    T.require(plan['inputs']['core_Source'] == build['source'] and plan['inputs']['core_ABI'] == abi_ref and
        pair['plan'] == link['plan'] == physical['plan'] == build['plan'] and
        pair['verified'] and link['verified'] and physical['verified'] and
        pair['inputs_before_after_equal'] and link['inputs_before_after_equal'] and physical['inputs_before_after_equal'], 'Same immutable Source/tool/ABI plan at each checkpoint')
    T.require(pair['actual_object'] == build['actual_object'] and pair['canonical_object'] == build['canonical_object'] and
        pair['complete_nondebug_bytes_flags_symbols_auxiliary_relocations_unwind_equal'] and
        pair['FRAME_count'] == 3 and set(pair['exports']) == set(T.EXPORTS), 'Full existing actual/canonical COFF protection')
    T.require(link['pair'] == build['object_pair'] and link['DLL'] == physical['DLL'] == build['DLL'] and
        link['LINK_count'] == 1 and link['natural_link_exit'] == 0 and
        physical['materialized_objects'] == 1 and not physical['pending_named_targets'] and
        set(physical['actual_exports']) == set(T.EXPORTS) and
        set(physical['actual_IAT']) == set(build['imports']) and
        len(physical['actual_runtime_functions']) == 3 and physical['complete_pdata_nine_typed_relocations_exact'], 'Existing real LINK/whole-object physical checkpoint')
    refs = [build_ref, build['source'], build['ABI'], build['plan'], build['object_pair'], build['link_checkpoint'],
        build['physical_checkpoint'], build['actual_object'], build['canonical_object'], build['DLL'], *build['inputs'].values()]
    for value in refs:
        T.checked(value)
    return T.checked(build['DLL']), build_ref, refs


def source_contract(facts_file, abi_file, observed_request=None):
    facts_ref, abi_ref = T.artifact(facts_file), T.artifact(abi_file)
    facts = json.loads(T.checked(facts_ref).read_bytes())
    abi = json.loads(T.checked(abi_ref).read_bytes())
    T.verify_abi(abi)
    class_file = T.checked(facts['Class'])
    blob = class_file.read_bytes()
    T.require(hashlib.sha256(blob).hexdigest() == T.SOURCE_CLASS_SHA256, 'Locked original Class4496')
    I = module('class_loading_original_Class', ROOT / 'scripts/verify-translation-ir.py')
    raw = I.Source(blob)
    T.require(raw.name == 'java/lang/ClassLoader', 'Original declaring Class')
    wrapper, = [m for m in raw.methods if (m['name'], m['descriptor']) == ('findLoadedClass', '(Ljava/lang/String;)Ljava/lang/Class;')]
    native, = [m for m in raw.methods if (m['name'], m['descriptor']) == ('findLoadedClass0', '(Ljava/lang/String;)Ljava/lang/Class;')]
    code = raw.code(wrapper)
    T.require(wrapper['access'] == 20 and code['bytes'] == T.WRAPPER_CODE and native['access'] == 274 and raw.code(native) is None, 'Original wrapper and instance/private/final/native declaration')
    member = dict(owner='java/lang/ClassLoader', name='findLoadedClass0', descriptor='(Ljava/lang/String;)Ljava/lang/Class;', interface=False)
    T.require(raw.member(428) == member and [(op['pc'], op['opcode']) for op in I.stream(code['bytes']) if op.get('operand') == dict(Constant=428)] == [(11, 182)], 'Original CP428 invokevirtual PC11')
    T.require(facts['original_wrapper']['UID'] == 41585 and facts['original_native_declaration']['UID'] == 41586 and facts['Class_origin']['loader'] == 'bootstrap', 'Source catalogue UID/origin join')
    native_sources = {key: facts['primary_source_pins'][key] for key in ('ClassLoader_c', 'jvm_cpp', 'SystemDictionary_cpp')}
    text = {key: T.checked(ref).read_text(encoding='utf8') for key, ref in native_sources.items()}
    jni_begin = text['ClassLoader_c'].index('Java_java_lang_ClassLoader_findLoadedClass0(')
    jni = text['ClassLoader_c'][jni_begin:jni_begin + 340]
    T.require('if (name == NULL)' in jni and 'return NULL;' in jni and 'return JVM_FindLoadedClass(env, loader, name);' in jni, 'Pinned JNI genuine null-name behavior')
    T.require('SystemDictionary::find_instance_or_array_klass' in text['jvm_cpp'] and 'find_or_load_shared_class' in text['jvm_cpp'], 'Pinned VM dictionary and explicit CDS branch')
    T.require('loader_data->dictionary()' in text['SystemDictionary_cpp'] and 'k->array_klass_or_null(ndims)' in text['SystemDictionary_cpp'], 'Initiating dictionary and existing-only array Source')
    observed = None
    if observed_request:
        observed_ref = T.artifact(observed_request)
        request = json.loads(T.checked(observed_ref).read_bytes())
        ids = request['metadata']['loader_identity']
        T.require(request['actual_builtin_identity'] == 'application' and request['receiver_object']['type_id'] == 12030 and
            request['receiver'] == ids['application'] == ids['JCLS_bound_loader_roots'][2] and ids['ClassLoaders_state'] == 2, 'Actual known AppLoader instance identity')
        text_value = request['name_string']['text']
        T.require(text_value == 'org.apache.logging.log4j.core.config.json.JsonConfigurationFactory', 'Actual request name')
        observed = dict(request=observed_ref, actual_builtin_loader='application', loader_key=2,
            receiver_type=12030, name=text_value, normalized_name=text_value.replace('.', '/'),
            successful_query_result_observed=False, expectation='Result depends on Source-proven publication/coverage; the observed name is not hardcoded to found or null.')
    inputs = [T.artifact(__file__), T.artifact(T.__file__), T.artifact(I.__file__), facts_ref, abi_ref, facts['Class'], *native_sources.values()]
    if observed: inputs.append(observed['request'])
    return dict(schema='class_loading_independent_Source_contract_v1', verified=True, Source_only=True,
        original_Class=facts['Class'], Class_id=4496, wrapper_UID=41585, wrapper_Code_SHA256=hashlib.sha256(T.WRAPPER_CODE).hexdigest(),
        native_UID=41586, native_access=274, instance_argv=['receiver', 'name'], CP=428, opcode=182, PC=11,
        ABI=abi_ref, primary_native_sources=native_sources, observed_request=observed,
        loaded_and_clinit_states_are_independent=True, failed_clinit_does_not_unpublish=True,
        loaded_dictionary_is_keyed_by_initiating_loader=True, parent_definition_is_not_child_initiation=True,
        kernel_coverage0_missing_is_kind20=True, kernel_coverage1_missing_is_healthy_null=True,
        incomplete_or_unknown_loader_never_fabricates_complete_empty_domain=True,
        scalar_registry_does_not_admit_native_arrays=True, required_integration_cases=T.integration_expectations(),
        Native_or_JVM_or_Guest_executed=False, registry_native_tests_executed=False, full_native_family_admitted=False,
        original_game_started=False, full_game_ready=False, inputs=inputs)


def main(args):
    output = args.output.resolve()
    T.require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh project ignored test output required')
    contract = source_contract(args.source_facts, args.abi, args.observed_request)
    result = dict(verified=True, scope='original_Class_and_pinned_native_Source_contract_only', contract=contract,
        Native_or_JVM_or_Guest_executed=False, original_game_started=False, full_game_ready=False)
    if args.execute_native:
        T.require(args.component_build is not None, 'Completed registry component build is required')
        image, build_ref, component_refs = registry_component(args.component_build, contract['ABI'])
        suite = T.RegistrySuite(T.NativeRegistry(image)).run()
        result.update(scope='isolated_ASM_named_registry_core_only', Native_or_JVM_or_Guest_executed=True,
            registry_native_tests_executed=True, component_build=build_ref, image=T.artifact(image), registry=suite,
            Java_adapter_or_real_loading_hooks_admitted=False, direct_native_arrays_or_JDK_fixture_admitted=False)
        contract['inputs'] += component_refs
    for ref in contract['inputs']:
        T.checked(ref)
    result['inputs_before_after_equal'] = True
    output.mkdir(parents=True)
    path = output / 'result.json'
    with path.open('x', encoding='utf8', newline='\n') as stream:
        stream.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps(T.artifact(path)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--source-only', action='store_true')
    modes.add_argument('--execute-native', action='store_true')
    parser.add_argument('--source-facts', type=Path, required=True)
    parser.add_argument('--abi', type=Path, default=ROOT / 'native-config/class-loading-abi.json')
    parser.add_argument('--observed-request', type=Path)
    parser.add_argument('--component-build', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
