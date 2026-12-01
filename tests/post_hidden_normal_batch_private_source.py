"""Explicit-input private-own Lambda Source/Class regression CLI.

The controlled record uses IDs 16 / 56..58 / 23 solely for schema checks.
No namespace, runtime metadata, assembly, machine or execution is generated.
--validate-inputs-only does not open the large original Sources universe and
does not claim original-site eligibility replay. The default full check does.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())
CONTROLLED_TYPE, CONTROLLED_METHOD, CONTROLLED_FIELD = 16, 56, 23


def check(condition, message):
    if not condition:
        raise ValueError(message)


def load_api():
    candidate = Path(__file__).resolve().parents[1]/'scripts/post-hidden-normal-batch-runtime-source.py'
    path = candidate if candidate.is_file() else ROOT/'scripts/post-hidden-normal-batch-runtime-source.py'
    spec = importlib.util.spec_from_file_location('private_batch_source_tests_API', path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class Inputs:
    def __init__(self):
        self.values = {}

    def ref(self, path):
        path = Path(path).resolve(strict=True)
        check(path.is_file(), 'Artifact must be a regular file')
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        value = dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))
        key = str(path).casefold()
        check(key not in self.values or self.values[key] == value, 'Input changed during verification: '+str(path))
        self.values[key] = value
        return value

    def checked(self, value):
        check(isinstance(value, dict) and set(value) == {'path', 'digest'}, 'Exact artifact reference required')
        check(Path(value['path']).is_absolute(), 'Artifact path must be absolute')
        check(self.ref(value['path']) == value, 'Artifact digest/path mismatch: '+str(value['path']))
        return Path(value['path'])

    def json(self, value):
        return json.loads(self.checked(value).read_bytes())

    def finish(self):
        for item in list(self.values.values()):
            self.checked(item)
        return list(self.values.values())


def controlled_record(A, plan, blob, classref, facts):
    # Tiny test IDs; never appended to an actual global namespace or root plan.
    cid, uid, fid = CONTROLLED_TYPE, CONTROLLED_METHOD, CONTROLLED_FIELD
    raw = A.V.I.Source(blob)
    fields = [dict(id=fid+i, index=i, name='c'+str(i), descriptor=t, offset=8*i,
                   reference=True, storage_bytes=8) for i, t in enumerate(plan['captures'])]
    methods = []
    for i, method in enumerate(raw.methods):
        code = raw.code(method)['bytes']
        methods.append(dict(id=uid+i, class_id=cid, name=method['name'], descriptor=method['descriptor'],
                            access=method['access'], code_length=len(code), code_sha256=hashlib.sha256(code).hexdigest(),
                            frame_flags=20|int(i == 0), original=False))
    constructor = facts['original_Object_constructor']
    mirror = dict(facts['original_host_mirror'], type_id=cid, superclass=constructor['class_id'], component=None,
                  flags=2, raw_access=raw.access, major=65)
    origin = dict(loader=plan['host']['origin']['loader'], sha256=classref['digest']['sha256'],
                  generated=dict(generator=plan['rule'], host_sha256=plan['host']['origin']['sha256'],
                                 host_class=plan['host']['name'], host_source_id=plan['host']['origin']['source_id'],
                                 **A.V.X.instruction_origin(plan)))
    return dict(controlled_fixture_only=True, not_an_actual_namespace_allocation=True,
                type_id=cid, class_id=cid, contract=copy.deepcopy(plan), class_file=classref, methods=methods,
                layout=dict(abi=2, payload_bytes=8*len(fields), reference_prefix=len(fields), fields=fields),
                runtime_class_name=A.V.C.runtime_class_name(plan, cid), origin=origin, object_constructor=constructor,
                class_mirror=mirror, type=dict(id=cid, kind=1, marker_flags=0, parent_component=constructor['class_id'],
                    ancestors=sorted({constructor['class_id'], plan['interface']['class_id']}),
                    defining_loader=origin['loader'], name=plan['generated_name'], source_sha256=origin['sha256']),
                new_arrays=[], array_of_generated_class_supported=False, additional_instance_roots=False)


def small_original_class(A, inputs, plan, facts):
    ref = facts['original_Class']
    blob = inputs.checked(ref).read_bytes()
    raw = A.V.I.Source(blob)
    check(raw.name == plan['host']['name'], 'Original host Class name mismatch')
    check(ref['digest']['sha256'] == plan['host']['origin']['sha256'], 'Original host Class digest mismatch')
    instruction = plan['source_instruction']
    methods = [m for m in raw.methods if (m['name'], m['descriptor']) == (instruction['name'], instruction['descriptor'])]
    check(len(methods) == 1, 'Unique original caller declaration required')
    code = raw.code(methods[0])['bytes']
    check(hashlib.sha256(code).hexdigest() == instruction['code_sha256'], 'Original caller Code mismatch')
    op = next((o for o in A.OWN.C.I.stream(code) if o['pc'] == instruction['pc']), None)
    check(op is not None and op['opcode'] == 186 and op['operand']['Constant'] == plan['constant'],
          'Original invokedynamic PC/CP mismatch')
    member = plan['implementation_member']
    methods = [m for m in raw.methods if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
    check(len(methods) == 1 and methods[0]['access'] == member['access'], 'Original private declaration mismatch')
    check(hashlib.sha256(raw.code(methods[0])['bytes']).hexdigest() == member['code_sha256'],
          'Original private Code mismatch')
    return dict(original_Class=ref, caller_Name_Code_PC_CP_checked=True, private_declaration_Code_checked=True,
                original_UID_and_access_eligibility_replayed=False)


def exercise(A, inputs, handoff, validate_only):
    check(handoff.get('verified') is True and handoff.get('source_only') is True, 'Verified Source-only handoff required')
    for key, actual in (('formal_private_API', A.OWN.__file__), ('formal_private_Class_verifier', A.PRIVATE.__file__)):
        check(inputs.checked(handoff[key]).resolve() == Path(actual).resolve(), 'Handoff must bind the maintained private API')
    plan = inputs.json(handoff['contract'])
    facts = inputs.json(handoff['facts'])
    classref = handoff['generated_Class']
    blob = inputs.checked(classref).read_bytes()
    check(facts['contract'] == handoff['contract'] and facts['generated_Class'] == classref, 'Facts/contract/Class join mismatch')
    check(plan['rule'] == A.OWN.RULE and A.semantics_verifier(plan) is A.PRIVATE, 'Private-own verifier selection required')
    original_class = small_original_class(A, inputs, plan, facts)
    class_proof = A.PRIVATE.semantics(blob, plan)
    record = controlled_record(A, plan, blob, classref, facts)
    check(A.normal_record(record, blob, CONTROLLED_TYPE, CONTROLLED_METHOD, CONTROLLED_FIELD).name == plan['generated_name'],
          'Controlled record Class name mismatch')
    check(A.record_semantics(record, blob)['implementation_kind'] == 7, 'Original REF7 provenance required')
    rejected = []

    def rejects(name, operation):
        try:
            operation()
        except (ValueError, KeyError, TypeError, AssertionError):
            rejected.append(dict(case=name, rejected=True))
        else:
            raise AssertionError('Private mutation accepted: '+name)

    def mutate(name, change):
        bad = copy.deepcopy(record)
        change(bad)
        rejects(name, lambda: A.normal_record(bad, blob, CONTROLLED_TYPE, CONTROLLED_METHOD, CONTROLLED_FIELD))

    different_host = plan['host']['class_id']+1  # Deliberately invalid proof, not a new allocated identity.
    mutate('wrong_original_host', lambda g: g['contract']['host'].__setitem__('class_id', different_host))
    mutate('wrong_own_declaring_Class', lambda g: g['contract']['implementation_member'].__setitem__('class_id', different_host))
    mutate('public_access_in_private_rule', lambda g: g['contract']['implementation_member'].__setitem__('access', 0x1001))
    mutate('protected_access_in_private_rule', lambda g: g['contract']['implementation_member'].__setitem__('access', 0x1004))
    mutate('static_private_target', lambda g: g['contract']['implementation_member'].__setitem__('access', 0x100a))
    mutate('original_REF7_changed_to_REF5', lambda g: g['contract']['implementation'].__setitem__('reference_kind', 5))
    mutate('private_rule_relabelled_public', lambda g: g['contract'].__setitem__('rule', A.V.X.BASE.RULE))
    mutate('normalization_changed_to_invokespecial', lambda g: g['contract']['invocation'].__setitem__('opcode', 183))
    mutate('private_nonoverridable_proof_removed', lambda g: g['contract']['private_access'].__setitem__('private_method_non_overridable', False))
    mutate('foreign_implementation_loader', lambda g: g['contract']['implementation_member'].__setitem__('loader', 'foreign-loader'))
    mutate('foreign_record_loader', lambda g: g['origin'].__setitem__('loader', 'foreign-loader'))
    mutate('direct_protected_override_body_shortcut', lambda g: g['contract']['invocation'].__setitem__('direct_declared_Java_body_required', True))
    raw = A.V.I.Source(blob)
    code = raw.code(raw.methods[-1])['bytes']
    at = blob.find(code)
    check(at >= 0 and blob.count(code) == 1, 'Unique generated SAM Code slice required for negative')
    corrupted = blob[:at]+bytes([code[0]^1])+blob[at+1:]
    rejects('generated_Class_Code_changed', lambda: A.normal_record(record, corrupted, CONTROLLED_TYPE, CONTROLLED_METHOD, CONTROLLED_FIELD))

    original_proof = None
    if not validate_only:
        base = facts['original_Source_base']
        for key in ('batch_summary', 'base_verification', 'source_plan', 'source_classes', 'source_methods'):
            inputs.checked(base[key])
        S = A.OWN.C.S
        original_digest, original_read = S.digest, S.original_class

        def tracked_digest(path):
            value = original_digest(path)
            inputs.ref(path)
            return value

        def tracked_class(summary, cls):
            value = original_read(summary, cls)
            catalog = Path(summary['frames']['original_system_catalog']['path'])
            inputs.ref(catalog.parent/'image'/cls['origin']['jar_entry'])
            return value

        S.digest, S.original_class = tracked_digest, tracked_class
        try:
            with S.base_scope(base['batch'], base['plan']):
                sources = A.OWN.C.Sources(base['batch'], base['plan'])
                original_proof = A.verify_contract(sources, plan)
                check(original_proof == [plan['source_instruction']], 'Complete private Source site replay differs')
                changed = copy.deepcopy(plan)
                changed['implementation_member']['code_sha256'] = '0'*64
                rejects('original_target_Code_proof_changed', lambda: A.verify_contract(sources, changed))
                counterfeit = copy.deepcopy(plan)
                counterfeit['rule'] = A.V.X.BASE.RULE
                counterfeit['implementation']['reference_kind'] = 5
                counterfeit.pop('private_access')
                counterfeit.pop('normalized_invocation_kind')
                counterfeit['invocation']['reference_kind'] = 5
                rejects('coherent_REF5_public_relabel_rejected_by_original_Source', lambda: A.verify_contract(sources, counterfeit))
        finally:
            S.digest, S.original_class = original_digest, original_read

    return dict(verified=True, scope='small_explicit_inputs' if validate_only else 'original_private_Source_and_generated_Class',
                contract=handoff['contract'], generated_Class=classref, facts=handoff['facts'],
                original_Class_checks=original_class, independent_Class_proof=class_proof,
                controlled_record=record, controlled_IDs_only=dict(type=CONTROLLED_TYPE,
                    methods=list(range(CONTROLLED_METHOD, CONTROLLED_METHOD+3)), first_field=CONTROLLED_FIELD),
                negative_cases=rejected, negative_case_count=len(rejected),
                original_Source_replayed=not validate_only, source_occurrences=original_proof,
                original_Source_eligibility_verified=not validate_only,
                deferred_checks=['complete original Sources/site replay', 'changed original Code provenance',
                    'coherent public REF5 relabel on original Sources'] if validate_only else [],
                actual_IDs_allocated=False, actual_namespace_generated=False, actual_runtime19_projection=False,
                machine_or_runtime_admission=False, ML_LINK_Native_Guest_Git=False, fullGame=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private-source-handoff', type=Path, required=True,
                        help='Explicit Source-only handoff containing contract, generated_Class, facts and maintained private API refs')
    parser.add_argument('--private-source-handoff-sha256', required=True, help='SHA256 of the supplied complete handoff')
    parser.add_argument('--validate-inputs-only', action='store_true',
                        help='Check only finite supplied Class/contract/facts and 13 negative cases; defer large original Sources replay')
    parser.add_argument('--receipt', type=Path, help='Fresh output JSON (must not exist)')
    args = parser.parse_args()
    if args.receipt is not None:
        check(not args.receipt.exists(), 'Receipt output must be fresh')
    A = load_api()
    inputs = Inputs()
    handoffref = inputs.ref(args.private_source_handoff)
    check(handoffref['digest']['sha256'] == args.private_source_handoff_sha256.lower(), 'Explicit handoff SHA256 mismatch')
    handoff = inputs.json(handoffref)
    for module in (A, A.D, A.R, A.V, A.V.X, A.OWN, A.PRIVATE):
        inputs.ref(module.__file__)
    inputs.ref(__file__)
    proof = exercise(A, inputs, handoff, args.validate_inputs_only)
    proof['private_source_handoff'] = handoffref
    proof['inputs'] = inputs.finish()
    proof['inputs_before_after_equal'] = True
    text = json.dumps(proof, indent=2)+'\n'
    if args.receipt:
        with args.receipt.open('x', encoding='utf8', newline='\n') as stream:
            stream.write(text)
        print(json.dumps(dict(verified=True, scope=proof['scope'], negative_cases=proof['negative_case_count'],
                              original_Source_replayed=proof['original_Source_replayed'], receipt=str(args.receipt.resolve()))))
    else:
        print(text, end='')


if __name__ == '__main__':
    main()
