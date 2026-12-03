"""Prepare exact-scalar/noarg-reference Lambda Class and ASM Source proposals.

This developer CLI reads the original Class/bootstrap, proposes identities at an
explicit namespace tail and renders through the production pure Source API.
It neither modifies that namespace nor compiles, links or executes the result.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'exact_scalar_capture_noarg_reference_Lambda_Source_v1'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


SOURCE = load('scalar_capture_original_Source', ROOT / 'scripts/normal-lambda-exact-primitive-source.py')
ASM = load('scalar_capture_production_ASM', ROOT / 'scripts/normal-lambda-exact-primitive-assembly.py')
S = SOURCE.S
need = S.check


def generated_record(sources, contract, namespace, class_file, identities):
    """Only a proposed record; occupancy and actual graph admission are separate."""
    typ, first_method, first_field = identities
    need(identities == (namespace['type_capacity'], namespace['method_capacity'], namespace['field_capacity']),
         'Explicit identities must equal the actual pinned namespace tail')
    blob = SOURCE.generated_class(contract)
    need(class_file.read_bytes() == blob, 'Whole automatically generated Class identity')
    raw = SOURCE.I.Source(blob)
    parent = sources.lookup('bootstrap', 'java/lang/Object')
    interface = sources.types[contract['interface']['class_id']]
    layout = SOURCE.capture_layout(contract['captures'])
    fields = [dict(field, id=first_field + i) for i, field in enumerate(layout['fields'])]
    methods = []
    for i, method in enumerate(raw.methods):
        code = raw.code(method)['bytes']
        methods.append(dict(id=first_method + i, class_id=typ, name=method['name'], descriptor=method['descriptor'],
            access=method['access'], code_length=len(code), code_sha256=hashlib.sha256(code).hexdigest(),
            frame_flags=4 | 16 | int(method['name'] == '<init>'), original=False))
    with zipfile.ZipFile(S.checked(sources.summary['class_literals']['index'])) as archive:
        [mirror] = [json.loads(line) for line in archive.open('types.jsonl')
                    if json.loads(line)['type_id'] == contract['host']['class_id']]
    origin = dict(loader=contract['host']['origin']['loader'], binary_name=raw.name.replace('/', '.'),
        source_id='boom:' + SOURCE.RULE, jar_entry='<generated>/' + raw.name + '.class', java_class_major=65,
        sha256=hashlib.sha256(blob).hexdigest(), generated=dict(generator=SOURCE.RULE, abi=1,
            host_loader=contract['host']['origin']['loader'], host_class=contract['host']['name'],
            host_source_id=contract['host']['origin']['source_id'], host_sha256=contract['host']['origin']['sha256'],
            host_method=contract['source_instruction']['method'], host_Code_sha256=contract['source_instruction']['code_sha256'],
            site=contract['constant'], pc=contract['source_instruction']['pc']))
    return dict(contract=contract, class_file=S.artifact(class_file), origin=origin, type_id=typ, class_id=typ,
        runtime_class_name=SOURCE.C.runtime_class_name(contract, typ), layout=dict(layout, fields=fields),
        type=dict(id=typ, kind=1, marker_flags=0, parent_component=parent['id'],
            ancestors=sorted({parent['id'], interface['id']} | set(interface['ancestors'])),
            defining_loader=origin['loader'], name=raw.name, source_sha256=origin['sha256']),
        class_mirror=dict(mirror, type_id=typ, superclass=parent['id'], component=None,
            flags=(mirror['flags'] & 1) | 2, raw_access=raw.access, major=65), methods=methods,
        new_arrays=[], array_of_generated_class_supported=False, class_initialization_state_initial=0,
        class_failure_root_initial=0, additional_instance_roots=False,
        object_constructor=SOURCE.source_member(sources, parent, '<init>', '()V'))


def projection(args, output):
    namespace_ref = S.artifact(args.namespace)
    namespace = S.read(args.namespace)
    identities = (args.type_id, args.first_method, args.first_field)
    sources = SOURCE.C.Sources(args.batch, args.plan)
    contract = SOURCE.primitive_site(sources, sources.classes[args.host_class], args.constant)
    need(ASM.scalar_noarg_reference_domain(contract), 'Only exact scalar captures plus noarg reference SAM')
    generated_class = output / 'generated.class'
    generated_class.write_bytes(SOURCE.generated_class(contract))
    generated = generated_record(sources, contract, namespace, generated_class, identities)
    text, assembly_proof = ASM.body(generated, sources, None)
    definitions = set(re.findall(r'(?m)^(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|BYTE|WORD)\b)', text))
    references = set(re.findall(r'\bboom_\w+\b', text)) - definitions
    calls = set(re.findall(r'(?m)^\s*(?:call|jmp)\s+(boom_\w+)\b', text))
    TU = 'option casemap:none\n' + ''.join('EXTERN ' + name + ':' + ('PROC' if name in calls else 'BYTE') + '\n'
                                            for name in sorted(references)) + text + '\nEND\n'
    return sources, namespace_ref, generated, TU, assembly_proof, sorted(references)


def prepare(args):
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source output')
    output.mkdir(parents=True)
    sources, namespace, generated, text, assembly_proof, references = projection(args, output)
    record_file, assembly, proof_file = output / 'generated-record.json', output / 'adapters.asm', output / 'body-proof.json'
    for path, value in ((record_file, generated), (proof_file, assembly_proof)):
        path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')
    assembly.write_text(text, encoding='utf8')
    names = ['normal-lambda-exact-primitive-source.py', 'normal-lambda-exact-primitive-assembly.py',
        'normal-lambda-ref-z-static-assembly.py', 'verify-normal-lambda-exact-primitive-source.py',
        'normal-lambda-private-own-assembly.py', 'normal-lambda-instance-assembly.py', 'normal-lambda-source.py',
        'normal-lambda-instance-source.py', 'runtime-provider-source.py', 'verify-translation-ir.py', 'plan-protocol-expansion.py']
    inputs = [S.artifact(__file__), namespace] + [S.artifact(ROOT / 'scripts' / name) for name in names]
    inputs += [value for value in sources.base.values() if isinstance(value, dict) and 'path' in value and 'digest' in value]
    proof = dict(schema=SCHEMA, verified=True, Source_only=True, inputs=inputs, source_identity=sources.base,
        namespace=namespace, request=dict(host_class=args.host_class, constant=args.constant),
        proposed_identity_tail=dict(type_id=generated['type_id'], first_method=generated['methods'][0]['id'],
            first_field=generated['layout']['fields'][0]['id']),
        outputs=dict(generated_Class=generated['class_file'], generated_record=S.artifact(record_file),
            data_and_code_assembly=S.artifact(assembly), body_proof=S.artifact(proof_file)),
        external_symbols=references, additional_failure_root_cells=1,
        required_root_span=dict(symbol='boom_lambda_failure_root' + str(generated['type_id']), cells=1,
            registration='required before actual runtime admission'),
        proposed_Java_IDs=dict(classes=1, methods=3, fields=len(generated['layout']['fields'])),
        namespace_modified=False, occupancy_admitted=False, actual_graph_metadata_or_runtime_admitted=False,
        original_Java_Code_changed=False, ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    proof['inputs_before_after_equal'] = all(S.artifact(item['path']) == item for item in inputs)
    need(proof['inputs_before_after_equal'], 'Source inputs changed')
    path = output / 'verification.json'
    path.write_text(json.dumps(proof, indent=2) + '\n', encoding='utf8')
    return dict(verified=True, verification=S.artifact(path), generated_record=S.artifact(record_file),
                assembly=S.artifact(assembly), body_proof=S.artifact(proof_file))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('batch', 'plan', 'namespace', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('host-class', 'constant', 'type-id', 'first-method', 'first-field'):
        parser.add_argument('--' + name, type=int, required=True)
    print(json.dumps(prepare(parser.parse_args())), flush=True)
