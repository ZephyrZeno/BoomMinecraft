"""Source-bound zero-user Basic Site64 checks; no native or Java execution."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), digest=dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))


def check(value, message):
    if not value:
        raise ValueError(message)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args):
    api = load('zero_basic_support', args.api)
    ir = load('zero_basic_Class_reader', ROOT/'scripts/verify-translation-ir.py')
    namespace = json.loads(args.namespace.read_bytes())
    model = json.loads(args.compiler_model.read_bytes())
    check(model['namespace'] == artifact(args.namespace), 'Compiler model belongs to another namespace')
    raw_ref = model['raw_Classfile']
    check(raw_ref == namespace['class_file'] and artifact(raw_ref['path']) == raw_ref,
          'Actual source Classfile differs')
    source = ir.Source(Path(raw_ref['path']).read_bytes())
    entries = [(ordinal, method) for ordinal, method in enumerate(source.methods)
               if not method['name'].startswith('<')]
    (entry_ordinal, entry), = entries
    check(entry['descriptor'] == '(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',
          'Actual entry descriptor must retain its two Object parameters')
    code = source.code(entry)['bytes']
    check(len(code) == 16, 'Expected the actual source entry Code')
    calls = []
    for instruction in ir.stream(code):
        operand = instruction['operand']
        if instruction['opcode'] == 182 and isinstance(operand, dict) and 'Constant' in operand:
            cp = operand['Constant']
            if source.member(cp) == dict(owner='java/lang/invoke/MethodHandle', name='invokeBasic',
                                         descriptor='()Ljava/lang/Object;', interface=False):
                calls.append((cp, instruction['pc']))
    (cp, pc), = calls
    check((cp, pc) == (22, 12), 'The original zero-user Basic instruction differs')
    text = api.definition_assembly_mh_static_entry(namespace, model, args.epoch, args.token, args.root_symbol)
    cases = []
    for compiled in model['slots']:
        typ = compiled['definition']['runtime_type_id']
        method, = [m for m in compiled['methods'] if m['ordinal'] == entry_ordinal]
        site, = compiled['call_sites']
        check(method['name'] == entry['name'] and method['descriptor'] == entry['descriptor'] and
              method['code_sha256'] == hashlib.sha256(code).hexdigest(),
              'Emitted method changed its original name, descriptor or Code')
        check(site['constant'] == cp and site['invocation_descriptor'] == '()Ljava/lang/Object;' and
              site['user_parameter_type_ids'] == [] and site['user_argument_count'] == 0 and
              site['raw_parameter_type_ids'] == [4941] and site['raw_argument_count'] == 1 and
              site['return_type_id'] == 4591 and site['original_declaration_uid'] == 46746,
              'Zero user arguments must retain exactly one real MH receiver')
        check(site['occurrences'] == [dict(method_ordinal=entry_ordinal, PC=pc, opcode=182)],
              'Source CP/PC provenance differs')
        maps = {row['pc']: row for row in method['reference_maps']}
        check(maps[pc]['local_slots'] == [0, 1, 2] and maps[pc]['operand_values'] == [0],
              'The actual receiver and existing local oops must remain rooted')
        vector = f'boom_derived_sigpoly_types_{typ}_{cp}'
        check(vector not in text, 'Zero-user Site64 must not declare an empty or invented vector')
        expected = (f'boom_derived_sigpoly_site_{typ}_{cp} DWORD 04953484Dh,1,64,2\n'
                    f' DWORD 0,4591,{typ},{cp}\n QWORD 0\n QWORD {args.epoch},{args.token},0\n')
        check(expected in text, 'Zero-user Site64 must have count0, NULL span and exact epoch/namespace')
        cases.append(dict(case='source_bound_zero_user_Basic_'+str(typ), verified=True))

    def rejected(name, mutate):
        ns, carrier = copy.deepcopy(namespace), copy.deepcopy(model)
        mutate(ns, carrier)
        try:
            api.definition_assembly_mh_static_entry(ns, carrier, args.epoch, args.token, args.root_symbol)
        except (ValueError, KeyError):
            cases.append(dict(case=name, verified=True, rejected=True))
            return
        raise ValueError('Invalid zero-user source accepted: '+name)

    def site_change(**changes):
        return lambda ns, carrier: carrier['slots'][0]['call_sites'][0].update(**changes)
    rejected('invented_Object_user_parameter', site_change(user_parameter_type_ids=[4591], user_argument_count=1, raw_argument_count=2))
    rejected('lost_real_MH_receiver', site_change(raw_argument_count=0))
    rejected('extra_hidden_receiver', site_change(raw_argument_count=2))
    rejected('wrong_raw_receiver_type', site_change(raw_parameter_type_ids=[4591]))
    rejected('missing_raw_receiver_type', site_change(raw_parameter_type_ids=[]))
    rejected('wrong_result_type', site_change(return_type_id=109940))
    rejected('void_result', site_change(invocation_descriptor='()V', return_type_id=109944))
    rejected('I_result', site_change(invocation_descriptor='()I', return_type_id=109940))
    rejected('mode1_instead_of_original_Basic', site_change(mode=1))
    rejected('static_opcode', site_change(source_opcode=184))
    rejected('wrong_native_declaration', site_change(original_declaration_uid=46744))
    rejected('wrong_source_PC', lambda n, m: m['slots'][0]['call_sites'][0]['occurrences'][0].update(PC=999))
    rejected('Code0_as_ordinary_Java_target', lambda n, m: next(
        binding for binding in m['slots'][0]['bindings'] if binding['kind'] == 'SignaturePolymorphic').update(kind='NormalVirtual'))

    def empty_entry(ns, carrier):
        for method in ns['slots'][0]['methods'] + carrier['slots'][0]['methods']:
            if method['ordinal'] == entry_ordinal:
                method['descriptor'] = '()Ljava/lang/Object;'
    rejected('empty_entry_still_outside_static_entry_domain', empty_entry)
    for descriptor in ('()V', '()I', '(J)Ljava/lang/Object;', '(F)Ljava/lang/Object;',
                       '(D)Ljava/lang/Object;', '(Z)Ljava/lang/Object;', '(B)Ljava/lang/Object;',
                       '(C)Ljava/lang/Object;', '(S)Ljava/lang/Object;',
                       '(Ljava/lang/invoke/MemberName;)Ljava/lang/Object;',
                       '(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)Ljava/lang/Object;',
                       '(Ljava/lang/Object;)Ljava/lang/invoke/MethodHandle;',
                       '('+'I'*32+')Ljava/lang/Object;'):
        try:
            api._mh_mixed_descriptor(descriptor, allow_zero_user=True)
        except ValueError:
            cases.append(dict(case='unsupported_Basic_'+descriptor, verified=True, rejected=True))
        else:
            raise ValueError('Unsupported Basic type admitted: '+descriptor)
    for parser in (api._dmh_descriptor, api._mh_mixed_descriptor, api._reference_descriptor):
        try:
            parser('()Ljava/lang/Object;')
        except ValueError:
            cases.append(dict(case='unchanged_nonempty_default_'+parser.__name__, verified=True, rejected=True))
        else:
            raise ValueError('A non-Basic entry domain was widened')
    check(api._mh_mixed_descriptor('()Ljava/lang/Object;', allow_zero_user=True) == [],
          'Valid empty Basic user vector was rejected')
    return text, cases, raw_ref


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api', type=Path, default=ROOT/'scripts/derived-hidden-support-source.py')
    for name in ('namespace', 'compiler-model', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--epoch', type=int, required=True)
    parser.add_argument('--token', type=int, required=True)
    parser.add_argument('--root-symbol', required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(path) for path in (__file__, args.api, args.namespace, args.compiler_model,
                                         ROOT/'scripts/verify-translation-ir.py')]
    text, cases, raw_ref = run(args)
    inputs.append(raw_ref)
    check(inputs == [artifact(value['path']) for value in inputs], 'Inputs changed during source validation')
    assembly = args.output/'definition-data.asm'
    assembly.write_text(text, encoding='utf8', newline='\n')
    proof = args.output/'verification.json'
    proof.write_text(json.dumps(dict(verified=True, case_count=len(cases), cases=cases, assembly=artifact(assembly),
        inputs=inputs, inputs_before_after_equal=True,
        scope='Original source, signature, Site64 and root-map validation; Java execution is not claimed.',
        ML_LINK_Native_or_Guest=False), indent=2)+'\n', encoding='utf8', newline='\n')
    print(json.dumps(artifact(proof)), flush=True)
