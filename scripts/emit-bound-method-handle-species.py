"""Build-only translation of a captured, named BoundMethodHandle species.

No guest execution, definition publication, hidden slot consumption or VM fallback.
The caller supplies the same locked build, catalogue and original Class receipts
used to observe the request. All generated files are written under a fresh root.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('species_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


N = load('named-generated-class-namespace-source')
G = load('generated-code-revalidation-source')
B = load('derived-lambdaform-bound-typed-support-source')
I, need = N.I, N.need
INVOKE = 'java/lang/invoke/'
HOST = INVOKE + 'BoundMethodHandle'
GENERATOR = INVOKE + 'ClassSpecializer$Factory'
HANDLE = INVOKE + 'MethodHandle'
DATA = HOST + '$SpeciesData'
OBJECT = 'Ljava/lang/Object;'
GENERATOR_DESC = '(Ljava/lang/String;Ljava/lang/invoke/ClassSpecializer$SpeciesData;)[B'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(rows, message):
    values = list(rows)
    need(len(values) == 1, message)
    return values[0]


def member(raw, name, descriptor):
    return one((i for i, m in enumerate(raw.methods) if (m['name'], m['descriptor']) == (name, descriptor)),
               'Unique original declaration required for ' + name + descriptor)


def original_sources(io, context, inventory, classes, output):
    resolve = N.original_resolver(classes)
    refs = {r['runtime_type_id']: r['class_file'] for r in inventory['original_types']}
    need(len(refs) == len(inventory['original_types']), 'Duplicate original source identity')
    pending = list(refs) + [resolve(INVOKE + name, 0) for name in ('MethodType', 'LambdaForm')]
    types = {}
    while pending:
        cid = pending.pop()
        if cid in types:
            continue
        row = classes[cid]
        if cid not in refs:
            blob, _ = N.A.original_class(context['summary'], row)
            refs[cid] = io.save(output/'originals'/f'{cid}.class', blob)
        raw = I.Source(io.checked(refs[cid]).read_bytes())
        need(raw.name == row['name'] and resolve(raw.name, 0) == cid and
             row['origin']['loader'] == 'bootstrap' and row['origin']['source_id'] == 'jdk:java.base' and
             row['origin']['sha256'] == refs[cid]['digest']['sha256'] and
             len(row['method_ids']) == len(raw.methods), 'Unqualified original java.base source')
        types[cid] = raw
        for name in ([raw.parent] if raw.parent else []) + raw.interfaces:
            pending.append(resolve(name, 0))
    return resolve, types, refs


def selected(context, classes, types, holder, ordinal):
    raw = types[holder]
    method = raw.methods[ordinal]
    uid = classes[holder]['method_ids'][ordinal]
    selection = context['selection']
    row = selection['selected_methods'][str(uid)]
    code = sha(raw.code(method)['bytes'])
    digest = classes[holder]['origin']['sha256']
    need(row['class_id'] == holder and row['code_sha256'] == code and row['source_sha256'] == digest and
         all(row[k] == method[k] for k in ('name', 'descriptor')), 'Selected original method differs')
    label = f'boom_m{uid}'
    hashes = {key: selection['selected_function_sha256'][key] for key in (label, label + '_body')}
    return dict(holder=holder, declared_slot=ordinal, method_uid=uid, name=method['name'],
                descriptor=method['descriptor'], class_sha256=digest, code_sha256=code,
                entry_symbol=label, compiled_original_functions=hashes, actual_parent=context['actual_parent_ref'],
                source_closure=context['state']['source_closure'], normal_entry_provided=True, normal_body_provided=True)


def call_sites(raw):
    sites = {}
    for ordinal, method in enumerate(raw.methods):
        code = raw.code(method)
        need(code is not None, 'Missing original Code')
        for insn in I.stream(code['bytes']):
            op = insn['opcode']
            if not 0xb2 <= op <= 0xba:
                continue
            need(op in (0xb2, 0xb4, 0xb5, 0xb6, 0xb7), 'Unsupported Species field or call opcode')
            cp = insn['operand']['Constant']
            sites.setdefault(cp, []).append(dict(ordinal=ordinal, pc=insn['pc'], opcode=op))
    return sites


def basic_types(descriptor, canonical):
    signature = I.descriptor(descriptor)
    kinds = {'Int': 'I', 'Long': 'J', 'Float': 'F', 'Double': 'D'}
    def sort(t):
        if t == {'Object': 'java/lang/Object'}:
            return 'Object'
        need(isinstance(t, str) and t in kinds, 'Expected original invokeBasic carrier')
        return kinds[t]
    args = [canonical[sort(t)] for t in signature['parameters']]
    need(0 < len(args) <= 31 and sort(signature['result']) == 'Object',
         'Expected nonempty basic argument vector and reference return')
    return args


def bindings(io, context, classes, types, resolve, template, definition, raw, slot_ref, canonical, output):
    typ = definition['runtime_type_id']
    layout = io.read(slot_ref)['layout']
    packed = {f['member']['index']: f for f in layout['fields'] if f['member']['owner'] == typ}
    result, basic, targets = [], [], []
    for cp, uses in sorted(call_sites(raw).items()):
        site = raw.member(cp)
        name, desc, owner = (site[key] for key in ('name', 'descriptor', 'owner'))
        ops = {u['opcode'] for u in uses}
        if owner == raw.name and raw.cp[cp][0] == 9:
            idx = one((i for i, f in enumerate(raw.fields) if (f['name'], f['descriptor']) == (name, desc)),
                      'Field identity changed')
            row = dict(constant=cp, declared_slot=idx, field_id=definition['fields'][idx])
            if raw.fields[idx]['access'] & 8:
                need(ops == {0xb2}, 'Expected read of SpeciesData')
                row.update(kind='OwnStaticField')
            else:
                need(ops == {0xb4, 0xb5}, 'Expected constructor store and original capture read')
                row.update(kind='OwnInstanceField', offset=packed[idx]['offset'],
                           storage_bytes=packed[idx]['storage_bytes'], metadata=slot_ref, metadata_pointer='')
        elif owner == raw.name and name == '<init>' and ops == {0xb7}:
            idx = member(raw, name, desc)
            row = dict(kind='OwnConstructor', constant=cp, declared_slot=idx, method_uid=definition['methods'][idx])
        elif owner == HANDLE and name == 'invokeBasic' and ops == {0xb6}:
            holder = resolve(owner, 0)
            idx = member(types[holder], name, '([Ljava/lang/Object;)Ljava/lang/Object;')
            uid = classes[holder]['method_ids'][idx]
            label = f'boom_species_basic_{typ}_{cp}'
            args = basic_types(desc, canonical)
            proof = dict(constant=cp, label=label, caller_type_id=typ, template_key=template['key'],
                         declaration_uid=uid, invocation_descriptor=desc, source_opcode=0xb6,
                         user_parameter_type_ids=args, return_type_id=canonical['Object'], mode=2, uses=uses,
                         class_file=template['input']['class_file'], actual_parent=context['actual_parent_ref'])
            basic.append(proof)
            row = dict(kind='SignaturePolymorphic', constant=cp, holder=holder, declared_slot=idx,
                       declaration_uid=uid, label=label, source_proof=io.save(output/f'cp{cp}.json', proof))
        else:
            ctor = owner == raw.parent == HOST and name == '<init>' and ops == {0xb7}
            virtual = owner == DATA and name == 'transformHelper' and ops == {0xb6}
            need(ctor or virtual, 'Unqualified Species member ' + str(site))
            receiver = resolve(owner, 0)
            holder = receiver if ctor else resolve(types[receiver].parent, 0)
            idx = member(types[holder], name, desc)
            proof = selected(context, classes, types, holder, idx)
            proof.update(template_key=template['key'], same_runtime_package_access=True,
                         loader='bootstrap', module='java.base', original_sites=uses)
            row = dict(constant=cp, holder=holder, declared_slot=idx, method_uid=proof['method_uid'])
            if ctor:
                proof.update(direct_super_constructor=True, generated_superclass=raw.parent)
                row.update(kind='NormalConstructor', code_sha256=proof['code_sha256'])
            else:
                proof.update(receiver=receiver, receiver_sha256=classes[receiver]['origin']['sha256'])
                row.update(kind='FinalReceiverVirtual', receiver=receiver)
            targets.append(proof)
            row['source_proof'] = io.save(output/f'cp{cp}.json', proof)
        result.append(row)
    need(len(targets) == 2 and len(basic) == 6, 'Incomplete original Species call coverage')
    return result, basic, targets


def check_selected(io, context, targets):
    counts = {k.encode('ascii'): 0 for t in targets for k in t['compiled_original_functions']}
    with io.checked(context['build']['current_link_map']).open('rb') as f:
        for line in f:
            if b'boom_m' not in line:
                continue
            cols = line.split()
            if len(cols) > 3 and cols[1] in counts and cols[3] == b'f':
                counts[cols[1]] += 1
    need(counts and set(counts.values()) == {1}, 'Missing or ambiguous original linked method')
    return sorted(k.decode('ascii') for k in counts)


def translate(io, c, output, inventory_ref, compiler_ref):
    output = Path(output).resolve()
    need(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh ignored build directory required')
    compiler = io.read(compiler_ref)
    files = [ROOT/'Cargo.toml', ROOT/'Cargo.lock', *sorted((ROOT/'src').rglob('*.rs')),
             *sorted((ROOT/'native').rglob('*.inc')), *sorted((ROOT/'native').rglob('*.asm'))]
    gate = G.require_current_compiler(compiler, [io.artifact(p) for p in files], io.artifact)
    inventory = io.read(inventory_ref)
    capture = c['current_generated_definition_request']
    q = io.read(capture)
    actual, pe = c['actual_parent_ref'], c['current_PE']
    cf = q['classfile']
    raw = I.Source(io.checked(cf).read_bytes())
    obs = io.read(q['actual_observation_proof'])
    original = io.read(q['actual_observation'])
    need(obs['verified'] and obs['inputs_before_after_equal'] and obs['post_kind_store_scope_not_clean_entry'] and
         obs['actual_build'] == actual == q['parent_build'] == inventory['actual_build'] and
         obs['actual_PE'] == pe == inventory['actual_PE'] and obs['result'] == q['actual_observation'] and
         all(q[k] == original[k] for k in ('argv', 'source_byte_array', 'lookup_class', 'classfile', 'class_data',
             'definition_flags', 'name', 'Context32_hex', 'request_Context_pointer', 'entry_Context_pointer',
             'loader_argument', 'protection_domain', 'initialize', 'offset', 'length', 'captured_Context_kind',
             'captured_after_only_Context_kind_store', 'clean_Context_not_claimed', 'guest_code_Context_and_data_written')) and
         inventory['verified'] and inventory['request'] == capture and inventory['Classfile'] == cf ==
         c['current_generated_Classfile'], 'Capture and original Class directory must bind the same current request')
    ns = c['namespace']
    _, _, previous = N.occupancy(ns)
    base = c['prefix']['base']
    classes = [json.loads(line) for line in io.checked(base['source_classes']).open(encoding='utf8')]
    need(not any(r['raw_class_name'] == raw.name and r['class_mirror']['loader'] == 0 for r in previous) and
         not any(r['name'] == raw.name and r['origin']['loader'] == 'bootstrap' for r in classes),
         'Bootstrap name is already occupied')
    output.mkdir(parents=True)
    resolve, types, refs = original_sources(io, c, inventory, classes, output)
    host, generator = resolve(HOST, 0), resolve(GENERATOR, 0)
    generate = 'generateConcreteSpeciesCodeFile'
    gen = selected(c, classes, types, generator, member(types[generator], generate, GENERATOR_DESC))
    need(q['lookup_class']['represented_type_id'] == host and raw.parent == HOST and
         base['source_transform_chain'] == 'original_locked_no_transforms', 'Unexpected lookup host or transform chain')
    parent = dict(source_epoch=str(c['state']['Source_epoch']), namespace='actual:' + actual['digest']['sha256'],
                  source_seal=actual)
    parent_ref = io.save(output/'parent.json', parent)
    shared = dict(namespace=parent['namespace'], parent_seal_sha256=actual['digest']['sha256'],
                  class_file_sha256=cf['digest']['sha256'], capture_sha256=capture['digest']['sha256'],
                  loader='bootstrap', module='java.base', hidden=False, definition_flags=4,
                  generator_code_sha256=gen['code_sha256'])
    prov = io.save(output/'provenance.json', dict(schema=1, parent_epoch=parent['source_epoch'], **shared,
        loader_generation=0, lookup_host_name=HOST, lookup_host=refs[host], generator_name=GENERATOR,
        generator=refs[generator], generator_method=generate, generator_descriptor=GENERATOR_DESC,
        transform_chain_sha256=sha(base['source_transform_chain'].encode()), class_data_present=False))
    request = io.save(output/'input.json', dict(class_file=cf, capture=capture, provenance=prov))
    proof = io.save(output/'definition.json', dict(schema='captured_lookup_species_v1', verified=True, **shared,
        source_epoch=parent['source_epoch'], lookup_type_id=host, lookup_host_sha256=refs[host]['digest']['sha256'],
        raw_class_name=raw.name, actual_observation_proof=q['actual_observation_proof'], generator_source=gen,
        generator_frame_observed=False, runtime_admission_complete=False))
    proof_arg = io.save(output/'definition-ref.json', proof)
    commands = []

    def run(name, command, *args):
        path = output/(name + '.json')
        log = output/(name + '.log')
        argv = [str(io.checked(compiler['tool'])), command, *(str(io.checked(ref)) for ref in args), str(path)]
        with log.open('xb') as f:
            result = subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=120)
        need(result.returncode == 0, 'Compiler failure, see ' + str(log))
        commands.append(dict(argv=argv, exit_code=result.returncode, log=io.artifact(log), CreateNoWindow=True))
        return io.artifact(path)

    t_ref = run('template', 'analyze-generated', request, parent_ref, proof_arg)
    t = io.read(t_ref)
    typ, method, field = (ns[k + '_capacity'] for k in ('type', 'method', 'field'))
    # Compiler-local symbols and definition nonces are scoped by the fresh parent seal.
    cursors = dict(runtime_type=typ, method=method, field=field, symbol=typ + method + field,
                   definition=typ, **{'class': typ})
    ledger = io.save(output/'ledger.json', dict(schema=1, parent=parent, next=cursors, classes={}, types={},
        arrays={}, methods={}, fields={}, symbols={}, definitions=[]))
    reserved = run('reservation', 'reserve', t_ref, ledger)
    d = io.read(reserved)['definition']
    need(d['runtime_type_id'] == d['logical_class_id'] == typ and
         d['methods'] == list(range(method, method + len(raw.methods))) and
         d['fields'] == list(range(field, field + len(raw.fields))), 'Changed current reservation')
    layout = inventory['parent_layout']
    need(layout['class_id'] == host and layout['source_sha256'] == refs[host]['digest']['sha256'],
         'Unqualified parent layout')
    slot = io.save(output/'layout.json', dict(class_id=typ, type_id=typ, abi=2,
        source_sha256=cf['digest']['sha256'], layout=N.subclass_layout(typ, raw.fields, layout['candidate'])))
    pool = c['units']['mhn-intrinsic-basic-signature-pool']['assembly']
    canonical = B.check_current_types(io.checked(pool).read_text('utf8'), typ)
    domain = io.save(output/'domain.json', dict(template_key=t['key'], loader='bootstrap', module='java.base',
        lookup_host_sha256=refs[host]['digest']['sha256'], definition_flags=4, source=proof))
    rows, sites, targets = bindings(io, c, classes, types, resolve, t, d, raw, slot,
                                    canonical['canonical_type_ids'], output/'bindings')
    linked = check_selected(io, c, [gen, *targets])
    sparse = [dict(runtime_type_id=i, class_file=refs[i]) for i in sorted(refs)]
    plan = io.save(output/'links.json', dict(schema=1, template_key=t['key'], definition_key=d['key'],
        object_type=resolve('java/lang/Object', 0), original_types=sparse, bindings=rows, domain_contract=domain))
    emitted = run('emission', 'emit', t_ref, reserved, plan)
    e = io.read(emitted)
    need(e['bytecode_type_verified'] and e['assembly_emitted'] and not e['pending_provider_methods'] and
         e['definition'] == d and not e['runtime_admission_complete'] and e['bindings'] == rows and
         len(e['methods']) == len(raw.methods) == len(t['methods']), 'Incomplete Species emission')
    sizes = []
    for i, (m, source, compiled) in enumerate(zip(raw.methods, t['methods'], e['methods'])):
        code = raw.code(m)
        I.verify_body(source['body'], code)
        pcs = [ins['pc'] for ins in I.stream(code['bytes'])]
        need(compiled['original_pcs'] == pcs and len(pcs) == compiled['instruction_count'] and
             compiled['original_code_sha256'] == source['code_sha256'] == sha(code['bytes']) and
             compiled['method_uid'] == d['methods'][i] and sha(compiled['assembly'].encode()) == compiled['assembly_sha256'],
             'Original PC, Code or emitted method changed')
        sizes.append(dict(method=m['name'], method_uid=d['methods'][i], code_bytes=len(code['bytes']),
                          original_pcs=pcs, reference_maps=len(compiled['reference_maps'])))
    code_asm, symbols = G.assembly_envelope(e)
    asm = io.save(output/'code.asm', code_asm)
    inputs = [actual, pe, c['namespace_ref'], c['state']['source_closure'], c['build']['current_link_map'],
              inventory_ref, compiler_ref, capture, q['actual_observation_proof'], q['actual_observation'], cf,
              base['source_classes'], pool, *refs.values(), parent_ref, prov, request, proof, proof_arg,
              t_ref, ledger, reserved, slot, domain, plan, emitted, asm, *e['inputs'],
              *(io.artifact(x.__file__) for x in (N, I, G, B)), io.artifact(__file__)]
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True, actual_parent=actual, actual_PE=pe,
        previous_namespace=c['namespace_ref'], capture=capture, original_inventory=inventory_ref, definition_source=proof,
        template=t_ref, ledger=ledger, reservation=reserved, metadata=slot, links=plan, emission=emitted,
        compiler=compiler_ref, compiler_gate=gate, commands=commands, methods=sizes, assembly=asm, symbols=symbols,
        actual_original_symbols=linked, basic_sites=sites, current_pool=pool, canonical_types=canonical,
        inputs=inputs, runtime_admission_complete=False, actual_graph_installed=False, full_game_ready=False))
