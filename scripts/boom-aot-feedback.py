"""Recover the original callback and its Code dependencies after a verified assembly run."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import shutil
import struct
import zipfile


spec = spec_from_file_location('feedback_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
LAMBDA = B._load('original-entry-lambda-batch')
SOURCE = B._load('normal-lambda-source')
PATCH = B._load('original-selection-patch')
AUTO = B._load('original-entry-auto-batch')
DISPATCH = B._load('original-dispatch-imports')
STACK = B._load('java-stack-budget-source')
require, read, write, checked, artifact = B.require, B.read, B.write, B.checked, B.artifact


class Sources(SOURCE.Sources):
    """Read the original Class catalog even after moving the project cache."""
    def __init__(self, inventory):
        self.summary = read(inventory['batch'])
        for key in ('dispatch', 'string_concat'):
            contract = self.summary[key]
            contract['index'] = B.local(contract['index'], B.PAIR.ROOT)
            for unit in contract['units']:
                unit['assembly'] = B.local(unit['assembly'], B.PAIR.ROOT)
        with checked(inventory['catalog']).open('rb') as stream:
            self.classes = [json.loads(line) for line in stream]
        require(all(cls['id'] == i for i, cls in enumerate(self.classes)), 'Wrong original Class order')
        self.names = {(c['origin']['loader'], c['name']): c for c in self.classes}
        with zipfile.ZipFile(checked(B.local(self.summary['runtime_metadata']['index'], B.PAIR.ROOT))) as archive:
            self.types = {r['id']: r for line in archive.open('types.jsonl') if (r := json.loads(line))}
        self.type_names = {(r['defining_loader'], r['name']): r for r in self.types.values()}
        self.files = B.PROVIDER.RawClasses(self.summary)
        self.archive_records = {key: B.local(ref, B.PAIR.ROOT)
                                for key, ref in self.summary['frames']['original_input_files'].items()}
        self.archive_paths = {key: Path(ref['path']) for key, ref in self.archive_records.items()}
        literals = self.summary['class_literals']
        literals['index'] = B.local(literals['index'], B.PAIR.ROOT)
        self.catalog = dict(self.files.system.catalog)
        self.catalog['module_snapshot'] = B.local(self.catalog['module_snapshot'], B.PAIR.ROOT)
        self.packages = self.catalog['packages']
        self.parsed = {}

    def raw(self, cls):
        cid = cls['id']
        require(self.classes[cid] == cls, 'Mismatched original Class')
        if cid not in self.parsed:
            raw = SOURCE.I.Source(self.files.read(cls))
            require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids']),
                    'Different original declaration')
            self.parsed[cid] = raw
        return self.parsed[cid]

    def close(self):
        self.files.close()


def diagnostic_owners(build):
    original = B.BANKS.linked_banks(build['parent'], read(build['parent_PE']), read=read)
    roles = {role: {'object': obj, 'role': role} for path, role in original.items()
             for obj in build['objects'] if obj['path'] == path}
    for unit in read(build['guard_plan'])['protected_units']:
        if unit['role'] in original.values():
            require(original.get(unit['previous']['path']) == unit['role'] and unit['role'] not in roles
                    and build['objects'].count(unit['object']) == 1, 'Ambiguous diagnostic replacement')
            roles[unit['role']] = unit
    require(set(roles) == set(original.values()), 'Missing post-link diagnostics')
    return roles


def replay_factory(output, build, translation, inventory, sources, request, stop, evidence, owners):
    """Run the locked compiler on the verified implementation and all newly required receivers."""
    inputs = read(translation['batches'][0])['inputs']
    tool, ml, lock, jdk, ir = inputs
    compiler = read(read(build['parent'])['current_compiler'])
    require(compiler['verified'] and compiler['original_replay_tool'] == tool
            and read(build['runtime_adaptation'])['assembler'] == ml
            and read(ir)['identity'] == inventory['ir_identity'], 'Unexpected feedback toolchain')
    local_lock, local_jdk = B.replay_manifests(lock, jdk, B.PAIR.ROOT, output)
    result = LAMBDA.compile_batch(stop, request, **evidence, compiler=checked(tool),
                lock=checked(local_lock), jdk=checked(local_jdk), ir=checked(ir).parent, work=output / 'compiler',
                classes=sources.classes, read_class=sources.files.read, workers=1)
    replay, report = result['candidate'], read(artifact(result['report']))
    require(report['input_fingerprint'] == inventory['input_fingerprint']
            and report['ir_identity'] == inventory['ir_identity'], 'Replay from another input epoch')
    pairs = None
    if replay['original_methods']:
        machine = B.ASM.assemble_prefetch(replay, [report], checked=checked, assembler=ml,
                                        work=output / 'objects', known=set(), diagnostics=set(),
                                        artifact=artifact, read_coff=B.OWNER.normalized_coff)
        units = machine['paired_candidates']['units']
        wanted = {name for unit in units for key in ('exports', 'imports') for name in unit[key]}
        banks = {unit['object']['path']: role for role, unit in owners.items()}
        known, diagnostics = B.active_providers(build, banks, wanted)
        pairs = dict(B.ASM.classify(units, known, diagnostics), units=units)
    for ref in inputs + [local_lock, local_jdk]:
        checked(ref)
    return dict(requests=len(request['compiler_requests']), replay=replay, paired=pairs, inputs=inputs,
                manifests=[local_lock, local_jdk], artifacts=[artifact(path) for path in result['files']],
                **B.FLAGS)


def pair_adapter(folder, role, text, exports, imports, assembler):
    data = text.encode('ascii')
    digest = sha256(data).hexdigest()
    path = folder / role
    pair = B.PAIR.build(checked(assembler), path, data, expected_sha256=digest,
                        reserve_bytes=1 << 30, object_budget=max(8 << 20, 2 * len(data)))
    (path / 'unit.asm').write_bytes(data)
    obj = artifact(path / 'actual.obj')
    names, references = B.COFF.link_symbols(checked(obj))
    require(names == set(exports) and references == set(imports) and pair['assembler_sha256']
            == assembler['digest']['sha256'], 'Different dispatch COFF symbols or assembler')
    return dict(role=role, object=obj, canonical_object=artifact(path / 'canonical.obj'),
                assembly=artifact(path / 'unit.asm'), projected_sha256=digest, pair=write(path / 'pair.json', pair),
                complete_COFF_equal=True, exports=sorted(names), imports=sorted(references))


def dependencies(methods, additions, known, diagnostics):
    """A diagnostic to be replaced cannot stand in for a missing receiver implementation."""
    provided, needed = set(), set()
    for unit in methods + additions:
        names = set(unit['exports'])
        require(unit['complete_COFF_equal'] and len(names) == len(unit['exports'])
                and names.isdisjoint(provided | known), 'Conflicting assembly definitions')
        provided.update(names)
        needed.update(unit['imports'])
    pending = needed - provided - known
    return dict(absent_imports=sorted(pending - diagnostics), diagnostic_imports=sorted(pending & diagnostics),
                retire=sorted(provided & diagnostics), all_imports_resolved=not pending)


def project_dispatch(output, build, sources, selection, request, work, owners):
    machine = work['paired']
    if not machine or work['replay']['failed_methods'] or not request['required_sites']:
        return None
    if request.get('deferred_interfaces') or request.get('unindexed_dispatch'):
        return None
    origin = dict(actual_build=request['actual_build'], actual_PE=request['actual_PE'],
                  linked=False, executed=False)
    require(read(origin['actual_build']) == build and read(origin['actual_PE'])['actual_build'] == origin['actual_build']
            and work['replay']['verified'] and machine['complete_COFF_equal'],
            'Inconsistent original assembly request')
    calls = DISPATCH.project(sources.summary['dispatch'], selection, request, dict(work['replay'], **origin),
                             dict(machine, verified=True, **origin), checked=checked)
    require(calls['exports'] == request['required_sites'], 'Not all original sites were projected')
    # Object dispatch involving generated subtypes needs a separate extension.
    if any(t['array_target'] is not None and t['id'] not in calls['retained_tables']
           for t in calls['tables'].values()):
        return None
    namespace = read(build['parent'])['namespace']
    registry = read(namespace) if any(t['interface'] for t in calls['tables'].values()) else None
    prefix = read(registry['base_prefix']) if registry else None
    tables = DISPATCH.project_tables(sources, selection, calls, prefix, registry, checked=checked)
    require(tables['new_tables'] == request['required_tables'], 'Incomplete receiver tables')
    ml = work['inputs'][1]
    units = [pair_adapter(output, 'calls', calls['assembly'], calls['exports'], calls['imports'], ml),
             pair_adapter(output, 'constraints', calls['constraints'], calls['data_exports'], calls['data_imports'], ml)]
    if tables['new_tables']:
        units.append(pair_adapter(output, 'tables', tables['assembly'], tables['exports'], tables['imports'], ml))
    wanted = {name for unit in units + machine['units'] for key in ('exports', 'imports') for name in unit[key]}
    banks = {unit['object']['path']: role for role, unit in owners.items()}
    known, diagnostics = B.active_providers(build, banks, wanted)
    closure = dependencies(machine['units'], units, known, diagnostics)
    require(closure['retire'] == machine['diagnostic_replacements_required'],
            'Unexpected dispatch diagnostic ownership')
    return dict(verified=True, namespace=namespace, sites=calls, tables=tables, units=units,
                closure=closure, receiver_pruning=False, **B.FLAGS)


def match_implementation(member, work):
    """Require the exact original Code, independent of a coincidentally equal descriptor."""
    uid = member['method']
    rows = [row for row in work['replay']['original_methods'] if row['UID'] == uid]
    units = [unit for unit in work['paired']['units'] if unit['UID'] == uid]
    name = f'boom_m{uid}'
    require(len(rows) == len(units) == 1 and units[0]['complete_COFF_equal']
            and sorted(units[0]['exports']) == [name, name + '_body']
            and all(rows[0][key] == member[original] for key, original in (
                ('name', 'name'), ('descriptor', 'descriptor'), ('Class', 'class_id'),
                ('Class_SHA256', 'class_sha256'), ('Code_SHA256', 'code_sha256'))),
            'Different original callback implementation')
    return name


def guarded_methods(output, work, assembler):
    result = []
    for unit in work['paired']['units']:
        source = checked(unit['assembly']).read_bytes()
        guarded, policy = STACK.project(source, 1)
        obj = pair_adapter(output, f"guarded-{unit['UID']}", guarded.decode('ascii'), unit['exports'],
                           [*unit['imports'], STACK.HELPER.decode('ascii')], assembler)
        result.append(dict(obj, UID=unit['UID'], raw=unit['object'], guards=policy))
    return result


def trace_symbols(before, after, record):
    old_names, old_refs = before
    names, refs = after
    extra = {f"boom_trace_method{method['id']}" for method in record['methods']}
    receiver = f"boom_t{record['type_id']}"
    require(extra.isdisjoint(old_names) and names == old_names | extra
            and receiver not in old_refs and refs == old_refs | {receiver}, 'Unexpected trace directory change')
    return dict(exports=sorted(extra), imports=[receiver], complete_COFF_equal=True)


def trace_append(output, build, inventory, runtime, record, ml):
    """Pair the trace replacement and retain its exact recipe instead of a second large source."""
    layout = B._load('boom-aot-runtime')
    frames = B._load('normal-lambda-runtime-append-source')
    parent = read(build['parent'])
    require(build['parent'] == inventory['image'] and build['parent_PE'] == inventory['pe'],
            'Wrong trace owner epoch')
    unit, source = layout.find_owners(inventory, parent)[layout.TRACES]
    require(unit['assembly'] == runtime['frames']['trace'] and build['objects'].count(unit['object']) == 1
            and unit['assembly']['digest']['sha256'] == unit['projected_sha256'], 'Different physical trace owner')
    delta = frames.append_frames(unit, [record])
    data = delta.pop('text').encode('ascii')
    require(delta['exact_complete_source_inverse'] and delta['detail']['appended_rows'] == record['methods'],
            'Trace append is not reversible')
    digest = sha256(data).hexdigest()
    path = output / 'frames'
    pair = B.PAIR.build(checked(ml), path, data, expected_sha256=digest, reserve_bytes=1 << 30,
                        object_budget=unit['object']['digest']['size'] + (8 << 20))
    require(pair['assembler_sha256'] == ml['digest']['sha256'], 'Unexpected frame assembler')
    obj = artifact(path / 'actual.obj')
    changes = trace_symbols(B.COFF.link_symbols(checked(unit['object'])), B.COFF.link_symbols(checked(obj)), record)
    return dict(delta, projected_sha256=digest, owner=source, assembled=True, object=obj,
                canonical_object=artifact(path / 'canonical.obj'), pair=write(path / 'pair.json', pair),
                symbol_delta=changes, complete_COFF_equal=True)


def consumer_factory(output, build, inventory, runtime, sources, selection, stop, work, dispatch, owners):
    """Prepare a receiver and its Context32 code without publishing a new type or method ID."""
    if not dispatch or not dispatch['closure']['all_imports_resolved'] or len(stop['factories']) != 1:
        return None
    factory, = stop['factories']
    plan = factory['contract']
    if (not factory['observed'] or plan['rule'] != SOURCE.RULE or plan['captures']
            or plan['interface']['name'] != 'java/util/function/Consumer'
            or plan['source_instruction']['name'] != '<clinit>'):
        return None
    consumers = B._load('original-static-lambda-consumers')
    mixed = consumers.M
    if not consumers._static(plan):
        return None
    target = plan['implementation_member']
    if target['method'] not in {u['UID'] for u in work['paired']['units']}:
        return None
    name = match_implementation(target, work)
    require(mixed.verify_contract(sources, plan) and plan['binding_label'] == factory['diagnostic']['canonical_symbol'],
            'Wrong factory binding')
    host = plan['host']['class_id']
    caller = mixed.C.source_member(sources, sources.classes[host], '<clinit>', '()V')
    origin = plan['source_instruction']
    require(caller['method'] == origin['method'] == stop['site']['UID'] and origin['pc'] == stop['site']['PC']
            and caller['code_sha256'] == origin['code_sha256'], 'Different source initializer')
    caller_proof = mixed.selected_initializer(caller, selection)
    namespace = read(dispatch['namespace'])
    prefix = read(namespace['base_prefix'])
    require(mixed.ledger(prefix, namespace)['complete_type_method_field_occupancy'], 'Unverified namespace')
    cid, uid, fid = (namespace[k + '_capacity'] for k in ('type', 'method', 'field'))
    index = sources.summary['class_literals']['index']
    with zipfile.ZipFile(checked(index)) as archive:
        mirror, = [row for line in archive.open('types.jsonl') if (row := json.loads(line))['type_id'] == host]
    path = output / f'consumer-{cid}.class'
    record, blob = mixed.record(sources, plan, type_id=cid, method_id=uid, field_id=fid,
                                class_file=path, host_mirror=mirror)
    with path.open('xb') as stream:
        stream.write(blob)
    semantics = mixed.record_semantics(record, checked(record['class_file']).read_bytes())
    methods = record['methods']
    require(semantics['verified'] and semantics['independent_generated_Class_semantics']
            and semantics['invocation_opcode'] == 184 and len(methods) == 3
            and [m['name'] for m in methods] == ['<init>', '$capture', plan['sam_name']]
            and all(m['id'] == uid + i and m['class_id'] == cid for i, m in enumerate(methods)),
            'Incomplete generated callback')
    constructor = mixed.selected_member(record['object_constructor'], selection)
    bank = f'boom_aot_failure_roots_{cid}'
    with sources.archive_scope():
        rendered = mixed.STATIC.render([record], sources, bank)
    proof, = rendered['backend_proofs']
    require(rendered['all_backend_procedures_unchanged'] and rendered['new_persistent_root_cells'] == 1
            and proof['target_original_normal_entry'] == name and proof['invocation_opcode'] == 184
            and proof['actual_SAM_Code_sha256'] == methods[-1]['code_sha256'], 'Unconfirmed SAM target')
    code = rendered.pop('code')
    roots = rendered.pop('failure_storage')
    guarded, policy = STACK.project(code.encode('ascii'), len(methods))
    text = guarded.decode('ascii')
    exports = [plan['binding_label'], f'boom_t{cid}', f'boom_class{cid}', f'boom_layout{cid}']
    exports.extend(f"boom_m{m['id']}{suffix}" for m in methods for suffix in ('', '_body'))
    imports = re.findall(r'^EXTERN (boom_\w+):', text, re.M)
    ml = work['inputs'][1]
    units = [pair_adapter(output, 'factory', text, exports, imports, ml),
             pair_adapter(output, 'failure-roots', roots, [bank, f'boom_lambda_failure_root{cid}'], [], ml)]
    interface = sources.classes[plan['interface']['class_id']]
    sam = mixed.C.source_member(sources, interface, plan['sam_name'], plan['sam_descriptor'])
    extensions = {}
    for key, table in selection['selected_dispatch_tables'].items():
        if table['resolved_method'] == sam['method']:
            rows, refs = DISPATCH.DISPATCH.R.EXPANDED.interface_extension(
                sources, table, selection['selected_dispatch_sites'], [record],
                selected_methods=selection['selected_methods'])
            require(rows == [dict(receiver=cid, target=methods[-1]['id'], error=0)], 'Wrong SAM receiver')
            extensions[key] = dict(rows=rows, inputs=refs)
    originals = guarded_methods(output, work, ml)
    trace = trace_append(output, build, inventory, runtime, record, ml)
    additions = dispatch['units'] + units + [trace['symbol_delta']]
    wanted = {s for u in additions + originals for k in ('imports', 'exports') for s in u[k]}
    banks = {unit['object']['path']: role for role, unit in owners.items()}
    known, diagnostics = B.active_providers(build, banks, wanted)
    closure = dependencies(originals, additions, known, diagnostics)
    require(set(closure['retire']) == set(dispatch['closure']['retire']) | {plan['binding_label']},
            'Unconfirmed callback diagnostic replacement')
    return dict(verified=True, namespace=dispatch['namespace'], mirror_index=index, record=record,
                semantics=semantics, caller=caller_proof, object_constructor=constructor, renderer=rendered,
                guards=policy, units=units, guarded_methods=originals, receiver_extensions=extensions,
                trace=trace, closure=closure,
                namespace_installed=False, **B.FLAGS)


def register_demand(output, receipt, result):
    """Use identical directory and constant-pool checks for direct and accumulated batches."""
    proposal = result['expansion']['proposal']
    stage = B._load('boom-aot-demand-roots').prepare(output / 'roots', receipt, proposal)
    result = dict(result, demand_roots=stage)
    for name in ('types', 'receivers', 'members', 'allocation', 'stackwalk', 'runtime'):
        if not stage or 'path' not in stage:
            return result
        argument = dict(result, observation=receipt) if name in ('members', 'runtime') else stage
        stage = B._load('boom-aot-demand-' + name).prepare(output / name, argument)
        result['demand_' + name] = stage
    if stage and 'path' in stage:
        pools = B._load('boom-aot-demand-constants')
        result['demand_constants'] = pools.prepare(output / 'constants', result['demand_stackwalk'], runtime_ref=stage)
    return result


def register_cumulative(output, receipt, result):
    cumulative = B._load('boom-aot-cumulative')
    folder = output / 'cumulative'
    methods = result['status'] == 'method_dependencies_paired'
    if methods:
        batch = write(output / 'class-methods.json', dict(result, observation=receipt))
        result = dict(result, method_batch=batch)
        ref = cumulative.prepare(folder, receipt, batch, methods=True)
    else:
        ref = cumulative.prepare(folder, receipt, result['factory_symbols'])
    if 'path' not in ref:
        return dict(result, cumulative=ref)
    case = read(ref)
    cumulative.verify(case)
    batch = register_demand(folder, case['observation'], case)
    return dict(result, cumulative=write(folder / 'feedback.json', batch))


def analyze(receipt, output):
    """Release the replay catalog before deriving the physical runtime from the verified increment."""
    result = analyze_methods(receipt, output)
    if result['status'] == 'ordinary_methods_paired':
        batch = read(result['combined'])
        registered = register(output, batch['observation'], batch)
        return dict(result, registered=write(output / 'registered.json', registered))
    return register(output, receipt, result)


def register(output, receipt, result):
    if result['status'] == 'method_dependencies_paired':
        expansion = result.get('expansion') or {}
        proposal = expansion.get('proposal')
        if 'path' in (expansion.get('ordinary_symbols') or {}):
            require(not proposal, 'Ambiguous ordinary and callback registrations')
            targets = B._load('boom-aot-ordinary-runtime')
            stage = targets.prepare(output / 'targets', dict(result, observation=receipt))
            result = dict(result, ordinary_targets=stage)
            if 'path' in stage:
                directories = B._load('boom-aot-ordinary-directories')
                result['ordinary_directories'] = directories.prepare(output / 'directories',
                                                                      dict(result, observation=receipt))
            return result
        if not proposal or 'path' not in proposal:
            if (expansion.get('nested_factories')
                    or expansion.get('classes') and B._load('boom-aot-cumulative').class_batch(expansion)):
                return register_cumulative(output, receipt, result)
            return result
        return register_demand(output, receipt, result)
    if result['status'] in ('factory_symbols_paired', 'factory_dependencies_paired'):
        return register_cumulative(output, receipt, result)
    if result['status'] != 'symbols_verified':
        return result
    # Leave the same reserve as streamed assembly, plus space for the restored runtime sources.
    if shutil.disk_usage(output).free < 3 << 30:
        return dict(result, metadata_deferred='disk_space')
    metadata = B._load('boom-aot-metadata')
    registration = metadata.R.prepare(output / 'registration', receipt, result['increment'],
                                      result['factory'], result['methods'], result['dispatch'])
    machine = metadata.assemble(output / 'metadata', registration)
    members = metadata.bind_members(output / 'members', machine)
    storage = metadata.bind_storage(output / 'storage', members)
    extension = metadata.bind_extension(output / 'extension', storage)
    checks = metadata.verify(machine, members=members, storage=storage, extension=extension)
    return dict(result, status='metadata_verified', registration=registration, metadata=machine, members=members,
                storage=storage, extension=extension, metadata_checks=write(output / 'metadata-checks.json', checks))


def ordinary_source(build):
    """Recover the current physical diagnostic bank instead of reading the old factory stop."""
    audit = read(build['callback_audit'])
    record = read(read(audit['metadata'])['source'])
    change = read(record['increment'])['retirement']
    require(build['objects'].count(change['object']) == 1 and change['previous'] not in build['objects']
            and record['namespace'] == audit['namespace'] and change['complete_COFF_equal'],
            'Wrong linked callback diagnostic bank')
    before = checked(change['original_assembly']).read_bytes().decode('ascii')
    edits = change['changes']
    symbols = [r['symbol'] for r in edits['retired']]
    factories = {r['symbol'] for r in edits['retired'] if r['ordinary_factory']}
    after, replay = B.BANKS.ORDINARY.retire(before, sorted(symbols), factories=factories, allowed_missing=set())
    require(replay == edits and sha256(after.encode('ascii')).hexdigest() == change['projected_sha256']
            and B.BANKS.ORDINARY.restore(after, edits) == before, 'Different callback diagnostic replay')
    return change, after, symbols, audit['namespace']


def ordinary_stop(fields, text):
    """Read the unique six-word diagnostic and check its exact public assembly entry."""
    marker = f"boom_diagnostic_row{fields['main']} DWORD "
    if marker not in text:
        return None
    AUTO._invocation_site(fields['main'], text)
    entry = AUTO.ENTRY.DIAG.ROW.match(text, text.index(marker))
    words = [int(k) for k in entry[2].split(',')]
    if words[1] == 1 and words[4:] == [0, 0]:
        expected = (f"PUBLIC boom_m{words[3]}\nboom_m{words[3]} PROC\n lea rdx,boom_diagnostic_row{words[0]}\n"
                    f" lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m{words[3]} ENDP\n")
        require(text.count(expected) == 1, 'Different original method stop')
    return words


def callback_owners(build, change):
    previous = read(build['previous_build'])
    owners = diagnostic_owners(previous)
    role = B.BANKS.ORDINARY_BANK
    require(change['role'] == role and change['previous'] == owners[role]['object'],
            'Wrong linked method bank')
    owners[role] = change
    return owners, read(previous['runtime_adaptation'])


def callback_observation(build, fields, output):
    change, after, symbols, namespace = ordinary_source(build)
    words = ordinary_stop(fields, after)
    status = dict(status='callback_observed')
    if words and words[1] == 1 and words[4:] == [0, 0] and not fields['distinct']:
        demand = B._load('boom-aot-method-demand')
        status = demand.compile_methods(output, build, words, Sources, *callback_owners(build, change))
    return dict(status, diagnostic=fields, words=words, bank=change['object'],
                retired=symbols, namespace=namespace, **B.FLAGS)


def analyze_methods(receipt, output):
    observation = read(receipt)
    build = read(observation['actual_build'])
    execution = read(observation['execution'])
    pe = read(observation['actual_PE'])
    require(execution['verified'] and execution['Native_executed'] and execution['natural_termination']
            and execution['actual_build'] == observation['actual_build'] == pe['actual_build']
            and execution['actual_PE'] == observation['actual_PE'] and build['EXE'] == execution['EXE'] == pe['EXE']
            and pe['complete_named_relocation_closure'] and execution['entry_progress']['main_called']
            and not execution['timed_out'] and not execution['entry_progress_error']
            and execution['process_exit'] == observation['process_exit'] == 86, 'Unverified original stop')
    report, = [ref for ref in execution['reports'] if Path(ref['path']).name == 'vm-entry-status.bin']
    data = checked(report).read_bytes()
    fields = LAMBDA.D.ROUTE.rows(data)
    progress = execution['entry_progress']
    require(progress['Main_stages'] == observation['Main_stages']
            and progress['process_context'] == fields['context'] == progress['main_context']
            and struct.unpack_from('<I', data, 80)[0] == execution['process_exit'],
            'Different Main and process evidence')
    classes = B._load('class-failure-report')
    failures, = [ref for ref in execution['reports'] if Path(ref['path']).name == classes.FILE]
    require(classes.decode(checked(failures).read_bytes(), read(pe['classes'])) == observation['class_failures'],
            'Observed class failures differ from the original report')
    if 'record_audit' in build:
        return B._load('boom-aot-record-image').observation(build, fields, output, receipt)
    if 'ordinary_audit' in build:
        return B._load('boom-aot-ordinary-image').observation(build, fields, output, receipt)
    if 'demand_audit' in build:
        return B._load('boom-aot-demand-image').observation(build, fields, output, receipt)
    if 'callback_audit' in build:
        return callback_observation(build, fields, output)
    owners = diagnostic_owners(build)
    unit = owners[B.BANKS.ORDINARY_BANK]
    if 'assembly' not in unit:
        parent = read(build['parent'])
        unit, = [u for u in parent['changed_units'] if u['object'] == unit['object']]
    require(unit['assembly']['digest']['sha256'] == unit['projected_sha256'], 'Wrong diagnostic source')
    text = checked(unit['assembly']).read_text('ascii')
    words = AUTO._invocation_site(fields['main'], text)
    if not words or words[-1] != 186 or fields['distinct']:
        return dict(status='unhandled_stop', diagnostic=fields, words=words, **B.FLAGS)
    runtime, translation = read(build['runtime_adaptation']), read(build['translation'])
    inventory = read(translation['inventory'])
    selection = PATCH.restore(read(runtime['selection']), read=read)
    sources = Sources(inventory)
    try:
        evidence = dict(report=data, observation=observation, receipt=receipt,
                        owner=unit, assembly=text, sources=sources, selection=selection)
        stop = LAMBDA.resolve(**evidence)
        request = LAMBDA.prepare(sources, selection, stop)
        output.mkdir()
        result = dict(status='factory_only', stop=write(output / 'stop.json', stop),
                      request=write(output / 'request.json', request), **B.FLAGS)
        if not request.get('factory_only'):
            work = replay_factory(output, build, translation, inventory, sources, request, stop, evidence, owners)
            result.update(status='replayed', methods=write(output / 'methods.json', work),
                          requested=work['requests'], emitted=len(work['replay']['original_methods']),
                          paired=len(work['paired']['units']) if work['paired'] else 0,
                          required_sites=request['required_sites'], required_tables=request['required_tables'])
            dispatch = project_dispatch(output, build, sources, selection, request, work, owners)
            if dispatch:
                result.update(status='dispatch_paired', dispatch=write(output / 'dispatch.json', dispatch),
                              closure=dispatch['closure'], calls=dispatch['sites']['calls'],
                              receiver_rows=dispatch['tables']['original_rows'])
                factory = consumer_factory(output, build, inventory, runtime, sources, selection,
                                           stop, work, dispatch, owners)
                if factory:
                    result.update(status='factory_paired', factory=write(output / 'factory.json', factory),
                                  factory_closure=factory['closure'], generated_methods=len(factory['record']['methods']))
                    if factory['closure']['all_imports_resolved']:
                        increment = B._load('boom-aot-increment')
                        proposal = increment.prepare(output, build, stop, work, dispatch, factory)
                        result.update(status='symbols_verified', increment=write(output / 'increment.json', proposal))
        return result
    finally:
        sources.close()
