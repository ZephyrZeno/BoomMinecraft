"""Reserve original static Classfile identities using a current compiler.

Current PE, selected owners, native bank capacity, original observations and
compiler source gates are independent prerequisites. No game code runs here.
"""
import importlib.util
import json
from pathlib import Path
import subprocess
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('static_long_prepare_original', 'derived-lambdaform-static-long-source.py')
CAP = load('static_long_prepare_capacity', 'hidden-capacity-bound-batch-source.py')
G = load('static_long_prepare_compiler', 'generated-code-revalidation-source.py')
J = load('static_long_prepare_types', 'derived-lambdaform-reference-long-support-source.py')
MIX = load('static_long_prepare_named_ledger', 'derived-lambdaform-reference-projection-source.py')
require = F.require


def prepare(io, context, output, capture, compiler_receipt,
            parent_prototype, provenance_prototype, *, capacity=8, reference_result=False):
    require(type(reference_result) is bool, 'Explicit result family required')
    if reference_result:
        family = load('static_reference_source', 'derived-lambdaform-static-reference-source.py')
        capacity_api = load('static_reference_capacity', 'lookup-named-class-capacity-source.py')
        result, slot_key, kind = family.OBJECT, 'static_reference_source', 'current_actual_static_reference_intake'
    else:
        family, capacity_api = F, CAP
        result, slot_key, kind = 'J', 'static_long_source', 'current_actual_static_long_intake'
    return _prepare(io, context, output, capture, compiler_receipt, parent_prototype, provenance_prototype,
                    capacity, family, capacity_api, result, slot_key, kind)


def _prepare(io, context, output, capture, compiler_receipt, parent_prototype, provenance_prototype,
             capacity, F, capacity_api, result_descriptor, slot_key, kind):
    binding = capacity_api.admit(io, context)
    require(type(capacity) is int and 1 <= capacity <= 4096 and
            len(context['namespace']['templates']) < binding['template_limit'] and
            len(context['namespace']['all_slots']) + capacity <= binding['slot_limit'],
            'Actual retained native capacity must admit the complete reservation')
    paths = [ROOT/'Cargo.toml', ROOT/'Cargo.lock'] + sorted((ROOT/'src').rglob('*.rs'))
    paths += sorted((ROOT/'native').rglob('*.inc')) + sorted((ROOT/'native').rglob('*.asm'))
    compiler = io.read(compiler_receipt)
    gate = G.require_current_compiler(compiler, [io.artifact(path) for path in paths], io.artifact)
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh isolated preparation directory required')
    output.mkdir(parents=True)
    parent, previous = context['actual_parent_ref'], context['namespace_ref']
    unit = context['units']['mhn-intrinsic-basic-signature-pool']
    canonical = J.check_current_types(io.checked(unit['assembly']).read_text('utf8'),
                                       context['namespace']['type_capacity'])
    # The published owner inventory is authoritative. Some old handoff-only
    # metadata paths are historical and are not used to reconstruct current owners.
    metadata = io.save(output/'metadata.json', dict(verified=True,
        actual_build=parent, derived_namespace=previous,
        source_owner_inventory=context['state']['current_source_owners'],
        units=[{key: unit[key] for key in ('role', 'assembly', 'object') if key in unit}
               for unit in context['units'].values()]))
    view = io.save(output/'metadata-view.json', dict(verified=True, view_only=True,
        Source_only=True, actual_parent=parent, actual_PE=context['current_PE'],
        namespace=previous, metadata_candidate=metadata, current_BSPC_owner=unit))
    reserve, inverse = F.H.project(F.L.reserve,
        [("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(qualify=F.qualify, PROFILE=F.PROFILE,
             NATIVE_TEMPLATE_LIMIT=binding['template_limit'],
             M=types.SimpleNamespace(occupancy=MIX.mixed_occupancy)))
    with F.C.S.base_scope(Path(context['prefix']['base']['batch']),
                          Path(context['prefix']['base']['plan'])):
        sources = F.C.Sources(Path(context['prefix']['base']['batch']),
                              Path(context['prefix']['base']['plan']))
        proof = F.qualify(sources, parent, capture)
        definition = io.save(output/'definition-source.json', proof)
        namespace = reserve(sources, parent, previous, capture, definition, view, capacity=capacity)
        # Retain every earlier Class record, but not the earlier proposal's
        # description of which Classes were new in that batch.
        namespace.pop('batch_groups', None)
        namespace.pop('batch_only', None)
        for slot in namespace['slots']:
            slot[slot_key] = slot.pop('leaf_integer_getter_source')
        namespace['templates'][-1][slot_key] = namespace['templates'][-1].pop('leaf_integer_getter_source')
        scope = ('Original static long entry after the complete current namespace' if result_descriptor == 'J'
                 else 'Original static reference entry after the complete current namespace')
        namespace.update(scope=scope,
            native_capacity_binding=binding, native_capacity_reservation_Source_inverse=inverse,
            named_additions=[], new_named_classes=0, new_named_methods=0, new_named_fields=0)
        require(namespace.get('all_named_additions', []) == context['namespace'].get('all_named_additions', []),
                'Every original named Class identity must remain independent of hidden slots')
        MIX.mixed_occupancy(namespace)
        namespace_ref = io.save(output/'namespace.json', namespace)
        originals, pending = {}, [4591, 4484, 4680, 4925, 4972, 4899, 4941, 4939]
        while pending:
            cid = pending.pop()
            if cid in originals:
                continue
            cls = sources.classes[cid]
            blob, refs = F.A.original_class(context['summary'], cls)
            class_file = io.save(output/'originals'/(str(cid)+'.class'), blob)
            originals[cid] = dict(name=cls['name'], class_file=class_file,
                                  source_origin=cls['origin'], source_inputs=refs)
            if cls['superclass']:
                pending.append(sources.lookup(cls['origin']['loader'], cls['superclass'])['id'])
        helpers = {}
        selection = context['selection']
        for key in ('classdata_member', 'internal_member'):
            member = proof[key]
            uid = member['method']
            labels = ['boom_m'+str(uid), 'boom_m'+str(uid)+'_body']
            require(str(uid) in selection['selected_methods'] and
                    all(label in selection['selected_function_sha256'] for label in labels),
                    'Both original helper entries must be selected in the actual graph')
            helpers[key] = io.save(output/'bindings'/(key+'.json'), dict(
                method_uid=uid, code_sha256=member['code_sha256'],
                normal_entry_provided=True, normal_body_provided=True, original_member=member,
                actual_parent=parent, source_closure=context['state']['source_closure'],
                compiled_original_functions={label: selection['selected_function_sha256'][label] for label in labels}))
        originals_ref = io.save(output/'bindings/original-types.json',
            dict(verified=True, types=originals, helpers=helpers, definition_source=definition))
    request = io.read(capture)
    prototypes = [io.artifact(parent_prototype), io.artifact(provenance_prototype)]
    parent_model = json.loads(io.checked(prototypes[0]).read_bytes())
    parent_model.update(namespace='actual:'+parent['digest']['sha256'], source_seal=parent)
    parent_ref = io.save(output/'intake/parent.json', parent_model)
    provenance = json.loads(io.checked(prototypes[1]).read_bytes())
    provenance.update(parent_epoch=parent_model['source_epoch'], namespace=parent_model['namespace'],
        parent_seal_sha256=parent['digest']['sha256'], class_file_sha256=request['classfile']['digest']['sha256'],
        capture_sha256=capture['digest']['sha256'])
    for key in ('lookup_host', 'generator'):
        io.checked(provenance[key])
    provenance_ref = io.save(output/'intake/provenance.json', provenance)
    input_ref = io.save(output/'intake/input.json', dict(class_file=request['classfile'],
        capture=capture, provenance=provenance_ref))
    template_path = output/'intake/template.json'
    argv = [compiler['tool']['path'], 'analyze', input_ref['path'], parent_ref['path'], str(template_path)]
    with (output/'intake/analyze.log').open('xb') as log:
        result = subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    require(result.returncode == 0, 'Own analyzer failed; inspect intake/analyze.log')
    template_ref = io.artifact(template_path)
    template = io.read(template_ref)
    require(template['input']['class_file'] == request['classfile'] and
            template['methods'][0]['descriptor'].endswith(')' + result_descriptor),
            'Exact original static return descriptor required')
    inputs = [parent, previous, context['current_PE'], compiler_receipt, capture, view,
              metadata, definition, namespace_ref, originals_ref, template_ref, *prototypes]
    inputs += [io.artifact(module.__file__) for module in (F, capacity_api, G, J, MIX)]
    inputs.append(io.artifact(__file__))
    for ref in inputs:
        io.checked(ref)
    return io.save(output/'verification.json', dict(verified=True,
        kind=kind, actual_parent=parent, namespace=namespace_ref,
        capture=capture, definition_source=definition, metadata_view=view,
        original_bindings=originals_ref, template=template_ref,
        compiler=compiler['tool'], compiler_receipt=compiler_receipt, compiler_gate=gate,
        current_canonical_types=canonical, native_capacity_binding=binding,
        analyze_command=argv, analyze_CreateNoWindow=True, analyze_exit_code=0,
        reservation_capacity=capacity, inputs=inputs, source_only=True,
        actual_authority_unchanged=True, game_Native_or_JVM_executed=False, full_game_ready=False))
