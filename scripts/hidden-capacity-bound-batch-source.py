"""Bind expanded hidden-Class preparation to the actual selected ASM kernel.

The legacy APIs keep their 64-template default. This adapter changes only their
explicit count guards in isolated function/module views, records whole-source
inverses, and retains every original Class/Code/identity/slot/policy check.
Nothing here executes guest Java or installs a proposed namespace.
"""
from pathlib import Path
import copy
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('capacity_bound_' + name.replace('-', '_'), ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = load('generated-hidden-batch-source')
RUNTIME = load('generated-hidden-batch-runtime-source')
SPARSE = load('hidden-class-sparse-slot-source')
CAPACITY = load('hidden-class-template-capacity-source')
require = BATCH.require


def clone(function, **globals_):
    result = types.FunctionType(function.__code__, dict(function.__globals__, **globals_), function.__name__, function.__defaults__, function.__closure__)
    result.__kwdefaults__ = function.__kwdefaults__
    return result


def shadow(module, **values):
    result = types.ModuleType(module.__name__ + '_capacity_bound')
    result.__dict__.update(module.__dict__)
    result.__dict__.update(values)
    return result


def admit(io, context):
    """Use the current published capacity proof, not a caller-supplied limit."""
    state = context['state']
    evidence_ref = state['current_native_capacity_PE']
    evidence = io.read(evidence_ref)
    owner = context['units']['hidden-class-definition-kernel']
    require(evidence['verified'] is True and evidence['actual_build'] == context['actual_parent_ref'] and
            evidence['actual_PE'] == context['current_PE'] and evidence['namespace'] == context['namespace_ref'],
            'Capacity must bind the exact current build, PE and actual namespace')
    require(evidence['owner']['object'] == owner['object'] and evidence['owner']['assembly'] == owner['assembly'] and
            context['objects'].count(owner['object']) == 1, 'The capacity kernel must be the unique selected actual owner')
    limit = CAPACITY.validate_limit(evidence['native_template_capacity'])
    require(evidence['native_slot_capacity'] == 4096 and state['native_template_capacity'] == limit and
            evidence['installed_templates'] == len(context['namespace']['templates']) and
            evidence['installed_slots'] == len(context['namespace']['all_slots']), 'Capacity and installed-bank scopes differ')
    material = evidence.get('complete_current_retained_kernel_materialization')
    require(isinstance(material, dict) and material.get('verified') is True and material['role'] == owner['role'] and
            evidence['pending_resolved'] > 0, 'Complete current native kernel materialization and targets required')
    original = CAPACITY.original_kernel()
    projected, inverse = CAPACITY.project_kernel(original, limit)
    require(io.checked(owner['assembly']).read_text('ascii') == projected, 'Whole selected ASM kernel must implement the admitted count bound')
    require(CAPACITY.restore(projected, inverse) == original, 'Complete original ASM source inverse required')
    machine_ref = state['current_native_capacity_machine']
    machine = io.read(machine_ref)
    paired, = machine['units']
    require(machine['verified'] is True and machine['whole_COFF_equal'] is True and paired['object'] == owner['object'] and
            paired['complete_COFF_equal'] is True, 'Selected native kernel requires independent paired COFF evidence')
    import os
    require(not os.path.samefile(io.checked(paired['object']), io.checked(paired['canonical_object'])), 'Independent native COFF files required')
    tests_ref = state['current_native_capacity_tests']
    tests = io.read(tests_ref)
    require(tests['verified'] is True and tests['cases'] == 44, 'Native count-boundary regression evidence required')
    cases = {row['label']: row for row in tests['results']}
    require(set(cases) == {'old64', 'new512'} and limit == 512, 'This adapter requires the tested 512-count native kernel')
    boundary = {row['templates']: row['accepted'] for row in cases['new512']['results'] if 'templates' in row}
    require(all(boundary[n] is True for n in (65, 128, 256, 511, 512)) and boundary[0] is False and boundary[513] is False,
            'Native positive and overflow count boundaries must be explicit')
    refs = [evidence_ref, context['actual_parent_ref'], context['current_PE'], context['namespace_ref'], owner['assembly'], owner['object'],
            paired['canonical_object'], machine_ref, tests_ref, io.artifact(__file__), io.artifact(CAPACITY.__file__)]
    for ref in refs:
        io.checked(ref)
    return dict(verified=True, schema='current_actual_HDCP6_count_capacity_v1', template_limit=limit, slot_limit=4096,
                actual_build=context['actual_parent_ref'], actual_PE=context['current_PE'], namespace=context['namespace_ref'],
                kernel=owner['object'], evidence=evidence_ref, installed_templates=len(context['namespace']['templates']),
                installed_slots=len(context['namespace']['all_slots']), Source_only=True, proposed_bank_installed=False, inputs=refs)


class BoundBatch:
    """Per-admission isolated preparation, reservation, replay and bank views."""
    def __init__(self, io, context):
        self.binding = admit(io, context)
        self.io = io
        self._build_views()

    def _build_views(self):
        self.inverses = {}
        limit = CAPACITY.validate_limit(self.binding['template_limit'])
        require(self.binding['slot_limit'] == 4096, 'The native slot bound is independent and unchanged')
        F = BATCH.F
        H = F.H
        leaf, proof = H.project(F.L.reserve,
            [("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
            dict(F._reserve.__globals__, NATIVE_TEMPLATE_LIMIT=limit))
        self.inverses['reservation'] = proof
        existing_reserve = clone(F.reserve, _reserve=leaf)

        def reserve(*args, **kwargs):
            result = existing_reserve(*args, **kwargs)
            result['native_capacity_binding'] = copy.deepcopy(self.binding)
            result['native_capacity_reservation_Source_inverse'] = copy.deepcopy(proof)
            return result

        self.F = shadow(F, reserve=reserve)
        dimensions, proof_dimensions = H.project(BATCH.M.planned_dimensions,
            [("before['templates']<64", "before['templates']<NATIVE_TEMPLATE_LIMIT")], dict(NATIVE_TEMPLATE_LIMIT=limit))
        self.inverses['dimensions'] = proof_dimensions
        core = clone(BATCH.M._prepare, F=self.F, planned_dimensions=dimensions)
        self.preparer = shadow(BATCH.M, _prepare=core)
        self.preparer.prepare = clone(BATCH.M.prepare, _prepare=core)
        combined, proof_combine = H.project(BATCH.combine,
            [("len(previous['templates'])+len(local_namespaces)<=64", "len(previous['templates'])+len(local_namespaces)<=NATIVE_TEMPLATE_LIMIT")],
            dict(NATIVE_TEMPLATE_LIMIT=limit))
        self.inverses['combine'] = proof_combine

        def combine(previous, local_namespaces):
            require(all(local['old_namespace'] == self.binding['namespace'] for local in local_namespaces),
                    'Independent reservations must belong to the admitted actual base')
            result, groups = combined(previous, local_namespaces)
            result['native_capacity_binding'] = copy.deepcopy(self.binding)
            for group in groups:
                group['native_capacity_binding'] = copy.deepcopy(self.binding)
            return result, groups

        prepare, proof_prepare = H.project(BATCH.prepare,
            [("len(old['templates'])+len(unique)<=64", "len(old['templates'])+len(unique)<=NATIVE_TEMPLATE_LIMIT")],
            dict(NATIVE_TEMPLATE_LIMIT=limit, M=self.preparer, combine=combine))
        self.inverses['prepare'] = proof_prepare
        self.batch = shadow(BATCH, F=self.F, M=self.preparer, combine=combine, prepare=prepare)
        validate = clone(RUNTIME.validate, F=self.F, B=self.batch)
        original_load = RUNTIME._project.__globals__['load']

        def runtime_load(name):
            return self.F if name == 'derived-lambdaform-reference-typed-source' else original_load(name)

        project = clone(RUNTIME._project, load=runtime_load, validate_batch=validate)
        self.runtime = shadow(RUNTIME, F=self.F, B=self.batch, validate=validate, _project=project)
        self.runtime.project_units = clone(RUNTIME.project_units, F=self.F, B=self.batch, _project=project)
        names = SPARSE.B.B.NAMES
        template_names, proof_names = H.project(names.template_names,
            [("1<=len(classfiles)<=64", "1<=len(classfiles)<=NATIVE_TEMPLATE_LIMIT")], dict(NATIVE_TEMPLATE_LIMIT=limit))
        self.inverses['template_names'] = proof_names
        names_view = shadow(names, template_names=template_names)
        policy_view = shadow(SPARSE.B.B, NAMES=names_view)
        policy_view.validate_templates = clone(SPARSE.B.B.validate_templates, NAMES=names_view)
        captured_view = shadow(SPARSE.B, B=policy_view)
        captured_view.validate_templates_v5 = clone(SPARSE.B.validate_templates_v5, B=policy_view)
        captured_view.data_assembly_v5 = clone(SPARSE.B.data_assembly_v5, B=policy_view, validate_templates_v5=captured_view.validate_templates_v5)
        self.renderer = shadow(SPARSE, B=captured_view)
        self.renderer.data_assembly_v6 = clone(SPARSE.data_assembly_v6, B=captured_view)

    def prepare(self, io, context, frontier_refs, output, parent_prototype, provenance_prototype, *, capacity=8):
        require(admit(io, context) == self.binding, 'Prepared capacity admission must remain exact and current')
        result_ref = self.batch.prepare(io, context, frontier_refs, output, parent_prototype, provenance_prototype, capacity=capacity)
        result = io.read(result_ref)
        result['native_capacity_binding'] = copy.deepcopy(self.binding)
        result['capacity_Source_inverses'] = copy.deepcopy(self.inverses)
        result['inputs'] += [io.artifact(__file__), *self.binding['inputs']]
        return io.save(Path(output) / 'capacity-bound-verification.json', result)

    def project_units(self, sources, summary, prefix, old, namespace, current_units, *, progress=None):
        require(namespace.get('native_capacity_binding') == self.binding, 'Runtime replay requires the same actual capacity admission')
        plans, model = self.runtime.project_units(sources, summary, prefix, old, namespace, current_units, progress=progress)
        model['native_capacity_binding'] = copy.deepcopy(self.binding)
        model['capacity_Source_inverses'] = copy.deepcopy(self.inverses)
        model['Source_APIs'] += [self.io.artifact(__file__), *self.binding['inputs']]
        return plans, model

    def data_assembly_v6(self, model, slots, classfiles, global_capacity, slot_type_ids, **kwargs):
        require(1 <= len(classfiles) <= self.binding['template_limit'], 'Data bank exceeds the exact admitted native capacity')
        result, proof = self.renderer.data_assembly_v6(model, slots, classfiles, global_capacity, slot_type_ids, **kwargs)
        proof['native_capacity_binding'] = copy.deepcopy(self.binding)
        proof['template_count_Source_inverse'] = copy.deepcopy(self.inverses['template_names'])
        return result, proof
