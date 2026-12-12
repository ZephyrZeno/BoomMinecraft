"""Project original static-long metadata after all retained named/hidden Classes.

The retained producer still reconstructs complete prior and candidate tables.
Only its exact Class name/family seam changes; original declarations, Code,
frames, field layout, namespace continuity and named-Class checks remain.
"""
import importlib.util
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('static_long_runtime_original', 'derived-lambdaform-static-long-source.py')
MIX = load('static_long_runtime_mixed_ledger', 'derived-lambdaform-reference-projection-source.py')
BASE = load('static_long_runtime_retained', 'derived-hidden-after-named-runtime-source.py')
SOURCE = types.ModuleType('static_long_runtime_source_view')
SOURCE.__dict__.update(F.__dict__)
SOURCE.mixed_occupancy = MIX.mixed_occupancy
SLOT_ADAPTERS = {}


def source_load(name):
    if name == 'derived-lambdaform-reference-projection-source':
        return SOURCE
    module = BASE.load(name)
    if name == 'derived-class-runtime-source':
        original_pair = module._method_pair

        def method_pair(methods, injected=False, generic=False, virtual=False,
                        static_init=False, static_key=False):
            if methods and methods[0]['descriptor'].endswith(')J'):
                F.require(static_key and not any((injected, generic, virtual, static_init)) and
                          len(methods) == 2 and methods[0]['name'] == 'invokeStatic' and
                          methods[0]['access'] == 8 and
                          (methods[1]['name'], methods[1]['descriptor'], methods[1]['access']) ==
                          ('<clinit>', '()V', 8), 'Original static long entry and initializer pair required')
                F.entry_parameters(methods[0]['descriptor'])
                return
            return original_pair(methods, injected, generic, virtual, static_init, static_key)

        shape, inverse = F.H.project(module._slot_shape,
            [("slot.get('definition_profile')=='lambdaform-dmh-static-key')",
              "slot.get('definition_profile') in ('lambdaform-dmh-static-key', STATIC_LONG_PROFILE))")],
            dict(_method_pair=method_pair, STATIC_LONG_PROFILE=F.PROFILE))
        module._slot_shape = shape
        SLOT_ADAPTERS['shape'] = inverse
    return module


_project, PRODUCER_SOURCE_INVERSE = F.H.project(BASE.project_units,
    [("owner==raw.name=='java/lang/invoke/LambdaForm$MH'",
      "owner==raw.name=='java/lang/invoke/LambdaForm$DMH'")], dict(load=source_load))


def project_units(*args, **kwargs):
    namespace = args[4]
    F.require('batch_groups' not in namespace and not namespace.get('batch_only'),
              'Single static-long source must not inherit previous batch descriptors')
    plans, model = _project(*args, **kwargs)
    model.update(static_long_producer_Source_inverse=PRODUCER_SOURCE_INVERSE,
                 static_long_slot_Source_inverse=SLOT_ADAPTERS['shape'],
                 long_result_is_GC_reference=False, full_game_ready=False)
    model['Source_APIs'] += [F.A.artifact(path) for path in
                             (__file__, F.__file__, MIX.__file__, BASE.__file__)]
    return plans, model
