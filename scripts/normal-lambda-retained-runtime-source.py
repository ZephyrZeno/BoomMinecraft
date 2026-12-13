"""Project mixed initializer factories over named fields and retained int captures.

Factory eligibility stays with the mixed producer. The retained layout readers
also cover named classes declaring their own fields and int-capturing predicates.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIXED = _load('normal-lambda-mixed-after-named-runtime-source')
RETAINED = _load('normal-lambda-int-capture-runtime-source')


def _producer():
    # Keep both published producers unchanged for independent batch replays.
    fields = SimpleNamespace(N=MIXED.AFTER.N, named_fields=RETAINED.named_fields)
    layout = SimpleNamespace(checked_layout=RETAINED.checked_layout)
    static = SimpleNamespace(P=layout, B=MIXED.STATIC.B, BASE=MIXED.STATIC.BASE)
    return MIXED.clone(MIXED.project_units, AFTER=fields, STATIC=static)


def project_units(summary, prefix, prior, namespace, class_blobs, current_units, normal_proof, **kwargs):
    """Emit mixed runtime metadata and record the retained field domains."""
    plans, model = _producer()(summary, prefix, prior, namespace, class_blobs,
                               current_units, normal_proof, **kwargs)
    named = [g['type_id'] for g in prior.get('all_named_additions', []) if g['own_instance_fields']]
    predicates = [g['type_id'] for g in prior['all_normal_additions']
                  if g['contract']['rule'] == RETAINED.F.RULE]
    return plans, dict(model, retained_named_classes_with_instance_fields=named,
                       retained_int_reference_predicates=predicates)
