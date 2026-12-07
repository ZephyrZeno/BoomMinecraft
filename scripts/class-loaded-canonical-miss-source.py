"""Project an unknown-name loaded-class query without granting load coverage.

The existing adapter validates the real loader/String, compares complete UTF16
names and binds its directory to the current registry SourceBook. Publication
only accepts a valid canonical name ID from that same immutable epoch. Thus an
exhaustive name-directory miss cannot identify a published named Class. The
existing read-only probe validates the current heap/loader binding before it
returns an empty record; it does not acquire a class from the archive.

Known names retain the supplied lookup target. Unknown/custom loaders, invalid
metadata, unsupported name representations and dirty Contexts retain their
existing guards. This profile does not claim that the requested class cannot
be loaded later, grant classpath absence, or construct ClassNotFoundException.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
FRAGMENT = ROOT / 'native/providers/class_loaded_canonical_miss.asm.inc'
BASE = ROOT / 'native/providers/class_loader_find_loaded.asm.inc'


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = module('canonical_miss_scalar_Source', 'class-loader-find-loaded-source.py')
P = module('canonical_miss_probe_Source', 'class-loading-probe-source.py')
require = F.require


def sha(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def audit_directory(type_rows, name_rows, name_units, *, type_capacity,
                    name_capacity, loader_count):
    """Check the full immutable domain that every publication must use."""
    require(type(type_capacity) is int and 0 < type_capacity <= 1048576 and
            type(name_capacity) is int and 0 < name_capacity <= type_capacity and
            type(loader_count) is int and 0 < loader_count <= 65536,
            'Bounded current SourceBook dimensions')
    require(len(type_rows) == type_capacity * 16 and
            len(name_rows) == name_capacity * 16 and len(name_units) % 2 == 0,
            'Complete current type/name directory bytes')
    seen = set()
    for offset, count, expected_hash, reserved in struct.iter_unpack('<4I', name_rows):
        require(reserved == 0 and count > 0 and (offset + count) * 2 <= len(name_units),
                'Complete bounded canonical UTF16 name')
        raw = name_units[offset * 2:(offset + count) * 2]
        units = struct.unpack('<' + 'H' * count, raw)
        require(raw not in seen and 46 not in units and units[0] != 91,
                'Unique normalized scalar canonical name')
        seen.add(raw)
        value = 0
        for unit in units:
            value = (31 * value + unit) & 0xffffffff
        require(value == expected_hash, 'Canonical name hash and complete UTF16 agree')
    named = 0
    for name_id, loader, flags, reserved in struct.iter_unpack('<4I', type_rows):
        require(loader < loader_count and reserved == 0 and flags in (0, 1, 2, 4),
                'Exact current loader/type-row domain')
        if flags == 1:
            require(name_id < name_capacity, 'Every publishable named type has a canonical ID')
            named += 1
        else:
            require(name_id == 0xffffffff, 'Excluded, array and hidden types are not named publications')
    return dict(verified=True,type_capacity=type_capacity,name_capacity=name_capacity,
        loader_count=loader_count,publishable_named_types=named,
        all_publishable_names_inside_current_directory=True,
        dictionary_epoch_and_actual_object_binding_still_required=True,
        classpath_absence_granted=False,Native_executed=False)


def project(query, probe, registry_core):
    """Require exact reviewed query/probe bodies, then replace one branch.

    Admission must additionally bind these source strings and their current
    SourceBook/name directory to the actual objects. No runtime success or
    loaded-Class state is produced by this pure source projection.
    """
    baseline = F.validate_kernel(BASE.read_text(encoding='utf8'))
    archive = baseline.replace('boom_class_loading_find', 'boom_class_shared_archive_find')
    require(query in (baseline, archive), 'Exact reviewed scalar query with one known-name lookup binding')
    expected_probe, probe_inverse = P.project(registry_core)
    require(probe == expected_probe, 'Exact source-derived registry probe; no fabricated healthy miss')
    before = 'clfl_name_unknown:\n mov ebp,-1\n'
    fragment = FRAGMENT.read_text(encoding='utf8')
    labels = re.findall(r'^(\w+):$', fragment, re.M)
    require(labels == ['clfl_name_unknown'] and
            re.findall(r'^ call (\w+)$', fragment, re.M) == ['boom_class_loading_probe'] and
            fragment.rstrip().endswith(' jmp clfl_done'), 'One nonloading unknown-name branch')
    require(query.count(before) == 1 and 'EXTERN boom_class_loading_probe:PROC\n' not in query,
            'One original exhaustive name-miss branch; no previous profile')
    extern = 'EXTERN boom_class_loading_probe:PROC\n'
    result = extern + query.replace(before, fragment, 1)
    restored = result[len(extern):].replace(fragment, before, 1)
    require(result.startswith(extern) and restored == query, 'Complete original query source inverse')
    known = ('clfl_name_found:\n mov rcx,rbx\n mov rdx,QWORD PTR [rsi+16]\n'
             ' mov r8d,DWORD PTR [rsp+32]\n mov r9d,ebp\n call ')
    require(query.count(known) == result.count(known) == 1,
            'Known-name lookup and all upstream loader/name guards remain exact')
    return result, dict(verified=True,profile='SourceBook-canonical-loaded-name-miss-v1',
        previous_query_SHA256=sha(query),current_query_SHA256=sha(result),
        registry_core_SHA256=sha(registry_core),probe_SHA256=sha(probe),
        probe_Source_inverse=probe_inverse,fragment_SHA256=sha(fragment),
        extern_prefix=extern,before=before,after=fragment,whole_Source_inverse=True,
        known_name_lookup_unchanged=True,only_exhaustive_canonical_name_miss_changed=True,
        loader_heap_and_epoch_checks_retained=True,publication_requires_current_canonical_name_ID=True,
        classpath_absence_granted=False,ClassNotFoundException_provided=False,
        original_resource_fallback_executed=False,actual_graph_admission_pending=True,
        Native_executed=False,full_game_ready=False)
