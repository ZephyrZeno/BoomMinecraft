# Ordinary Java call-target source directory

`scripts/method-handle-call-target-source.py` is a pure metadata library. It
selects no Java, writes no files, invokes no compiler and supplies no runtime
fallback. Temporary drivers and machine candidates remain ignored artifacts.

`project(...)` accepts explicit original Classes/ClassMethodRange8, normal
Method rows and Frames, selected Class/Code/function evidence, actual linked
symbol ownership, stable diagnostic records, and a fixed source epoch and
namespace. It checks original UID/slot/Class/Code identities. A ready row needs
selected Class and Code, both entry/body function hashes, and one actual
nondiagnostic definition of each. A symbol name alone is insufficient.

The formal entry also rejects selected-UID claims outside the original
namespace, noncanonical UID aliases, and UID/Class source mismatches before
projection. This strengthens malformed-input rejection relative to the first
development candidate; valid row projection and rendering are unchanged.

`render(model)` returns readonly MASM source and its imports. `MHCT128/1`
exports `boom_mhn_call_target_pool` and `boom_mhn_call_target_rows`. Row32 is
`{UID, holder, recognizedModifiers, state, rawEntryQ, pendingQ}`, sorted by
original UID. State 0 has no pointers; 1 has a real Java entry only; 2 has an
actual registered diagnostic callback only. The header binds source epoch,
namespace, original NMTH/MHRM pools, UID/Class capacities, strides and counts.

The original verified snapshot contains **421,422** ordinary methods with
Code: **66,348 ready**, **81,065 pending**, **274,009 gaps**. Of 66,638 selected
ordinary Code records, 290 remain gaps because their Class was not admitted.
Native/abstract/Code0 methods, constructors and class initializers are excluded.
A selected `<clinit>` body does not imply an ordinary callable entry.

Constructors retain their separate RTCN80 ordinal → NIVK96 selected Row16 →
CINV64 raw entry directory. This tool does not copy or invoke its reflection,
allocation, unboxing or exception-wrapping services. The raw Java ABI is
`RCX=Context32, RDX=QWORD argv`; instance receiver is `argv[0]`. Normal static
entries retain the compiler's Class-initialization wrapper.

Entry availability does not establish MethodHandle signature compatibility,
access permission, owner lifetime, reference rooting, or support for a typed
calling convention. Callers must enforce those separate contracts. This
directory adds no executable game code, Java fields or oop roots and does not
establish complete MethodHandle execution or vanilla Minecraft startup.

Small source/evidence guard tests:

```text
python -B tests/method_handle_call_target_source.py -v
```

The tests parse a small generated Class fixture and exercise real projection
guards. Fixture ownership facts are test inputs, not native execution proof.
