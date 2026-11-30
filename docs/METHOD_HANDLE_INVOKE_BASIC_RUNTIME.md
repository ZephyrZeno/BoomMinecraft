The invokeBasic extension keeps original Java declarations and their ignored
Code0 Frames as provenance. It creates no ordinary MethodUID/NMTH row or Java
method body. Original MethodHandle.invokeBasic is nonstatic and package-private;
source-bound synthesis uses modifiers1110, canonical MemberName flags07011110
and VM index-2. Genuine REF5/REF7 views share one canonical RMN. Access, loader,
module, package and original Java Lookup checks are retained.

MemberName.type parameters exclude the implicit MethodHandle receiver and have
no trailing MemberName. Kind6 uses explicit BSGN ABI2; parameter slots exclude
the receiver, whose extra slot is checked separately. The metadata key erases
references/arrays to Object and Z/B/C/S to I. Source normalization supports up
to254 user slots; this execution admission supports at most31 user arguments
(32 raw argv slots including MethodHandle), with basic L/I/J/F/D and L/I/J/F/D/V
results. Empty argument vectors are valid. The native canonicalizer conservatively
rejects a zero-byte argument pointer inside its output span as an alias.

Owner and readonly pool ABI2 reuse the same native Record1152 bank and the
existing scratch-rooted normal Object[] container. No managed reference is
stored in the native bank and no root span is added. Existing five handler
records and Static/Special implementation objects retain their old domains.
The ABI1 owner files and API remain available for historical components; use
the new renderer and the separate versioned source metadata API together.

Resolve/VMInfo classification precedes the unchanged ordinary virtual resolver.
Unknown names/kinds follow the original route. Input MemberName and caller are
rooted before RMN/root-array initialization; VMInfo retains array/MemberName
across Long initialization and returns fresh Object[2]/fresh Long(-2). Error
temporaries use a separate scratch token. No lock spans Java or allocation.

The real generic dispatcher builds an immutable native-ID Site64(mode2), with
MethodHandle holder provenance and CP0 indicating a VM-internal request. It
uses the existing584 ordinary LF/vmentry frontend, including its original raw
entries, initializers and finally roots; it does not shortcut constructors or
interpret LambdaForms. Unprovided dynamic LF/vmentry domains remain explicit.

Component tests validate metadata, VMInfo, scalar normalization, old Static/
Special interoperability, rooted callbacks, threads and the adapter protocol.
Controlled native Java callbacks do not prove original Java method execution.
Actual Main observations are separate; this extension is not complete vanilla
startup or arbitrary MethodHandle/dynamic-class support.
