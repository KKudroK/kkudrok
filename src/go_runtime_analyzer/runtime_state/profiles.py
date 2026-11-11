"""Exact-build runtime-private layouts, checked against matched Linux amd64 DWARF.

Native Go structure/field names are retained (package prefixes removed). Every
layout entry is (byte offset, byte width); constants retain package/native names.
The ignored independent oracle provenance records SDK source/tool hashes and
build settings. No oracle, executable or DWARF is consulted during analysis.
Selection establishes source compatibility, never actual core structure validity.
"""
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from go_runtime_analyzer.memory_input.models import PreparedInput
from go_runtime_analyzer.memory_input.routing import select_backend

from .models import RuntimeProfileDecision


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (tuple, list)):
        return tuple(_freeze(item) for item in value)
    return value


_REQUIRED_SETTINGS = {'-buildmode': 'exe', '-compiler': 'gc', 'CGO_ENABLED': '0',
                      'GOOS': 'linux', 'GOARCH': 'amd64', 'GOAMD64': 'v1'}


@dataclass(frozen=True)
class RuntimeProfile:
    release: str
    layouts: Mapping[str, Mapping[str, tuple[int, int]]]
    sizes: Mapping[str, int]
    constants: Mapping[str, object]
    settings: Mapping[str, str] = field(default_factory=lambda: _REQUIRED_SETTINGS)
    byte_order: str = 'little'
    ptr_size: int = 8

    def __post_init__(self):
        for name in ('layouts', 'sizes', 'constants', 'settings'):
            object.__setattr__(self, name, _freeze(getattr(self, name)))


# Compared independently for each exact release; common fields are shared only
# after equality of both DWARF results. m/MapType/moduledata differences stay here.
_COMMON_LAYOUTS = {'ArrayType': {'Type': (0, 48), 'Elem': (48, 8), 'Slice': (56, 8), 'Len': (64, 8)},
 'ChanType': {'Type': (0, 48), 'Elem': (48, 8), 'Dir': (56, 8)},
 'EmptyInterface': {'Type': (0, 8), 'Data': (8, 8)},
 'FuncType': {'Type': (0, 48), 'InCount': (48, 2), 'OutCount': (50, 2)},
 'ITab': {'Inter': (0, 8), 'Type': (8, 8), 'Hash': (16, 4), 'Fun': (24, 8)},
 'Imethod': {'Name': (0, 4), 'Typ': (4, 4)},
 'InterfaceType': {'Type': (0, 48), 'PkgPath': (48, 8), 'Methods': (56, 24)},
 'MapType': {'Type': (0, 48),
             'Key': (48, 8),
             'Elem': (56, 8),
             'Group': (64, 8),
             'Hasher': (72, 8),
             'GroupSize': (80, 8)},
 'Method': {'Name': (0, 4), 'Mtyp': (4, 4), 'Ifn': (8, 4), 'Tfn': (12, 4)},
 'NonEmptyInterface': {'ITab': (0, 8), 'Data': (8, 8)},
 'PtrType': {'Type': (0, 48), 'Elem': (48, 8)},
 'SliceType': {'Type': (0, 48), 'Elem': (48, 8)},
 'StructField': {'Name': (0, 8), 'Typ': (8, 8), 'Offset': (16, 8)},
 'StructType': {'Type': (0, 48), 'PkgPath': (48, 8), 'Fields': (56, 24)},
 'Type': {'Size_': (0, 8),
          'PtrBytes': (8, 8),
          'Hash': (16, 4),
          'TFlag': (20, 1),
          'Align_': (21, 1),
          'FieldAlign_': (22, 1),
          'Kind_': (23, 1),
          'Equal': (24, 8),
          'GCData': (32, 8),
          'Str': (40, 4),
          'PtrToThis': (44, 4)},
 'UncommonType': {'PkgPath': (0, 4), 'Mcount': (4, 2), 'Xcount': (6, 2), 'Moff': (8, 4)},
 'Map': {'used': (0, 8),
         'seed': (8, 8),
         'dirPtr': (16, 8),
         'dirLen': (24, 8),
         'globalDepth': (32, 1),
         'globalShift': (33, 1),
         'writing': (34, 1),
         'tombstonePossible': (35, 1),
         'clearSeq': (40, 8)},
 'groupReference': {'data': (0, 8)},
 'groupsReference': {'data': (0, 8), 'lengthMask': (8, 8)},
 'table': {'used': (0, 2),
           'capacity': (2, 2),
           'growthLeft': (4, 2),
           'localDepth': (6, 1),
           'index': (8, 8),
           'groups': (16, 16)},
 'bitvector': {'n': (0, 4), 'bytedata': (8, 8)},
 'g': {'stack': (0, 16),
       'm': (48, 8),
       'sched': (56, 48),
       'syscallsp': (104, 8),
       'syscallpc': (112, 8),
       'syscallbp': (120, 8),
       'stktopsp': (128, 8),
       'atomicstatus': (144, 4),
       'goid': (152, 8),
       'waitreason': (176, 1),
       'asyncSafePoint': (180, 1),
       'throwsplit': (183, 1),
       'lockedm': (208, 8),
       'gopc': (288, 8),
       'startpc': (304, 8),
       'waiting': (320, 8)},
 'gcBits': {'x': (0, 1)},
 'gobuf': {'sp': (0, 8), 'pc': (8, 8), 'g': (16, 8), 'ctxt': (24, 8), 'lr': (32, 8), 'bp': (40, 8)},
 'hchan': {'qcount': (0, 8),
           'dataqsiz': (8, 8),
           'buf': (16, 8),
           'elemsize': (24, 2),
           'closed': (28, 4),
           'timer': (32, 8),
           'elemtype': (40, 8),
           'sendx': (48, 8),
           'recvx': (56, 8),
           'recvq': (64, 16),
           'sendq': (80, 16),
           'bubble': (96, 8),
           'lock': (104, 8)},
 'heapArena': {'spans': (0, 65536),
               'pageInUse': (65536, 1024),
               'pageMarks': (66560, 1024),
               'pageUseSpanInlineMarkBits': (68608, 1024)},
 'm': {'g0': (0, 8), 'procid': (64, 8), 'tls': (128, 48), 'curg': (184, 8), 'alllink': (352, 8)},
 'mheap': {'sweepgen': (65856, 4), 'allspans': (65864, 24)},
 'moduledata': {'noptrdata': (192, 8),
                'enoptrdata': (200, 8),
                'data': (208, 8),
                'edata': (216, 8),
                'bss': (224, 8),
                'ebss': (232, 8),
                'noptrbss': (240, 8),
                'enoptrbss': (248, 8),
                'gcdata': (280, 8),
                'gcbss': (288, 8),
                'types': (296, 8)},
 'mspan': {'startAddr': (24, 8),
           'npages': (32, 8),
           'freeindex': (48, 2),
           'nelems': (50, 2),
           'freeIndexForScan': (52, 2),
           'allocBits': (64, 8),
           'gcmarkBits': (72, 8),
           'sweepgen': (88, 4),
           'allocCount': (96, 2),
           'spanclass': (98, 1),
           'state': (99, 1),
           'needzero': (100, 1),
           'isUserArenaChunk': (101, 1),
           'allocCountBeforeCache': (102, 2),
           'elemsize': (104, 8),
           'limit': (112, 8),
           'largeType': (152, 8)},
 'stack': {'lo': (0, 8), 'hi': (8, 8)},
 'stackObjectRecord': {'off': (0, 4), 'size': (4, 4), 'ptrBytes': (8, 4), 'gcdataoff': (12, 4)},
 'stackmap': {'n': (0, 4), 'nbit': (4, 4), 'bytedata': (8, 1)},
 'sudog': {'g': (0, 8),
           'next': (8, 8),
           'prev': (16, 8),
           'elem': (24, 16),
           'acquiretime': (40, 8),
           'releasetime': (48, 8),
           'ticket': (56, 4),
           'isSelect': (60, 1),
           'success': (61, 1),
           'waiters': (62, 2),
           'parent': (64, 8),
           'waitlink': (72, 8),
           'waittail': (80, 8),
           'c': (88, 16)},
 'waitq': {'first': (0, 8), 'last': (8, 8)}}

_COMMON_SIZES = {'ArrayType': 72,
 'ChanType': 64,
 'EmptyInterface': 16,
 'FuncType': 56,
 'ITab': 32,
 'Imethod': 8,
 'InterfaceType': 80,
 'Method': 16,
 'NonEmptyInterface': 16,
 'PtrType': 56,
 'SliceType': 56,
 'StructField': 24,
 'StructType': 80,
 'Type': 48,
 'UncommonType': 16,
 'Map': 48,
 'groupReference': 8,
 'groupsReference': 16,
 'table': 32,
 'bitvector': 16,
 'g': 456,
 'gcBits': 1,
 'gobuf': 48,
 'hchan': 112,
 'heapArena': 69648,
 'mheap': 93464,
 'mspan': 160,
 'stack': 16,
 'stackObjectRecord': 16,
 'stackmap': 12,
 'sudog': 104,
 'waitq': 16}

_COMMON_CONSTANTS = {'abi': {'Array': 17,
         'Bool': 1,
         'BothDir': 3,
         'Chan': 18,
         'Complex128': 16,
         'Complex64': 15,
         'Float32': 13,
         'Float64': 14,
         'Func': 19,
         'Int': 2,
         'Int16': 4,
         'Int32': 5,
         'Int64': 6,
         'Int8': 3,
         'Interface': 20,
         'Invalid': 0,
         'InvalidDir': 0,
         'KindDirectIface': 32,
         'Map': 21,
         'MapCtrlEmpty': 9259542123273814144,
         'MapGroupSlots': 8,
         'MapGroupSlotsBits': 3,
         'MapHashMightPanic': 2,
         'MapIndirectElem': 8,
         'MapIndirectKey': 4,
         'MapMaxElemBytes': 128,
         'MapMaxKeyBytes': 128,
         'MapNeedKeyUpdate': 1,
         'Pointer': 22,
         'RecvDir': 1,
         'SendDir': 2,
         'Slice': 23,
         'String': 24,
         'Struct': 25,
         'TFlagDirectIface': 32,
         'TFlagExtraStar': 2,
         'TFlagGCMaskOnDemand': 16,
         'TFlagNamed': 4,
         'TFlagRegularMemory': 8,
         'TFlagUncommon': 1,
         'TraceArgsDotdotdot': 252,
         'TraceArgsEndAgg': 253,
         'TraceArgsEndSeq': 255,
         'TraceArgsLimit': 10,
         'TraceArgsMaxDepth': 5,
         'TraceArgsMaxLen': 171,
         'TraceArgsOffsetTooLarge': 251,
         'TraceArgsSpecial': 240,
         'TraceArgsStartAgg': 254,
         'Uint': 7,
         'Uint16': 9,
         'Uint32': 10,
         'Uint64': 11,
         'Uint8': 8,
         'Uintptr': 12,
         'UnsafePointer': 26,
         'bitsetLSB': 72340172838076673,
         'ctrlEmpty': 128},
 'gc': {'LargeSizeDiv': 128,
        'MallocHeaderSize': 8,
        'MaxObjsPerSpan': 1024,
        'MaxSizeClassNPages': 10,
        'MaxSmallSize': 32768,
        'MinHeapAlign': 8,
        'MinSizeForMallocHeader': 512,
        'NumSizeClasses': 68,
        'PageShift': 13,
        'PageSize': 8192,
        'PageWords': 1024,
        'SmallSizeDiv': 8,
        'SmallSizeMax': 1024,
        'TinySize': 16,
        'TinySizeClass': 2,
        'SizeClassToSize': (0, 8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224,
                            240, 256, 288, 320, 352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896,
                            1024, 1152, 1280, 1408, 1536, 1792, 2048, 2304, 2688, 3072, 3200, 3456, 4096,
                            4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728, 10240, 10880, 12288,
                            13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264, 28672,
                            32768),
        'SizeClassToNPages': (0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                              1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 2, 1, 2, 1, 3, 2, 3, 1, 3, 2, 3, 4, 5,
                              6, 1, 7, 6, 5, 4, 3, 5, 7, 2, 9, 7, 5, 8, 3, 10, 7, 4)},
 'runtime': {'_Gcopystack': 8,
             '_Gdead': 6,
             '_Gdeadextra': 11,
             '_Genqueue_unused': 7,
             '_Gidle': 0,
             '_Gleaked': 10,
             '_Gmoribund_unused': 5,
             '_Gpreempted': 9,
             '_Grunnable': 1,
             '_Grunning': 2,
             '_Gscan': 4096,
             '_Gscandeadextra': 4107,
             '_Gscanleaked': 4106,
             '_Gscanpreempted': 4105,
             '_Gscanrunnable': 4097,
             '_Gscanrunning': 4098,
             '_Gscansyscall': 4099,
             '_Gscanwaiting': 4100,
             '_Gsyscall': 3,
             '_Gwaiting': 4,
             'mSpanDead': 0,
             'mSpanInUse': 1,
             'mSpanManual': 2,
             'waitReasonChanReceive': 19,
             'waitReasonChanReceiveNilChan': 15,
             'waitReasonChanSend': 20,
             'waitReasonChanSendNilChan': 16,
             'waitReasonCleanupWait': 46,
             'waitReasonCoroutine': 38,
             'waitReasonDebugCall': 31,
             'waitReasonDumpingHeap': 3,
             'waitReasonFinalizerWait': 10,
             'waitReasonFlushProcCaches': 34,
             'waitReasonForceGCIdle': 11,
             'waitReasonGCAssistMarking': 1,
             'waitReasonGCAssistWait': 7,
             'waitReasonGCMarkTermination': 32,
             'waitReasonGCScavengeWait': 9,
             'waitReasonGCSweepWait': 8,
             'waitReasonGCWeakToStrongWait': 39,
             'waitReasonGCWorkerActive': 29,
             'waitReasonGCWorkerIdle': 28,
             'waitReasonGarbageCollection': 4,
             'waitReasonGarbageCollectionScan': 5,
             'waitReasonIOWait': 2,
             'waitReasonPageTraceFlush': 37,
             'waitReasonPanicWait': 6,
             'waitReasonPreempted': 30,
             'waitReasonSelect': 18,
             'waitReasonSelectNoCases': 17,
             'waitReasonSemacquire': 13,
             'waitReasonSleep': 14,
             'waitReasonStoppingTheWorld': 33,
             'waitReasonSyncCondWait': 21,
             'waitReasonSyncMutexLock': 22,
             'waitReasonSyncRWMutexLock': 24,
             'waitReasonSyncRWMutexRLock': 23,
             'waitReasonSyncWaitGroupWait': 25,
             'waitReasonSynctestChanReceive': 42,
             'waitReasonSynctestChanSend': 43,
             'waitReasonSynctestRun': 40,
             'waitReasonSynctestSelect': 44,
             'waitReasonSynctestWait': 41,
             'waitReasonSynctestWaitGroupWait': 45,
             'waitReasonTraceGoroutineStatus': 35,
             'waitReasonTraceProcStatus': 36,
             'waitReasonTraceReaderBlocked': 26,
             'waitReasonUpdateGOMAXPROCSIdle': 12,
             'waitReasonWaitForGCCycle': 27,
             'waitReasonZero': 0},
 'experiments': {'GreenTeaGC': True}}

_RELEASE_LAYOUTS = {'go1.26.10': {'MapType': {'SlotSize': (88, 8), 'ElemOff': (96, 8), 'Flags': (104, 4)},
               'm': {'signalSecret': (200, 4)},
               'moduledata': {'etypes': (304, 8),
                              'rodata': (312, 8),
                              'gofunc': (320, 8),
                              'epclntab': (328, 8),
                              'textsectmap': (336, 24),
                              'typelinks': (360, 24),
                              'itablinks': (384, 24),
                              'gcdatamask': (544, 16),
                              'gcbssmask': (560, 16),
                              'typemap': (576, 8),
                              'next': (584, 8)}},
 'go1.27.3': {'MapType': {'KeysOff': (88, 8),
                          'KeyStride': (96, 8),
                          'ElemsOff': (104, 8),
                          'ElemStride': (112, 8),
                          'ElemOff': (120, 8),
                          'Flags': (128, 4)},
              'm': {'signalSecret': (200, 1)},
              'moduledata': {'typedesclen': (304, 8),
                             'etypes': (312, 8),
                             'itaboffset': (320, 8),
                             'itabsize': (328, 8),
                             'rodata': (336, 8),
                             'gofunc': (344, 8),
                             'epclntab': (352, 8),
                             'textsectmap': (360, 24),
                             'gcdatamask': (520, 16),
                             'gcbssmask': (536, 16),
                             'typemap': (552, 8),
                             'next': (560, 8)}}}

_RELEASE_SIZES = {'go1.26.10': {'MapType': 112, 'm': 1824, 'moduledata': 592},
 'go1.27.3': {'MapType': 136, 'm': 1832, 'moduledata': 568}}

_RELEASE_CONSTANTS = {'go1.26.10': {'abi': {'MaxPtrmaskBytes': 2048}}, 'go1.27.3': {'abi': {'MaxPtrmaskBytes': 16}}}

_PROFILES = {
    release: RuntimeProfile(release,
        {name: {**layout, **_RELEASE_LAYOUTS[release].get(name, {})}
         for name, layout in _COMMON_LAYOUTS.items()},
        {**_COMMON_SIZES, **_RELEASE_SIZES[release]},
        {package: {**values, **_RELEASE_CONSTANTS[release].get(package, {})}
         for package, values in _COMMON_CONSTANTS.items()})
    for release in _RELEASE_LAYOUTS
}


def select_runtime_profile(prepared: PreparedInput) -> RuntimeProfileDecision:
    """Recheck exact release and complete settings bound to the selected image.

    Matched SDK load/pkg.go records GOEXPERIMENT only when RawGOEXPERIMENT is
    nonempty; cfg.go defaults it from buildcfg.DefaultGOEXPERIMENT (empty in both
    matched SDKs). Absence is baseline only for fully readable same-image settings
    and no experiment version suffix. Baseline includes Green Tea GC in both SDKs.
    """
    memory, routing, images, builds = (prepared.memory, prepared.routing,
                                      prepared.images, prepared.buildinfo)
    memory.verify_unchanged()
    main = images.main_image_id
    candidates = tuple(candidate for candidate in builds.candidates
                       if main is not None and candidate.image_id == main)
    valid = tuple(candidate for candidate in candidates if candidate.version_status == 'valid')
    versions = {candidate.raw_version for candidate in valid}
    version = next(iter(versions)) if len(versions) == 1 else routing.version

    def result(status, *reasons, profile=None):
        memory.verify_unchanged()
        return RuntimeProfileDecision(status, profile, tuple(reasons), version, main,
            tuple(candidate.address for candidate in valid),
            'source_verified' if profile is not None else 'not_run')

    if images.main_status == 'conflict' or routing.status == 'conflict':
        return result('conflict', 'input main image or routing evidence conflicts')
    if len(versions) > 1:
        return result('conflict', 'same-image BuildInfo versions conflict')
    values = {}
    for candidate in candidates:
        if candidate.settings_image_id == main:
            for key, value in candidate.settings:
                if key in _REQUIRED_SETTINGS or key == 'GOEXPERIMENT':
                    values.setdefault(key, set()).add(value)
    conflicts = sorted(key for key, observed in values.items() if len(observed) > 1)
    if conflicts:
        return result('conflict', 'same-image BuildInfo settings conflict: '+', '.join(conflicts))
    if routing.status != 'selected' or main is None:
        status = 'unsupported' if routing.status == 'unsupported' else 'not_run'
        return result(status, 'input has no selected main-image backend')
    if routing.image_id != main or (valid and routing.version != version):
        return result('conflict', 'routing disagrees with same-image BuildInfo')
    if not images.inventory_complete or not builds.main_scan_complete or not builds.main_search_coverage_complete:
        return result('not_run', 'same-image BuildInfo search is incomplete')
    expected = select_backend(memory.capture, images, builds)
    if (routing.backend_key, routing.layout_key) != (expected.backend_key, expected.layout_key):
        return result('conflict', 'routing backend/layout disagrees with same-image BuildInfo')
    if not valid:
        return result('unsupported', 'no readable same-image BuildInfo version')
    profile = _PROFILES.get(version)
    if profile is None or any(candidate.release != version or candidate.raw_version != version
                              or candidate.experiment_suffix is not None for candidate in valid):
        return result('unsupported', 'runtime-private decoding requires an exact validated release without experiments')
    if memory.capture.architecture != 'x86_64':
        return result('unsupported', 'runtime-private decoding requires Linux amd64')
    for candidate in valid:
        if candidate.settings_image_id != main or candidate.settings_status != 'valid':
            return result('unsupported', 'complete readable same-image BuildInfo settings are required')
        settings = dict(candidate.settings)
        missing = sorted(key for key in _REQUIRED_SETTINGS if key not in settings)
        if missing:
            return result('unsupported', 'required BuildInfo settings missing: '+', '.join(missing))
        unsupported = sorted(key for key, expected in _REQUIRED_SETTINGS.items() if settings[key] != expected)
        if unsupported:
            return result('unsupported', 'BuildInfo outside validated runtime policy: '+', '.join(unsupported))
        if settings.get('GOEXPERIMENT', '') != '':
            return result('unsupported', 'nondefault GOEXPERIMENT is outside validated runtime policy')
    return result('selected', 'exact matched SDK source layout; core structure validation not run', profile=profile)
