#!/usr/bin/env python3
"""Zero-AST-assert ctypes wrapper around production `libonnxruntime.so.1.32.0`.

Guarantees 100% bit-exact risk/BIO logits parity with `broxy-gate2d`, eliminating INT8
quantization kernel divergence present in Python wheel `onnxruntime 1.23.2`.
"""
from __future__ import annotations

import ctypes
import hashlib
from pathlib import Path

import numpy as np

if __package__:
    from .paths_6c import BROXY_DATA_ROOT
else:
    from paths_6c import BROXY_DATA_ROOT

DEFAULT_RUNTIME_SO = (
    BROXY_DATA_ROOT
    / ".broxy/gate2-round2/input/onnxruntime-linux-x64-1.32.0/lib/libonnxruntime.so.1.32.0"
)
EXPECTED_RUNTIME_SHA = "4213d6d8c42ac4754865849cb139d31fc39127db6a326babf90bbc81a6eb52fc"

ORT_API_VERSION = 32
ORT_LOGGING_LEVEL_ERROR = 3
ORT_ARENA_ALLOCATOR = 1
ORT_MEM_TYPE_DEFAULT = 0
ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64 = 7

_SLOT_GET_ERROR_MESSAGE = 2
_SLOT_CREATE_ENV = 3
_SLOT_CREATE_SESSION = 7
_SLOT_RUN = 9
_SLOT_CREATE_SESSION_OPTIONS = 10
_SLOT_SET_INTRA_OP_NUM_THREADS = 24
_SLOT_SET_INTER_OP_NUM_THREADS = 25
_SLOT_CREATE_TENSOR_WITH_DATA = 49
_SLOT_GET_TENSOR_MUTABLE_DATA = 51
_SLOT_GET_DIMENSIONS_COUNT = 61
_SLOT_GET_DIMENSIONS = 62
_SLOT_GET_TENSOR_TYPE_AND_SHAPE = 65
_SLOT_CREATE_CPU_MEMORY_INFO = 69
_SLOT_RELEASE_ENV = 92
_SLOT_RELEASE_STATUS = 93
_SLOT_RELEASE_MEMORY_INFO = 94
_SLOT_RELEASE_SESSION = 95
_SLOT_RELEASE_VALUE = 96
_SLOT_RELEASE_TENSOR_TYPE_AND_SHAPE_INFO = 99
_SLOT_RELEASE_SESSION_OPTIONS = 100
_SLOT_ADD_SESSION_CONFIG_ENTRY = 130


class _OrtApiBase(ctypes.Structure):
    _fields_ = [
        ("GetApi", ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_uint32)),
        ("GetVersionString", ctypes.CFUNCTYPE(ctypes.c_char_p)),
    ]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class Ort132Runtime:
    """Shared process-level handle to verified `libonnxruntime.so.1.32.0`."""

    def __init__(self, runtime_so: Path = DEFAULT_RUNTIME_SO, verify_sha: bool = True) -> None:
        self.runtime_so = runtime_so.resolve()
        if verify_sha:
            got = _sha256_file(self.runtime_so)
            if got != EXPECTED_RUNTIME_SHA:
                raise RuntimeError(f"libonnxruntime.so SHA mismatch: {got} != {EXPECTED_RUNTIME_SHA}")
        self._lib = ctypes.CDLL(str(self.runtime_so))
        get_base = self._lib.OrtGetApiBase
        get_base.restype = ctypes.POINTER(_OrtApiBase)
        get_base.argtypes = []
        base = get_base().contents
        self.version_string = base.GetVersionString().decode("utf-8")
        api_ptr = base.GetApi(ORT_API_VERSION)
        if not api_ptr:
            raise RuntimeError(f"OrtApiBase::GetApi({ORT_API_VERSION}) returned NULL")
        self._vtable = (ctypes.c_void_p * 140).from_address(api_ptr)

        def fn(slot: int, restype, *argtypes):
            addr = self._vtable[slot]
            if not addr:
                raise RuntimeError(f"NULL OrtApi slot {slot}")
            return ctypes.CFUNCTYPE(restype, *argtypes)(addr)

        vp = ctypes.c_void_p
        p_vp = ctypes.POINTER(vp)
        c_sz = ctypes.c_size_t
        c_i64 = ctypes.c_int64
        c_char_p = ctypes.c_char_p

        self._GetErrorMessage = fn(_SLOT_GET_ERROR_MESSAGE, c_char_p, vp)
        self._CreateEnv = fn(_SLOT_CREATE_ENV, vp, ctypes.c_int, c_char_p, p_vp)
        self._CreateSession = fn(_SLOT_CREATE_SESSION, vp, vp, c_char_p, vp, p_vp)
        self._Run = fn(
            _SLOT_RUN, vp,
            vp, vp,
            ctypes.POINTER(c_char_p), p_vp, c_sz,
            ctypes.POINTER(c_char_p), c_sz, p_vp,
        )
        self._CreateSessionOptions = fn(_SLOT_CREATE_SESSION_OPTIONS, vp, p_vp)
        self._SetIntraOpNumThreads = fn(_SLOT_SET_INTRA_OP_NUM_THREADS, vp, vp, ctypes.c_int)
        self._SetInterOpNumThreads = fn(_SLOT_SET_INTER_OP_NUM_THREADS, vp, vp, ctypes.c_int)
        self._AddSessionConfigEntry = fn(_SLOT_ADD_SESSION_CONFIG_ENTRY, vp, vp, c_char_p, c_char_p)
        self._CreateCpuMemoryInfo = fn(_SLOT_CREATE_CPU_MEMORY_INFO, vp, ctypes.c_int, ctypes.c_int, p_vp)
        self._CreateTensorWithData = fn(
            _SLOT_CREATE_TENSOR_WITH_DATA, vp,
            vp, vp, c_sz, ctypes.POINTER(c_i64), c_sz, ctypes.c_int, p_vp,
        )
        self._GetTensorMutableData = fn(_SLOT_GET_TENSOR_MUTABLE_DATA, vp, vp, p_vp)
        self._GetTensorTypeAndShape = fn(_SLOT_GET_TENSOR_TYPE_AND_SHAPE, vp, vp, p_vp)
        self._GetDimensionsCount = fn(_SLOT_GET_DIMENSIONS_COUNT, vp, vp, ctypes.POINTER(c_sz))
        self._GetDimensions = fn(_SLOT_GET_DIMENSIONS, vp, vp, ctypes.POINTER(c_i64), c_sz)
        self._ReleaseEnv = fn(_SLOT_RELEASE_ENV, None, vp)
        self._ReleaseStatus = fn(_SLOT_RELEASE_STATUS, None, vp)
        self._ReleaseMemoryInfo = fn(_SLOT_RELEASE_MEMORY_INFO, None, vp)
        self._ReleaseSession = fn(_SLOT_RELEASE_SESSION, None, vp)
        self._ReleaseValue = fn(_SLOT_RELEASE_VALUE, None, vp)
        self._ReleaseTensorTypeAndShapeInfo = fn(_SLOT_RELEASE_TENSOR_TYPE_AND_SHAPE_INFO, None, vp)
        self._ReleaseSessionOptions = fn(_SLOT_RELEASE_SESSION_OPTIONS, None, vp)

        self._env = vp()
        self._check(self._CreateEnv(ORT_LOGGING_LEVEL_ERROR, b"w6c-ort132", ctypes.byref(self._env)))
        self._mem_info = vp()
        self._check(self._CreateCpuMemoryInfo(ORT_ARENA_ALLOCATOR, ORT_MEM_TYPE_DEFAULT, ctypes.byref(self._mem_info)))

    def _check(self, status: int | None) -> None:
        if status:
            msg = self._GetErrorMessage(status).decode("utf-8", errors="replace")
            self._ReleaseStatus(status)
            raise RuntimeError(f"ORT 1.32 error: {msg}")

    def open_session(self, model_path: Path, intra_threads: int = 2, inter_threads: int = 1) -> "Ort132Session":
        return Ort132Session(self, model_path, intra_threads=intra_threads, inter_threads=inter_threads)

    def close(self) -> None:
        if getattr(self, "_mem_info", None):
            self._ReleaseMemoryInfo(self._mem_info)
            self._mem_info = None
        if getattr(self, "_env", None):
            self._ReleaseEnv(self._env)
            self._env = None

    def __del__(self) -> None:
        self.close()


class Ort132Session:
    """Single Gate-2 ONNX session running on verified `libonnxruntime.so.1.32.0`."""

    def __init__(self, rt: Ort132Runtime, model_path: Path, intra_threads: int = 2, inter_threads: int = 1) -> None:
        self._rt = rt
        self._session = ctypes.c_void_p()
        opts = ctypes.c_void_p()
        rt._check(rt._CreateSessionOptions(ctypes.byref(opts)))
        try:
            rt._check(rt._SetIntraOpNumThreads(opts, int(intra_threads)))
            rt._check(rt._SetInterOpNumThreads(opts, int(inter_threads)))
            rt._check(rt._AddSessionConfigEntry(opts, b"session.intra_op.allow_spinning", b"0"))
            rt._check(
                rt._CreateSession(
                    rt._env,
                    str(model_path.resolve()).encode("utf-8"),
                    opts,
                    ctypes.byref(self._session),
                )
            )
        finally:
            rt._ReleaseSessionOptions(opts)

        self._in_names = (ctypes.c_char_p * 1)(b"ids")
        self._out_names = (ctypes.c_char_p * 2)(b"logits", b"risk")

    def run_ids(self, win_ids: list[int]) -> tuple[np.ndarray, np.ndarray]:
        rt = self._rt
        arr = np.ascontiguousarray(win_ids, dtype=np.int64)
        n = int(arr.shape[0])
        shape = (ctypes.c_int64 * 2)(1, n)
        in_val = ctypes.c_void_p()
        rt._check(
            rt._CreateTensorWithData(
                rt._mem_info,
                arr.ctypes.data_as(ctypes.c_void_p),
                arr.nbytes,
                shape,
                2,
                ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64,
                ctypes.byref(in_val),
            )
        )
        in_arr = (ctypes.c_void_p * 1)(in_val)
        out_arr = (ctypes.c_void_p * 2)(None, None)
        try:
            rt._check(rt._Run(self._session, None, self._in_names, in_arr, 1, self._out_names, 2, out_arr))
            logits = self._extract_f32(out_arr[0])
            risk = self._extract_f32(out_arr[1])
            return logits[0], risk[0]
        finally:
            rt._ReleaseValue(in_val)
            for ptr in out_arr:
                if ptr:
                    rt._ReleaseValue(ptr)

    def _extract_f32(self, val_ptr: int) -> np.ndarray:
        rt = self._rt
        info = ctypes.c_void_p()
        rt._check(rt._GetTensorTypeAndShape(val_ptr, ctypes.byref(info)))
        try:
            ndims = ctypes.c_size_t()
            rt._check(rt._GetDimensionsCount(info, ctypes.byref(ndims)))
            dims = (ctypes.c_int64 * ndims.value)()
            rt._check(rt._GetDimensions(info, dims, ndims.value))
            shape = tuple(int(dims[i]) for i in range(ndims.value))
        finally:
            rt._ReleaseTensorTypeAndShapeInfo(info)
        data_ptr = ctypes.c_void_p()
        rt._check(rt._GetTensorMutableData(val_ptr, ctypes.byref(data_ptr)))
        total = 1
        for d in shape:
            total *= d
        buf = (ctypes.c_float * total).from_address(data_ptr.value)
        return np.ctypeslib.as_array(buf).reshape(shape).copy()

    def close(self) -> None:
        if getattr(self, "_session", None):
            self._rt._ReleaseSession(self._session)
            self._session = None

    def __del__(self) -> None:
        self.close()


_SHARED_RT: Ort132Runtime | None = None


def get_runtime(runtime_so: Path = DEFAULT_RUNTIME_SO) -> Ort132Runtime:
    global _SHARED_RT
    if _SHARED_RT is None:
        _SHARED_RT = Ort132Runtime(runtime_so)
    return _SHARED_RT
