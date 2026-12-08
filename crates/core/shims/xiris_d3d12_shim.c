/*
 * 32-bit & 64-bit d3d12.dll forwarding shim for Linux Wine / Proton (VKD3D-Proton).
 *
 * Bridges two upstream VKD3D-Proton cross-process D3D12 gaps so 32-bit and 64-bit processes
 * (such as FFXI + XIris's 64-bit ray-tracing helper) can share named resources and buffers:
 *
 *   1. ID3D12Device::OpenSharedHandleByName: VKD3D-Proton returns E_NOTIMPL, even though Wine's
 *      gdi32/win32u implements D3DKMTOpenNtHandleFromName / D3DKMTOpenSyncObjectNtHandleFromName.
 *      When upstream returns E_NOTIMPL, fall back directly to Wine's D3DKMT named openers.
 *
 *   2. Cross-process shared D3D12_RESOURCE_DIMENSION_BUFFER (D3D12_HEAP_FLAG_SHARED):
 *      VKD3D-Proton only exports/imports KMT external memory for TEXTURE2D resources; calling
 *      CreateSharedHandle on a BUFFER returns S_OK with a NULL handle and registers no name.
 *      When upstream fails or yields NULL on a shared BUFFER, this shim transparently transports
 *      the buffer's bytes GPU-to-GPU through a companion shared DXGI_FORMAT_R8_UINT TEXTURE2D
 *      and owner-only named metadata mapping, reconstructing a real D3D12_RESOURCE_DIMENSION_BUFFER
 *      (with valid GetGPUVirtualAddress() for DXR BLAS builds and raw SRVs/UAVs) in the consumer.
 *
 * If a future VKD3D-Proton release implements either feature natively, both hooks detect native
 * success and pass straight through.
 */

#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS
#include <windows.h>
#include <winternl.h>
#include <d3d12.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>
#include <wchar.h>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif

/* ---- Exported D3D12 function pointer types ---- */
typedef HRESULT (WINAPI *PFN_D3D12CreateDevice)(
    IUnknown *, D3D_FEATURE_LEVEL, REFIID, void **);
typedef HRESULT (WINAPI *PFN_D3D12GetDebugInterface)(REFIID, void **);
typedef HRESULT (WINAPI *PFN_D3D12SerializeRootSignature)(
    const D3D12_ROOT_SIGNATURE_DESC *, D3D_ROOT_SIGNATURE_VERSION, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *PFN_D3D12SerializeVersionedRootSignature)(
    const D3D12_VERSIONED_ROOT_SIGNATURE_DESC *, ID3DBlob **, ID3DBlob **);
typedef HRESULT (WINAPI *PFN_D3D12CreateRootSignatureDeserializer)(
    LPCVOID, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *PFN_D3D12CreateVersionedRootSignatureDeserializer)(
    LPCVOID, SIZE_T, REFIID, void **);
typedef HRESULT (WINAPI *PFN_D3D12EnableExperimentalFeatures)(
    UINT, const IID *, void *, UINT *);
typedef HRESULT (WINAPI *PFN_D3D12GetInterface)(REFCLSID, REFIID, void **);

/* ---- COM vtable method pointer types ---- */
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(IUnknown *);

typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCommandQueue)(
    ID3D12Device *, const D3D12_COMMAND_QUEUE_DESC *, REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCommandList)(
    ID3D12Device *, UINT, D3D12_COMMAND_LIST_TYPE, ID3D12CommandAllocator *,
    ID3D12PipelineState *, REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCommandList1)(
    ID3D12Device4 *, UINT, D3D12_COMMAND_LIST_TYPE, D3D12_COMMAND_LIST_FLAGS,
    REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCommittedResource)(
    ID3D12Device *, const D3D12_HEAP_PROPERTIES *, D3D12_HEAP_FLAGS,
    const D3D12_RESOURCE_DESC *, D3D12_RESOURCE_STATES,
    const D3D12_CLEAR_VALUE *, REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCommittedResource1)(
    ID3D12Device4 *, const D3D12_HEAP_PROPERTIES *, D3D12_HEAP_FLAGS,
    const D3D12_RESOURCE_DESC *, D3D12_RESOURCE_STATES,
    const D3D12_CLEAR_VALUE *, ID3D12ProtectedResourceSession *, REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCommittedResource2)(
    ID3D12Device8 *, const D3D12_HEAP_PROPERTIES *, D3D12_HEAP_FLAGS,
    const D3D12_RESOURCE_DESC1 *, D3D12_RESOURCE_STATES,
    const D3D12_CLEAR_VALUE *, ID3D12ProtectedResourceSession *, REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateSharedHandle)(
    ID3D12Device *, ID3D12DeviceChild *, const SECURITY_ATTRIBUTES *,
    DWORD, LPCWSTR, HANDLE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OpenSharedHandle)(
    ID3D12Device *, HANDLE, REFIID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OpenSharedHandleByName)(
    ID3D12Device *, LPCWSTR, DWORD, HANDLE *);

typedef HRESULT (STDMETHODCALLTYPE *PFN_CmdClose)(ID3D12GraphicsCommandList *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CmdReset)(
    ID3D12GraphicsCommandList *, ID3D12CommandAllocator *, ID3D12PipelineState *);
typedef void (STDMETHODCALLTYPE *PFN_Dispatch)(
    ID3D12GraphicsCommandList *, UINT, UINT, UINT);
typedef void (STDMETHODCALLTYPE *PFN_CopyBufferRegion)(
    ID3D12GraphicsCommandList *, ID3D12Resource *, UINT64,
    ID3D12Resource *, UINT64, UINT64);
typedef void (STDMETHODCALLTYPE *PFN_CopyResource)(
    ID3D12GraphicsCommandList *, ID3D12Resource *, ID3D12Resource *);
typedef void (STDMETHODCALLTYPE *PFN_ResourceBarrier)(
    ID3D12GraphicsCommandList *, UINT, const D3D12_RESOURCE_BARRIER *);

typedef void (STDMETHODCALLTYPE *PFN_ExecuteCommandLists)(
    ID3D12CommandQueue *, UINT, ID3D12CommandList *const *);

/* ---- Wine D3DKMT named-handle openers ---- */
typedef struct {
    DWORD dwDesiredAccess;
    OBJECT_ATTRIBUTES *pObjAttrib;
    HANDLE hNtHandle;
} KMT_OPEN_NT_FROM_NAME;

typedef NTSTATUS (WINAPI *PFN_KmtOpenNtFromName)(KMT_OPEN_NT_FROM_NAME *);

/* ---- Cross-process shared buffer transport metadata (identical ABI on x86 & x64) ---- */
#define CRYSTAL_SBM_MAGIC     0x58425546u /* 'XBUF' */
#define CRYSTAL_SBM_VERSION   2u
#define CRYSTAL_SBM_MAX_BYTES (256ULL * 1024ULL * 1024ULL)
#define DIRTY_RING_SLOTS      16u
#define BUCKET_COUNT          2048u
#define SYNC_RING_SLOTS       8u
#define MAX_PENDING_HANDLES   128u
#define MAX_EXEC_LISTS_SAFE   0x0FFFFFFFu

typedef struct {
    volatile LONG seq;
    uint32_t min_row;
    uint32_t max_row;
    uint32_t pad;
    uint64_t gpu_fence_val;
} CrystalDirtySlot;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t byte_size;
    uint32_t tex_width;
    uint32_t tex_height;
    uint32_t owner_pid;
    uint32_t resource_flags;
    volatile uint64_t gpu_fence_val;
    volatile LONG write_seq;
    uint32_t reserved;
    CrystalDirtySlot ring[DIRTY_RING_SLOTS];
} CrystalSharedBufMeta;

_Static_assert(sizeof(CrystalDirtySlot) == 24, "CrystalDirtySlot ABI mismatch");
_Static_assert(sizeof(CrystalSharedBufMeta) == 432, "CrystalSharedBufMeta ABI mismatch");

typedef struct ProducerBuf {
    ID3D12Resource *buf;            /* key (not AddRef'd) */
    ID3D12Device *dev;              /* non-owning parent device */
    ID3D12Resource *tex;            /* owned companion shared R8_UINT TEXTURE2D */
    uint64_t byte_size;
    uint32_t tex_width;
    uint32_t tex_height;
    uint32_t resource_flags;
    D3D12_RESOURCE_STATES cur_state;
    HANDLE shm_handle;
    CrystalSharedBufMeta *shm_meta;
    LONG local_write_seq;
    uint64_t local_fence_val;
    struct ProducerBuf *next;
} ProducerBuf;

typedef struct DirtyRange {
    ID3D12Resource *buf_key;
    uint32_t min_row;
    uint32_t max_row;
    D3D12_RESOURCE_STATES end_state;
    BOOL has_end_state;
    struct DirtyRange *next;
} DirtyRange;

typedef struct CmdResState {
    ID3D12Resource *buf_key;
    D3D12_RESOURCE_STATES cur_state;
    BOOL touched_uav;
    struct CmdResState *next;
} CmdResState;

typedef struct CmdListTrack {
    ID3D12GraphicsCommandList *list; /* key (not AddRef'd) */
    D3D12_COMMAND_LIST_TYPE type;
    BOOL saw_dispatch;
    CmdResState *states;
    DirtyRange *recording;
    DirtyRange *pending_submit;
    struct CmdListTrack *next;
} CmdListTrack;

typedef struct PendingHandle {
    HANDLE nt_handle;
    HANDLE shm_handle;
    CrystalSharedBufMeta *shm_meta;
} PendingHandle;

typedef struct ConsumerBuf {
    ID3D12Resource *real_buf;       /* key (not AddRef'd) */
    ID3D12Device *dev;              /* non-owning parent device */
    ID3D12Resource *tex;            /* owned imported shared R8_UINT TEXTURE2D */
    HANDLE shm_handle;
    CrystalSharedBufMeta *shm_meta;
    uint64_t byte_size;
    uint32_t tex_width;
    uint32_t tex_height;
    uint32_t owner_pid;
    LONG last_copied_seq;
    ID3D12CommandQueue *last_sync_queue;
    ID3D12Fence *last_sync_fence;   /* AddRef'd ring fence of last copy queue */
    UINT64 last_sync_val;
    struct ConsumerBuf *hash_next;
    struct ConsumerBuf *all_prev;
    struct ConsumerBuf *all_next;
} ConsumerBuf;

typedef struct SyncSlot {
    ID3D12CommandAllocator *alloc;
    ID3D12GraphicsCommandList *list;
    UINT64 fence_val;
} SyncSlot;

typedef struct QueueTrack {
    ID3D12CommandQueue *queue;      /* key (not AddRef'd) */
    ID3D12Device *dev;              /* non-owning parent device */
    D3D12_COMMAND_LIST_TYPE type;
    BOOL ring_init;
    BOOL ring_failed;
    SyncSlot slots[SYNC_RING_SLOTS];
    UINT cursor;
    ID3D12Fence *fence;
    HANDLE fence_event;
    UINT64 next_fence_val;
    struct QueueTrack *next;
} QueueTrack;

typedef struct ProdFenceEntry {
    ID3D12Device *dev;
    ID3D12Fence *fence;
    HANDLE shared_handle;
    uint64_t next_val;
    BOOL tried;
    struct ProdFenceEntry *next;
} ProdFenceEntry;

typedef struct ConsFenceEntry {
    ID3D12Device *dev;
    DWORD owner_pid;
    ID3D12Fence *fence;
    struct ConsFenceEntry *next;
} ConsFenceEntry;

/* ---- Global state ---- */
static HMODULE g_real_d3d12 = NULL;
static PFN_KmtOpenNtFromName g_open_res = NULL;
static PFN_KmtOpenNtFromName g_open_sync = NULL;
static INIT_ONCE g_init_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_lock;

static PFN_CreateCommandQueue       g_orig_create_queue = NULL;
static PFN_CreateCommandList        g_orig_create_list = NULL;
static PFN_CreateCommandList1       g_orig_create_list1 = NULL;
static PFN_CreateCommittedResource  g_orig_create_committed = NULL;
static PFN_CreateCommittedResource1 g_orig_create_committed1 = NULL;
static PFN_CreateCommittedResource2 g_orig_create_committed2 = NULL;
static PFN_CreateSharedHandle       g_orig_create_shared = NULL;
static PFN_OpenSharedHandle         g_orig_open_shared = NULL;
static PFN_OpenSharedHandleByName   g_orig_open_by_name = NULL;

static PFN_Release          g_orig_res_release = NULL;
static PFN_Release          g_orig_cmd_release = NULL;
static PFN_CmdClose         g_orig_cmd_close = NULL;
static PFN_CmdReset         g_orig_cmd_reset = NULL;
static PFN_Dispatch         g_orig_dispatch = NULL;
static PFN_CopyBufferRegion g_orig_copy_buf_region = NULL;
static PFN_CopyResource     g_orig_copy_resource = NULL;
static PFN_ResourceBarrier  g_orig_res_barrier = NULL;

static PFN_Release             g_orig_queue_release = NULL;
static PFN_ExecuteCommandLists g_orig_execute_lists = NULL;

static ProducerBuf  *g_prod_buckets[BUCKET_COUNT];
static volatile LONG g_prod_count = 0;

static ConsumerBuf  *g_cons_buckets[BUCKET_COUNT];
static ConsumerBuf  *g_cons_head = NULL;
static volatile LONG g_cons_count = 0;

static CmdListTrack *g_cmd_buckets[BUCKET_COUNT];
static QueueTrack   *g_queue_head = NULL;

static PendingHandle g_pending[MAX_PENDING_HANDLES];
static UINT          g_pending_count = 0;

static ProdFenceEntry *g_prod_fences = NULL;
static ConsFenceEntry *g_cons_fences = NULL;

static HRESULT STDMETHODCALLTYPE hook_OpenSharedHandleByName(
    ID3D12Device *self, LPCWSTR name, DWORD access, HANDLE *out_handle);

static inline UINT ptr_bucket(const void *p) {
    uintptr_t v = (uintptr_t)p;
    v ^= (v >> 16);
    v *= (uintptr_t)0x45D9F3Bu;
    v ^= (v >> 16);
    return (UINT)(v & (BUCKET_COUNT - 1u));
}

static void *xalloc(SIZE_T n) {
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n);
}

static void xfree(void *p) {
    if (p) {
        HeapFree(GetProcessHeap(), 0, p);
    }
}

static inline void *load_sym(HMODULE m, const char *name) {
    return m ? (void *)(uintptr_t)GetProcAddress(m, name) : NULL;
}

/* Build an owner-only SECURITY_DESCRIPTOR granting access solely to the current process token user. */
typedef struct OwnerSecurityAttr {
    SECURITY_ATTRIBUTES sa;
    SECURITY_DESCRIPTOR sd;
    PACL acl;
    BYTE *token_user_buf;
    BOOL valid;
} OwnerSecurityAttr;

static void init_owner_security(OwnerSecurityAttr *osa) {
    ZeroMemory(osa, sizeof(*osa));
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) || !tok) {
        return;
    }
    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &needed);
    if (needed == 0 || needed > 4096u) {
        CloseHandle(tok);
        return;
    }
    osa->token_user_buf = (BYTE *)xalloc(needed);
    if (!osa->token_user_buf) {
        CloseHandle(tok);
        return;
    }
    if (!GetTokenInformation(tok, TokenUser, osa->token_user_buf, needed, &needed)) {
        CloseHandle(tok);
        xfree(osa->token_user_buf);
        osa->token_user_buf = NULL;
        return;
    }
    CloseHandle(tok);

    TOKEN_USER *tu = (TOKEN_USER *)osa->token_user_buf;
    PSID sid = tu->User.Sid;
    if (!sid || !IsValidSid(sid)) {
        xfree(osa->token_user_buf);
        osa->token_user_buf = NULL;
        return;
    }
    DWORD sid_len = GetLengthSid(sid);
    DWORD acl_len = (DWORD)(sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + sid_len);
    acl_len = (acl_len + 3u) & ~3u;
    osa->acl = (PACL)xalloc(acl_len);
    if (!osa->acl) {
        xfree(osa->token_user_buf);
        osa->token_user_buf = NULL;
        return;
    }
    if (!InitializeAcl(osa->acl, acl_len, ACL_REVISION) ||
        !AddAccessAllowedAce(osa->acl, ACL_REVISION, GENERIC_ALL | STANDARD_RIGHTS_ALL, sid) ||
        !InitializeSecurityDescriptor(&osa->sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&osa->sd, TRUE, osa->acl, FALSE)) {
        xfree(osa->acl);
        xfree(osa->token_user_buf);
        osa->acl = NULL;
        osa->token_user_buf = NULL;
        return;
    }
    osa->sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    osa->sa.lpSecurityDescriptor = &osa->sd;
    osa->sa.bInheritHandle = FALSE;
    osa->valid = TRUE;
}

static void free_owner_security(OwnerSecurityAttr *osa) {
    if (osa->acl) {
        xfree(osa->acl);
        osa->acl = NULL;
    }
    if (osa->token_user_buf) {
        xfree(osa->token_user_buf);
        osa->token_user_buf = NULL;
    }
    osa->valid = FALSE;
}

static BOOL ensure_prod_sync_fence(
    ID3D12Device *dev,
    ID3D12Fence **out_fence,
    uint64_t *out_next_val,
    BOOL advance_val
) {
    if (out_fence) {
        *out_fence = NULL;
    }
    if (out_next_val) {
        *out_next_val = 0;
    }
    if (!dev || !g_orig_create_shared) {
        return FALSE;
    }

    EnterCriticalSection(&g_lock);
    ProdFenceEntry *pe = NULL;
    for (ProdFenceEntry *it = g_prod_fences; it; it = it->next) {
        if (it->dev == dev) {
            pe = it;
            break;
        }
    }
    if (pe && pe->tried) {
        if (pe->fence) {
            ID3D12Fence_AddRef(pe->fence);
            if (out_fence) {
                *out_fence = pe->fence;
            }
            if (advance_val) {
                pe->next_val++;
            }
            if (out_next_val) {
                *out_next_val = pe->next_val;
            }
            LeaveCriticalSection(&g_lock);
            return TRUE;
        }
        LeaveCriticalSection(&g_lock);
        return FALSE;
    }
    if (!pe) {
        pe = (ProdFenceEntry *)xalloc(sizeof(ProdFenceEntry));
        if (!pe) {
            LeaveCriticalSection(&g_lock);
            return FALSE;
        }
        pe->dev = dev;
        pe->next = g_prod_fences;
        g_prod_fences = pe;
    }
    pe->tried = TRUE;
    LeaveCriticalSection(&g_lock);

    ID3D12Fence *fence = NULL;
    HANDLE h = NULL;
    HRESULT hr = ID3D12Device_CreateFence(
        dev, 0, D3D12_FENCE_FLAG_SHARED, &IID_ID3D12Fence, (void **)&fence);
    if (SUCCEEDED(hr) && fence) {
        WCHAR fname[128];
        int n = _snwprintf(
            fname, 128, L"Local\\CrystalSBM_Fence_%lu_%p",
            (unsigned long)GetCurrentProcessId(), (void *)dev);
        /* Also register the canonical per-PID fence alias if first device in process. */
        WCHAR pid_fname[128];
        int np = _snwprintf(
            pid_fname, 128, L"Local\\CrystalSBM_Fence_%lu",
            (unsigned long)GetCurrentProcessId());
        if (n > 0 && n < 128 && np > 0 && np < 128) {
            OwnerSecurityAttr osa;
            init_owner_security(&osa);
            SECURITY_ATTRIBUTES *psa = osa.valid ? &osa.sa : NULL;
            hr = g_orig_create_shared(
                dev, (ID3D12DeviceChild *)fence, psa, GENERIC_ALL, pid_fname, &h);
            if (FAILED(hr) || !h) {
                h = NULL;
                hr = g_orig_create_shared(
                    dev, (ID3D12DeviceChild *)fence, psa, GENERIC_ALL, fname, &h);
            }
            free_owner_security(&osa);
        } else {
            hr = E_INVALIDARG;
        }
        if (FAILED(hr) || !h) {
            ID3D12Fence_Release(fence);
            fence = NULL;
            h = NULL;
        }
    }

    EnterCriticalSection(&g_lock);
    for (ProdFenceEntry *it = g_prod_fences; it; it = it->next) {
        if (it->dev == dev) {
            it->fence = fence;
            it->shared_handle = h;
            if (fence) {
                ID3D12Fence_AddRef(fence);
                if (out_fence) {
                    *out_fence = fence;
                }
                if (advance_val) {
                    it->next_val++;
                }
                if (out_next_val) {
                    *out_next_val = it->next_val;
                }
                LeaveCriticalSection(&g_lock);
                return TRUE;
            }
            break;
        }
    }
    LeaveCriticalSection(&g_lock);
    return FALSE;
}

static ID3D12Fence *ensure_cons_sync_fence(ID3D12Device *dev, DWORD owner_pid) {
    if (!dev || owner_pid == 0 || !g_orig_open_shared) {
        return NULL;
    }
    EnterCriticalSection(&g_lock);
    for (ConsFenceEntry *it = g_cons_fences; it; it = it->next) {
        if (it->dev == dev && it->owner_pid == owner_pid && it->fence) {
            ID3D12Fence_AddRef(it->fence);
            ID3D12Fence *f = it->fence;
            LeaveCriticalSection(&g_lock);
            return f;
        }
    }
    LeaveCriticalSection(&g_lock);

    WCHAR fname[128];
    int n = _snwprintf(fname, 128, L"Local\\CrystalSBM_Fence_%lu", (unsigned long)owner_pid);
    if (n <= 0 || n >= 128) {
        return NULL;
    }

    HANDLE h = NULL;
    ID3D12Fence *fence = NULL;
    if (SUCCEEDED(hook_OpenSharedHandleByName(dev, fname, GENERIC_ALL, &h)) && h) {
        if (FAILED(g_orig_open_shared(dev, h, &IID_ID3D12Fence, (void **)&fence))) {
            fence = NULL;
        }
        CloseHandle(h);
    }

    if (!fence) {
        return NULL;
    }

    ID3D12Fence *extra_release = NULL;
    EnterCriticalSection(&g_lock);
    ConsFenceEntry *existing = NULL;
    for (ConsFenceEntry *it = g_cons_fences; it; it = it->next) {
        if (it->dev == dev && it->owner_pid == owner_pid) {
            existing = it;
            break;
        }
    }
    if (existing && existing->fence) {
        extra_release = fence;
        fence = existing->fence;
        ID3D12Fence_AddRef(fence);
    } else {
        if (!existing) {
            existing = (ConsFenceEntry *)xalloc(sizeof(ConsFenceEntry));
            if (existing) {
                existing->dev = dev;
                existing->owner_pid = owner_pid;
                existing->next = g_cons_fences;
                g_cons_fences = existing;
            }
        }
        if (existing) {
            existing->fence = fence;
            ID3D12Fence_AddRef(fence);
        }
    }
    LeaveCriticalSection(&g_lock);

    if (extra_release) {
        ID3D12Fence_Release(extra_release);
    }
    return fence;
}

static void evict_device_fences_if_unused_locked(ID3D12Device *dev) {
    if (!dev) {
        return;
    }
    for (QueueTrack *qt = g_queue_head; qt; qt = qt->next) {
        if (qt->dev == dev) {
            return;
        }
    }
    for (ConsumerBuf *cb = g_cons_head; cb; cb = cb->all_next) {
        if (cb->dev == dev) {
            return;
        }
    }
    for (UINT b = 0; b < BUCKET_COUNT; ++b) {
        for (ProducerBuf *pb = g_prod_buckets[b]; pb; pb = pb->next) {
            if (pb->dev == dev) {
                return;
            }
        }
    }

    ProdFenceEntry **pp = &g_prod_fences;
    while (*pp) {
        if ((*pp)->dev == dev) {
            ProdFenceEntry *v = *pp;
            *pp = v->next;
            if (v->fence) {
                ID3D12Fence_Release(v->fence);
            }
            if (v->shared_handle) {
                CloseHandle(v->shared_handle);
            }
            xfree(v);
        } else {
            pp = &(*pp)->next;
        }
    }

    ConsFenceEntry **cp = &g_cons_fences;
    while (*cp) {
        if ((*cp)->dev == dev) {
            ConsFenceEntry *v = *cp;
            *cp = v->next;
            if (v->fence) {
                ID3D12Fence_Release(v->fence);
            }
            xfree(v);
        } else {
            cp = &(*cp)->next;
        }
    }
}

static BOOL CALLBACK init_shim_once(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;

    InitializeCriticalSection(&g_lock);

    WCHAR sysdir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysdir, MAX_PATH);
    if (n > 0 && n < MAX_PATH - 16) {
        WCHAR full_d3d12[MAX_PATH];
        int n1 = _snwprintf(full_d3d12, MAX_PATH, L"%ls\\d3d12.dll", sysdir);
        if (n1 > 0 && n1 < MAX_PATH) {
            g_real_d3d12 = LoadLibraryExW(full_d3d12, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        }

        HMODULE gdi = LoadLibraryExW(L"gdi32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!gdi) {
            WCHAR full_gdi[MAX_PATH];
            int n2 = _snwprintf(full_gdi, MAX_PATH, L"%ls\\gdi32.dll", sysdir);
            if (n2 > 0 && n2 < MAX_PATH) {
                gdi = LoadLibraryExW(full_gdi, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
            }
        }
        if (gdi) {
            g_open_res = (PFN_KmtOpenNtFromName)load_sym(
                gdi, "D3DKMTOpenNtHandleFromName");
            g_open_sync = (PFN_KmtOpenNtFromName)load_sym(
                gdi, "D3DKMTOpenSyncObjectNtHandleFromName");
        }
    }
    return TRUE;
}

static HMODULE real_d3d12(void) {
    InitOnceExecuteOnce(&g_init_once, init_shim_once, NULL, NULL);
    return g_real_d3d12;
}

static void patch_vtbl_slot(void **vtbl, UINT idx, void *hook_fn, void **orig_out) {
    if (!vtbl || !hook_fn) {
        return;
    }
    void **slot = &vtbl[idx];
    void *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (cur == hook_fn) {
        return;
    }
    MEMORY_BASIC_INFORMATION mbi;
    ZeroMemory(&mbi, sizeof(mbi));
    DWORD target_prot = PAGE_READWRITE;
    if (VirtualQuery(slot, &mbi, sizeof(mbi)) != 0 && (mbi.Protect & 0xF0u) != 0) {
        /* Preserve PAGE_EXECUTE if a module merged its vtable into an executable page. */
        target_prot = PAGE_EXECUTE_READWRITE;
    }
    DWORD old_prot = 0;
    if (VirtualProtect(slot, sizeof(void *), target_prot, &old_prot)) {
        if (orig_out && !*orig_out) {
            *orig_out = cur;
        }
        __atomic_store_n(slot, hook_fn, __ATOMIC_RELEASE);
        VirtualProtect(slot, sizeof(void *), old_prot, &old_prot);
    }
}

/* ---- Helpers for shared buffer geometry & collision-free naming ---- */

static BOOL compute_transport_dims(uint64_t byte_size, uint32_t *out_w, uint32_t *out_h) {
    if (byte_size == 0 || byte_size > CRYSTAL_SBM_MAX_BYTES) {
        return FALSE;
    }
    if (byte_size <= 4096ULL) {
        uint32_t w = (uint32_t)((byte_size + 255ULL) & ~255ULL);
        if (w < 256u) {
            w = 256u;
        }
        *out_w = w;
        *out_h = 1u;
        return TRUE;
    }
    if (byte_size <= 64ULL * 1024ULL * 1024ULL) {
        *out_w = 4096u;
        *out_h = (uint32_t)((byte_size + 4095ULL) / 4096ULL);
        return *out_h <= 16384u;
    }
    *out_w = 16384u;
    *out_h = (uint32_t)((byte_size + 16383ULL) / 16384ULL);
    return *out_h <= 16384u;
}

static BOOL make_meta_name(LPCWSTR orig_name, WCHAR out[MAX_PATH]) {
    if (!orig_name || !orig_name[0]) {
        return FALSE;
    }
    static const WCHAR hex_digits[16] = {
        L'0', L'1', L'2', L'3', L'4', L'5', L'6', L'7',
        L'8', L'9', L'A', L'B', L'C', L'D', L'E', L'F'
    };
    LPCWSTR s = orig_name;
    LPCWSTR prefix = L"Local\\CrystalSBM_R_";
    if (_wcsnicmp(s, L"Local\\", 6) == 0) {
        s += 6;
        prefix = L"Local\\CrystalSBM_L_";
    } else if (_wcsnicmp(s, L"Global\\", 7) == 0) {
        s += 7;
        prefix = L"Local\\CrystalSBM_G_";
    }
    if (!*s) {
        return FALSE;
    }

    size_t pos = 0;
    for (size_t i = 0; prefix[i]; ++i) {
        if (pos >= MAX_PATH - 1) {
            return FALSE;
        }
        out[pos++] = prefix[i];
    }
    for (; *s; ++s) {
        WCHAR c = *s;
        BOOL safe_alnum =
            (c >= L'0' && c <= L'9') ||
            (c >= L'A' && c <= L'Z') ||
            (c >= L'a' && c <= L'z') ||
            c == L'-' || c == L'.';
        if (safe_alnum) {
            if (pos >= MAX_PATH - 1) {
                return FALSE;
            }
            out[pos++] = c;
        } else {
            if (pos + 5 >= MAX_PATH) {
                return FALSE;
            }
            uint16_t u = (uint16_t)c;
            out[pos++] = L'_';
            out[pos++] = hex_digits[(u >> 12) & 0xFu];
            out[pos++] = hex_digits[(u >> 8) & 0xFu];
            out[pos++] = hex_digits[(u >> 4) & 0xFu];
            out[pos++] = hex_digits[u & 0xFu];
        }
    }
    out[pos] = 0;
    return TRUE;
}

static void emit_copy_rows_buf_to_tex(
    ID3D12GraphicsCommandList *list,
    ID3D12Resource *tex,
    ID3D12Resource *buf,
    uint64_t byte_size,
    uint32_t tex_w,
    uint32_t tex_h,
    uint32_t r0,
    uint32_t r1
) {
    if (tex_w == 0 || tex_h == 0 || r0 >= tex_h) {
        return;
    }
    if (r1 > tex_h) {
        r1 = tex_h;
    }
    if (r0 >= r1) {
        return;
    }

    uint64_t full_rows_total = byte_size / tex_w;
    uint32_t rem = (uint32_t)(byte_size % tex_w);
    uint32_t full_end = (r1 <= (uint32_t)full_rows_total) ? r1 : (uint32_t)full_rows_total;

    if (r0 < full_end) {
        D3D12_TEXTURE_COPY_LOCATION dst;
        D3D12_TEXTURE_COPY_LOCATION src;
        ZeroMemory(&dst, sizeof(dst));
        ZeroMemory(&src, sizeof(src));
        dst.pResource = tex;
        dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
        dst.SubresourceIndex = 0;

        src.pResource = buf;
        src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
        src.PlacedFootprint.Offset = (UINT64)r0 * (UINT64)tex_w;
        src.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8_UINT;
        src.PlacedFootprint.Footprint.Width = tex_w;
        src.PlacedFootprint.Footprint.Height = full_end - r0;
        src.PlacedFootprint.Footprint.Depth = 1;
        src.PlacedFootprint.Footprint.RowPitch = tex_w;

        ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, r0, 0, &src, NULL);
    }

    if (rem > 0 && r1 == tex_h) {
        uint32_t last_row = tex_h - 1u;
        uint32_t pitch = (rem + 255u) & ~255u;
        if (pitch < 256u) {
            pitch = 256u;
        }
        D3D12_TEXTURE_COPY_LOCATION dst;
        D3D12_TEXTURE_COPY_LOCATION src;
        ZeroMemory(&dst, sizeof(dst));
        ZeroMemory(&src, sizeof(src));
        dst.pResource = tex;
        dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
        dst.SubresourceIndex = 0;

        src.pResource = buf;
        src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
        src.PlacedFootprint.Offset = (UINT64)last_row * (UINT64)tex_w;
        src.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8_UINT;
        src.PlacedFootprint.Footprint.Width = rem;
        src.PlacedFootprint.Footprint.Height = 1;
        src.PlacedFootprint.Footprint.Depth = 1;
        src.PlacedFootprint.Footprint.RowPitch = pitch;

        ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, last_row, 0, &src, NULL);
    }
}

static void emit_copy_rows_tex_to_buf(
    ID3D12GraphicsCommandList *list,
    ID3D12Resource *buf,
    ID3D12Resource *tex,
    uint64_t byte_size,
    uint32_t tex_w,
    uint32_t tex_h,
    uint32_t r0,
    uint32_t r1
) {
    if (tex_w == 0 || tex_h == 0 || r0 >= tex_h) {
        return;
    }
    if (r1 > tex_h) {
        r1 = tex_h;
    }
    if (r0 >= r1) {
        return;
    }

    uint64_t full_rows_total = byte_size / tex_w;
    uint32_t rem = (uint32_t)(byte_size % tex_w);
    uint32_t full_end = (r1 <= (uint32_t)full_rows_total) ? r1 : (uint32_t)full_rows_total;

    if (r0 < full_end) {
        D3D12_TEXTURE_COPY_LOCATION dst;
        D3D12_TEXTURE_COPY_LOCATION src;
        D3D12_BOX box;
        ZeroMemory(&dst, sizeof(dst));
        ZeroMemory(&src, sizeof(src));

        dst.pResource = buf;
        dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
        dst.PlacedFootprint.Offset = (UINT64)r0 * (UINT64)tex_w;
        dst.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8_UINT;
        dst.PlacedFootprint.Footprint.Width = tex_w;
        dst.PlacedFootprint.Footprint.Height = full_end - r0;
        dst.PlacedFootprint.Footprint.Depth = 1;
        dst.PlacedFootprint.Footprint.RowPitch = tex_w;

        src.pResource = tex;
        src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
        src.SubresourceIndex = 0;

        box.left = 0;
        box.top = r0;
        box.front = 0;
        box.right = tex_w;
        box.bottom = full_end;
        box.back = 1;

        ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, 0, 0, &src, &box);
    }

    if (rem > 0 && r1 == tex_h) {
        uint32_t last_row = tex_h - 1u;
        uint32_t pitch = (rem + 255u) & ~255u;
        if (pitch < 256u) {
            pitch = 256u;
        }
        D3D12_TEXTURE_COPY_LOCATION dst;
        D3D12_TEXTURE_COPY_LOCATION src;
        D3D12_BOX box;
        ZeroMemory(&dst, sizeof(dst));
        ZeroMemory(&src, sizeof(src));

        dst.pResource = buf;
        dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
        dst.PlacedFootprint.Offset = (UINT64)last_row * (UINT64)tex_w;
        dst.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8_UINT;
        dst.PlacedFootprint.Footprint.Width = rem;
        dst.PlacedFootprint.Footprint.Height = 1;
        dst.PlacedFootprint.Footprint.Depth = 1;
        dst.PlacedFootprint.Footprint.RowPitch = pitch;

        src.pResource = tex;
        src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
        src.SubresourceIndex = 0;

        box.left = 0;
        box.top = last_row;
        box.front = 0;
        box.right = rem;
        box.bottom = last_row + 1u;
        box.back = 1;

        ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, 0, 0, &src, &box);
    }
}

/* ---- Lookup & state helpers (caller holds g_lock) ---- */

static ProducerBuf *find_prod_locked(ID3D12Resource *buf) {
    ProducerBuf *p = g_prod_buckets[ptr_bucket(buf)];
    while (p) {
        if (p->buf == buf) {
            return p;
        }
        p = p->next;
    }
    return NULL;
}

static CmdListTrack *find_cmd_locked(ID3D12GraphicsCommandList *list) {
    CmdListTrack *c = g_cmd_buckets[ptr_bucket(list)];
    while (c) {
        if (c->list == list) {
            return c;
        }
        c = c->next;
    }
    return NULL;
}

static CmdListTrack *ensure_cmd_locked(
    ID3D12GraphicsCommandList *list,
    D3D12_COMMAND_LIST_TYPE default_type
) {
    CmdListTrack *ct = find_cmd_locked(list);
    if (!ct) {
        ct = (CmdListTrack *)xalloc(sizeof(CmdListTrack));
        if (!ct) {
            return NULL;
        }
        ct->list = list;
        ct->type = default_type;
        UINT b = ptr_bucket(list);
        ct->next = g_cmd_buckets[b];
        g_cmd_buckets[b] = ct;
    }
    return ct;
}

static void free_dirty_list(DirtyRange *head) {
    while (head) {
        DirtyRange *n = head->next;
        xfree(head);
        head = n;
    }
}

static void free_cmd_states(CmdResState *head) {
    while (head) {
        CmdResState *n = head->next;
        xfree(head);
        head = n;
    }
}

static void purge_buf_from_dirty_list(DirtyRange **head, ID3D12Resource *buf_key) {
    while (*head) {
        if ((*head)->buf_key == buf_key) {
            DirtyRange *victim = *head;
            *head = victim->next;
            xfree(victim);
        } else {
            head = &(*head)->next;
        }
    }
}

static void purge_buf_from_cmd_states(CmdResState **head, ID3D12Resource *buf_key) {
    while (*head) {
        if ((*head)->buf_key == buf_key) {
            CmdResState *victim = *head;
            *head = victim->next;
            xfree(victim);
        } else {
            head = &(*head)->next;
        }
    }
}

static void purge_buf_from_all_cmdlists_locked(ID3D12Resource *buf_key) {
    for (UINT b = 0; b < BUCKET_COUNT; ++b) {
        for (CmdListTrack *ct = g_cmd_buckets[b]; ct; ct = ct->next) {
            purge_buf_from_dirty_list(&ct->recording, buf_key);
            purge_buf_from_dirty_list(&ct->pending_submit, buf_key);
            purge_buf_from_cmd_states(&ct->states, buf_key);
        }
    }
}

static CmdResState *ensure_cmd_res_state_locked(
    CmdListTrack *ct,
    ProducerBuf *pb
) {
    for (CmdResState *s = ct->states; s; s = s->next) {
        if (s->buf_key == pb->buf) {
            return s;
        }
    }
    CmdResState *s = (CmdResState *)xalloc(sizeof(CmdResState));
    if (!s) {
        return NULL;
    }
    s->buf_key = pb->buf;
    s->cur_state = pb->cur_state;
    s->touched_uav = ((pb->cur_state & D3D12_RESOURCE_STATE_UNORDERED_ACCESS) != 0);
    s->next = ct->states;
    ct->states = s;
    return s;
}

static void add_dirty_locked(
    ID3D12GraphicsCommandList *list,
    ID3D12Resource *buf_key,
    uint32_t r0,
    uint32_t r1
) {
    if (r0 >= r1) {
        return;
    }
    CmdListTrack *ct = ensure_cmd_locked(list, D3D12_COMMAND_LIST_TYPE_DIRECT);
    if (!ct) {
        return;
    }
    for (DirtyRange *d = ct->recording; d; d = d->next) {
        if (d->buf_key == buf_key) {
            if (r0 < d->min_row) {
                d->min_row = r0;
            }
            if (r1 > d->max_row) {
                d->max_row = r1;
            }
            return;
        }
    }
    DirtyRange *d = (DirtyRange *)xalloc(sizeof(DirtyRange));
    if (!d) {
        return;
    }
    d->buf_key = buf_key;
    d->min_row = r0;
    d->max_row = r1;
    d->next = ct->recording;
    ct->recording = d;
}

static QueueTrack *find_queue_locked(ID3D12CommandQueue *queue) {
    for (QueueTrack *q = g_queue_head; q; q = q->next) {
        if (q->queue == queue) {
            return q;
        }
    }
    return NULL;
}

/* ---- Resource Release hook ---- */

static ULONG STDMETHODCALLTYPE hook_ResourceRelease(IUnknown *self) {
    ULONG rc = g_orig_res_release(self);
    if (rc != 0) {
        return rc;
    }
    if (g_prod_count == 0 && g_cons_count == 0) {
        return 0;
    }

    ID3D12Resource *tex_to_release = NULL;
    ID3D12Fence *fence_to_release = NULL;
    HANDLE shm_to_close = NULL;
    CrystalSharedBufMeta *view_to_unmap = NULL;
    ID3D12Device *parent_dev = NULL;

    EnterCriticalSection(&g_lock);
    if (g_prod_count > 0) {
        UINT b = ptr_bucket(self);
        ProducerBuf **pp = &g_prod_buckets[b];
        while (*pp) {
            if ((*pp)->buf == (ID3D12Resource *)self) {
                ProducerBuf *victim = *pp;
                *pp = victim->next;
                InterlockedDecrement(&g_prod_count);
                purge_buf_from_all_cmdlists_locked((ID3D12Resource *)self);
                parent_dev = victim->dev;
                tex_to_release = victim->tex;
                shm_to_close = victim->shm_handle;
                view_to_unmap = victim->shm_meta;
                xfree(victim);
                break;
            }
            pp = &(*pp)->next;
        }
    }
    if (!tex_to_release && g_cons_count > 0) {
        UINT b = ptr_bucket(self);
        ConsumerBuf **pp = &g_cons_buckets[b];
        while (*pp) {
            if ((*pp)->real_buf == (ID3D12Resource *)self) {
                ConsumerBuf *victim = *pp;
                *pp = victim->hash_next;
                if (victim->all_prev) {
                    victim->all_prev->all_next = victim->all_next;
                } else {
                    g_cons_head = victim->all_next;
                }
                if (victim->all_next) {
                    victim->all_next->all_prev = victim->all_prev;
                }
                InterlockedDecrement(&g_cons_count);
                parent_dev = victim->dev;
                tex_to_release = victim->tex;
                fence_to_release = victim->last_sync_fence;
                shm_to_close = victim->shm_handle;
                view_to_unmap = victim->shm_meta;
                xfree(victim);
                break;
            }
            pp = &(*pp)->hash_next;
        }
    }
    if (parent_dev) {
        evict_device_fences_if_unused_locked(parent_dev);
    }
    LeaveCriticalSection(&g_lock);

    if (fence_to_release) {
        ID3D12Fence_Release(fence_to_release);
    }
    if (tex_to_release) {
        ID3D12Resource_Release(tex_to_release);
    }
    if (view_to_unmap) {
        UnmapViewOfFile(view_to_unmap);
    }
    if (shm_to_close) {
        CloseHandle(shm_to_close);
    }
    return 0;
}

static void patch_resource_vtable_locked(ID3D12Resource *res) {
    if (!res) {
        return;
    }
    void **vtbl = *(void ***)res;
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12ResourceVtbl, Release) / sizeof(void *)),
        (void *)hook_ResourceRelease,
        (void **)&g_orig_res_release);
}

/* ---- Command List hooks (Producer side) ---- */

static ULONG STDMETHODCALLTYPE hook_CmdRelease(IUnknown *self) {
    ULONG rc = g_orig_cmd_release(self);
    if (rc == 0) {
        DirtyRange *r1 = NULL;
        DirtyRange *r2 = NULL;
        CmdResState *st = NULL;
        EnterCriticalSection(&g_lock);
        UINT b = ptr_bucket(self);
        CmdListTrack **pp = &g_cmd_buckets[b];
        while (*pp) {
            if ((*pp)->list == (ID3D12GraphicsCommandList *)self) {
                CmdListTrack *victim = *pp;
                *pp = victim->next;
                r1 = victim->recording;
                r2 = victim->pending_submit;
                st = victim->states;
                xfree(victim);
                break;
            }
            pp = &(*pp)->next;
        }
        LeaveCriticalSection(&g_lock);
        free_dirty_list(r1);
        free_dirty_list(r2);
        free_cmd_states(st);
    }
    return rc;
}

static HRESULT STDMETHODCALLTYPE hook_CmdReset(
    ID3D12GraphicsCommandList *self,
    ID3D12CommandAllocator *alloc,
    ID3D12PipelineState *pso
) {
    if (g_prod_count > 0) {
        DirtyRange *r1 = NULL;
        DirtyRange *r2 = NULL;
        CmdResState *st = NULL;
        EnterCriticalSection(&g_lock);
        CmdListTrack *ct = find_cmd_locked(self);
        if (ct) {
            r1 = ct->recording;
            r2 = ct->pending_submit;
            st = ct->states;
            ct->recording = NULL;
            ct->pending_submit = NULL;
            ct->states = NULL;
            ct->saw_dispatch = FALSE;
        }
        LeaveCriticalSection(&g_lock);
        free_dirty_list(r1);
        free_dirty_list(r2);
        free_cmd_states(st);
    }
    return g_orig_cmd_reset(self, alloc, pso);
}

static void STDMETHODCALLTYPE hook_Dispatch(
    ID3D12GraphicsCommandList *self,
    UINT thread_group_x,
    UINT thread_group_y,
    UINT thread_group_z
) {
    g_orig_dispatch(self, thread_group_x, thread_group_y, thread_group_z);
    if (g_prod_count == 0) {
        return;
    }
    EnterCriticalSection(&g_lock);
    CmdListTrack *ct = ensure_cmd_locked(self, D3D12_COMMAND_LIST_TYPE_DIRECT);
    if (ct) {
        ct->saw_dispatch = TRUE;
        /* Any shared UAV buffer currently in UNORDERED_ACCESS state on this list may have been written. */
        for (CmdResState *s = ct->states; s; s = s->next) {
            if ((s->cur_state & D3D12_RESOURCE_STATE_UNORDERED_ACCESS) != 0) {
                ProducerBuf *pb = find_prod_locked(s->buf_key);
                if (pb) {
                    add_dirty_locked(self, pb->buf, 0, pb->tex_height);
                }
            }
        }
    }
    LeaveCriticalSection(&g_lock);
}

static void STDMETHODCALLTYPE hook_CopyBufferRegion(
    ID3D12GraphicsCommandList *self,
    ID3D12Resource *dst,
    UINT64 dst_offset,
    ID3D12Resource *src,
    UINT64 src_offset,
    UINT64 num_bytes
) {
    g_orig_copy_buf_region(self, dst, dst_offset, src, src_offset, num_bytes);
    if (g_prod_count == 0 || !dst || num_bytes == 0) {
        return;
    }
    EnterCriticalSection(&g_lock);
    ProducerBuf *pb = find_prod_locked(dst);
    if (pb && pb->tex_width > 0) {
        uint64_t end = (UINT64_MAX - dst_offset < num_bytes)
            ? UINT64_MAX
            : (dst_offset + num_bytes);
        if (end > pb->byte_size) {
            end = pb->byte_size;
        }
        if (end > dst_offset) {
            uint32_t r0 = (uint32_t)(dst_offset / pb->tex_width);
            uint32_t r1 = (uint32_t)((end + pb->tex_width - 1u) / pb->tex_width);
            if (r1 > pb->tex_height) {
                r1 = pb->tex_height;
            }
            add_dirty_locked(self, dst, r0, r1);
        }
    }
    LeaveCriticalSection(&g_lock);
}

static void STDMETHODCALLTYPE hook_CopyResource(
    ID3D12GraphicsCommandList *self,
    ID3D12Resource *dst,
    ID3D12Resource *src
) {
    g_orig_copy_resource(self, dst, src);
    if (g_prod_count == 0 || !dst) {
        return;
    }
    EnterCriticalSection(&g_lock);
    ProducerBuf *pb = find_prod_locked(dst);
    if (pb) {
        add_dirty_locked(self, dst, 0, pb->tex_height);
    }
    LeaveCriticalSection(&g_lock);
}

static void STDMETHODCALLTYPE hook_ResourceBarrier(
    ID3D12GraphicsCommandList *self,
    UINT num_barriers,
    const D3D12_RESOURCE_BARRIER *barriers
) {
    g_orig_res_barrier(self, num_barriers, barriers);
    if (g_prod_count == 0 || num_barriers == 0 || !barriers) {
        return;
    }
    EnterCriticalSection(&g_lock);
    CmdListTrack *ct = ensure_cmd_locked(self, D3D12_COMMAND_LIST_TYPE_DIRECT);
    for (UINT i = 0; i < num_barriers; ++i) {
        const D3D12_RESOURCE_BARRIER *b = &barriers[i];
        if (b->Type == D3D12_RESOURCE_BARRIER_TYPE_TRANSITION && b->Transition.pResource) {
            if ((b->Flags & D3D12_RESOURCE_BARRIER_FLAG_BEGIN_ONLY) != 0) {
                continue;
            }
            ProducerBuf *pb = find_prod_locked(b->Transition.pResource);
            if (pb && ct) {
                CmdResState *st = ensure_cmd_res_state_locked(ct, pb);
                if (st) {
                    st->cur_state = b->Transition.StateAfter;
                    if (((b->Transition.StateBefore | b->Transition.StateAfter) &
                         D3D12_RESOURCE_STATE_UNORDERED_ACCESS) != 0) {
                        st->touched_uav = TRUE;
                    }
                }
                if ((b->Transition.StateBefore & D3D12_RESOURCE_STATE_UNORDERED_ACCESS) != 0) {
                    add_dirty_locked(self, pb->buf, 0, pb->tex_height);
                }
            }
        } else if (b->Type == D3D12_RESOURCE_BARRIER_TYPE_UAV) {
            if (b->UAV.pResource) {
                ProducerBuf *pb = find_prod_locked(b->UAV.pResource);
                if (pb) {
                    add_dirty_locked(self, pb->buf, 0, pb->tex_height);
                }
            } else {
                /* Global UAV barrier (NULL resource): mark UAV-capable shared buffers dirty. */
                for (UINT bk = 0; bk < BUCKET_COUNT; ++bk) {
                    for (ProducerBuf *pb = g_prod_buckets[bk]; pb; pb = pb->next) {
                        if ((pb->resource_flags & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS) != 0) {
                            add_dirty_locked(self, pb->buf, 0, pb->tex_height);
                        }
                    }
                }
            }
        }
    }
    LeaveCriticalSection(&g_lock);
}

typedef struct CloseCopyJob {
    ID3D12Resource *buf;            /* AddRef'd */
    ID3D12Resource *tex;            /* AddRef'd */
    uint64_t byte_size;
    uint32_t tex_w;
    uint32_t tex_h;
    uint32_t r0;
    uint32_t r1;
    D3D12_RESOURCE_STATES cur_state;
} CloseCopyJob;

static HRESULT STDMETHODCALLTYPE hook_CmdClose(ID3D12GraphicsCommandList *self) {
    if (g_prod_count > 0) {
        CloseCopyJob stack_jobs[16];
        CloseCopyJob *jobs = stack_jobs;
        UINT job_count = 0;
        UINT job_cap = 16;
        CmdResState *states_to_free = NULL;

        EnterCriticalSection(&g_lock);
        CmdListTrack *ct = find_cmd_locked(self);
        if (ct) {
            /* If Dispatch ran on UAV-capable shared buffers without an explicit post-barrier yet, include them. */
            if (ct->saw_dispatch) {
                for (UINT bk = 0; bk < BUCKET_COUNT; ++bk) {
                    for (ProducerBuf *pb = g_prod_buckets[bk]; pb; pb = pb->next) {
                        if ((pb->resource_flags & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS) != 0) {
                            CmdResState *st = NULL;
                            for (CmdResState *it = ct->states; it; it = it->next) {
                                if (it->buf_key == pb->buf) {
                                    st = it;
                                    break;
                                }
                            }
                            if ((st && st->touched_uav) ||
                                ((pb->cur_state & D3D12_RESOURCE_STATE_UNORDERED_ACCESS) != 0)) {
                                add_dirty_locked(self, pb->buf, 0, pb->tex_height);
                            }
                        }
                    }
                }
                ct->saw_dispatch = FALSE;
            }

            if (ct->recording) {
                DirtyRange *rec = ct->recording;
                ct->recording = NULL;
                for (DirtyRange *d = rec; d; d = d->next) {
                    ProducerBuf *pb = find_prod_locked(d->buf_key);
                    if (!pb || !pb->tex) {
                        continue;
                    }
                    D3D12_RESOURCE_STATES eff_state = pb->cur_state;
                    for (CmdResState *st = ct->states; st; st = st->next) {
                        if (st->buf_key == pb->buf) {
                            eff_state = st->cur_state;
                            d->end_state = st->cur_state;
                            d->has_end_state = TRUE;
                            break;
                        }
                    }
                    if (job_count == job_cap) {
                        if (job_cap > (UINT)((SIZE_MAX / sizeof(CloseCopyJob)) / 2u)) {
                            break;
                        }
                        UINT new_cap = job_cap * 2u;
                        CloseCopyJob *nj = (CloseCopyJob *)xalloc((SIZE_T)new_cap * sizeof(CloseCopyJob));
                        if (nj) {
                            memcpy(nj, jobs, (SIZE_T)job_count * sizeof(CloseCopyJob));
                            if (jobs != stack_jobs) {
                                xfree(jobs);
                            }
                            jobs = nj;
                            job_cap = new_cap;
                        } else {
                            break;
                        }
                    }
                    CloseCopyJob *j = &jobs[job_count++];
                    ID3D12Resource_AddRef(pb->buf);
                    ID3D12Resource_AddRef(pb->tex);
                    j->buf = pb->buf;
                    j->tex = pb->tex;
                    j->byte_size = pb->byte_size;
                    j->tex_w = pb->tex_width;
                    j->tex_h = pb->tex_height;
                    j->r0 = d->min_row;
                    j->r1 = d->max_row;
                    j->cur_state = eff_state;
                }
                /* Append chronologically to pending_submit so ExecuteCommandLists preserves order. */
                if (!ct->pending_submit) {
                    ct->pending_submit = rec;
                } else {
                    DirtyRange *tail = ct->pending_submit;
                    while (tail->next) {
                        tail = tail->next;
                    }
                    tail->next = rec;
                }
            }
            states_to_free = ct->states;
            ct->states = NULL;
        }
        LeaveCriticalSection(&g_lock);

        free_cmd_states(states_to_free);

        for (UINT i = 0; i < job_count; ++i) {
            CloseCopyJob *j = &jobs[i];
            D3D12_RESOURCE_BARRIER pre[2];
            D3D12_RESOURCE_BARRIER post[2];
            UINT pre_n = 0;
            UINT post_n = 0;

            ZeroMemory(pre, sizeof(pre));
            ZeroMemory(post, sizeof(post));

            pre[pre_n].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
            pre[pre_n].Transition.pResource = j->tex;
            pre[pre_n].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
            pre[pre_n].Transition.StateBefore = D3D12_RESOURCE_STATE_COMMON;
            pre[pre_n].Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_DEST;
            pre_n++;

            post[post_n].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
            post[post_n].Transition.pResource = j->tex;
            post[post_n].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
            post[post_n].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
            post[post_n].Transition.StateAfter = D3D12_RESOURCE_STATE_COMMON;
            post_n++;

            if (j->cur_state != D3D12_RESOURCE_STATE_COPY_SOURCE) {
                pre[pre_n].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                pre[pre_n].Transition.pResource = j->buf;
                pre[pre_n].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                pre[pre_n].Transition.StateBefore = j->cur_state;
                pre[pre_n].Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;
                pre_n++;

                post[post_n].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                post[post_n].Transition.pResource = j->buf;
                post[post_n].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                post[post_n].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
                post[post_n].Transition.StateAfter = j->cur_state;
                post_n++;
            }

            g_orig_res_barrier(self, pre_n, pre);
            emit_copy_rows_buf_to_tex(
                self, j->tex, j->buf, j->byte_size, j->tex_w, j->tex_h, j->r0, j->r1);
            g_orig_res_barrier(self, post_n, post);

            ID3D12Resource_Release(j->tex);
            ID3D12Resource_Release(j->buf);
        }

        if (jobs != stack_jobs) {
            xfree(jobs);
        }
    }
    return g_orig_cmd_close(self);
}

static void patch_cmdlist_vtable_locked(ID3D12GraphicsCommandList *list) {
    if (!list) {
        return;
    }
    void **vtbl = *(void ***)list;
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, Release) / sizeof(void *)),
        (void *)hook_CmdRelease,
        (void **)&g_orig_cmd_release);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, Close) / sizeof(void *)),
        (void *)hook_CmdClose,
        (void **)&g_orig_cmd_close);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, Reset) / sizeof(void *)),
        (void *)hook_CmdReset,
        (void **)&g_orig_cmd_reset);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, Dispatch) / sizeof(void *)),
        (void *)hook_Dispatch,
        (void **)&g_orig_dispatch);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, CopyBufferRegion) / sizeof(void *)),
        (void *)hook_CopyBufferRegion,
        (void **)&g_orig_copy_buf_region);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, CopyResource) / sizeof(void *)),
        (void *)hook_CopyResource,
        (void **)&g_orig_copy_resource);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12GraphicsCommandListVtbl, ResourceBarrier) / sizeof(void *)),
        (void *)hook_ResourceBarrier,
        (void **)&g_orig_res_barrier);
}

/* ---- Command Queue hooks (Producer publish + Consumer sync) ---- */

static BOOL ensure_queue_ring_locked(QueueTrack *qt) {
    if (qt->ring_init) {
        return TRUE;
    }
    if (qt->ring_failed || !qt->dev || !g_orig_create_list) {
        return FALSE;
    }

    ID3D12Device *dev = qt->dev;
    D3D12_COMMAND_LIST_TYPE qtype = qt->type;
    LeaveCriticalSection(&g_lock);

    SyncSlot tmp_slots[SYNC_RING_SLOTS];
    ZeroMemory(tmp_slots, sizeof(tmp_slots));
    ID3D12Fence *fence = NULL;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    BOOL ok = (ev != NULL);

    if (ok) {
        HRESULT hr = ID3D12Device_CreateFence(
            dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence);
        if (FAILED(hr) || !fence) {
            ok = FALSE;
        }
    }

    for (UINT i = 0; ok && i < SYNC_RING_SLOTS; ++i) {
        HRESULT hr = ID3D12Device_CreateCommandAllocator(
            dev, qtype, &IID_ID3D12CommandAllocator, (void **)&tmp_slots[i].alloc);
        if (FAILED(hr) || !tmp_slots[i].alloc) {
            ok = FALSE;
            break;
        }
        hr = g_orig_create_list(
            dev, 0, qtype, tmp_slots[i].alloc, NULL,
            &IID_ID3D12GraphicsCommandList, (void **)&tmp_slots[i].list);
        if (FAILED(hr) || !tmp_slots[i].list) {
            ok = FALSE;
            break;
        }
        if (g_orig_cmd_close) {
            g_orig_cmd_close(tmp_slots[i].list);
        } else {
            ID3D12GraphicsCommandList_Close(tmp_slots[i].list);
        }
    }

    EnterCriticalSection(&g_lock);
    if (ok && !qt->ring_init) {
        memcpy(qt->slots, tmp_slots, sizeof(tmp_slots));
        qt->fence = fence;
        qt->fence_event = ev;
        qt->ring_init = TRUE;
        return TRUE;
    }

    if (!ok) {
        qt->ring_failed = TRUE;
    }
    BOOL already_init = qt->ring_init;
    LeaveCriticalSection(&g_lock);

    for (UINT i = 0; i < SYNC_RING_SLOTS; ++i) {
        if (tmp_slots[i].list) {
            ID3D12GraphicsCommandList_Release(tmp_slots[i].list);
        }
        if (tmp_slots[i].alloc) {
            ID3D12CommandAllocator_Release(tmp_slots[i].alloc);
        }
    }
    if (fence) {
        ID3D12Fence_Release(fence);
    }
    if (ev) {
        CloseHandle(ev);
    }

    EnterCriticalSection(&g_lock);
    return already_init;
}

typedef struct ConsSyncJob {
    ID3D12Resource *real_buf;       /* AddRef'd */
    ID3D12Resource *tex;            /* AddRef'd */
    uint64_t byte_size;
    uint32_t tex_w;
    uint32_t tex_h;
    uint32_t r0;
    uint32_t r1;
} ConsSyncJob;

typedef struct CrossQueueWait {
    ID3D12Fence *fence;             /* AddRef'd */
    UINT64 val;
} CrossQueueWait;

static void release_cons_jobs(ConsSyncJob *jobs, UINT count) {
    for (UINT i = 0; i < count; ++i) {
        if (jobs[i].tex) {
            ID3D12Resource_Release(jobs[i].tex);
        }
        if (jobs[i].real_buf) {
            ID3D12Resource_Release(jobs[i].real_buf);
        }
    }
}

static ULONG STDMETHODCALLTYPE hook_QueueRelease(IUnknown *self) {
    ULONG rc = g_orig_queue_release(self);
    if (rc == 0) {
        QueueTrack *victim = NULL;
        EnterCriticalSection(&g_lock);
        QueueTrack **pp = &g_queue_head;
        while (*pp) {
            if ((*pp)->queue == (ID3D12CommandQueue *)self) {
                victim = *pp;
                *pp = victim->next;
                break;
            }
            pp = &(*pp)->next;
        }
        if (victim) {
            for (ConsumerBuf *cb = g_cons_head; cb; cb = cb->all_next) {
                if (cb->last_sync_queue == (ID3D12CommandQueue *)self) {
                    cb->last_sync_queue = NULL;
                }
            }
            evict_device_fences_if_unused_locked(victim->dev);
        }
        LeaveCriticalSection(&g_lock);

        if (victim) {
            if (victim->ring_init) {
                for (UINT i = 0; i < SYNC_RING_SLOTS; ++i) {
                    if (victim->slots[i].list) {
                        ID3D12GraphicsCommandList_Release(victim->slots[i].list);
                    }
                    if (victim->slots[i].alloc) {
                        ID3D12CommandAllocator_Release(victim->slots[i].alloc);
                    }
                }
                if (victim->fence) {
                    ID3D12Fence_Release(victim->fence);
                }
                if (victim->fence_event) {
                    CloseHandle(victim->fence_event);
                }
            }
            xfree(victim);
        }
    }
    return rc;
}

static void STDMETHODCALLTYPE hook_ExecuteCommandLists(
    ID3D12CommandQueue *self,
    UINT num_lists,
    ID3D12CommandList *const *lists
) {
    /* Consumer side: prepend GPU texture->buffer copies for any dirty imported shared buffers. */
    if (g_cons_count > 0 && num_lists <= MAX_EXEC_LISTS_SAFE) {
        ConsSyncJob stack_jobs[32];
        ConsSyncJob *jobs = stack_jobs;
        UINT job_count = 0;
        UINT job_cap = 32;

        CrossQueueWait xwaits[16];
        UINT xwait_count = 0;

        ID3D12Device *qdev = NULL;
        ID3D12CommandAllocator *slot_alloc = NULL;
        ID3D12GraphicsCommandList *slot_list = NULL;
        ID3D12Fence *ring_fence = NULL;
        HANDLE ring_event = NULL;
        UINT64 wait_val = 0;
        UINT64 sig_val = 0;
        DWORD sync_pid = 0;
        uint64_t max_fv = 0;

        EnterCriticalSection(&g_lock);
        QueueTrack *qt = find_queue_locked(self);
        if (qt && ensure_queue_ring_locked(qt)) {
            qdev = qt->dev;
            UINT next_idx = qt->cursor & (SYNC_RING_SLOTS - 1u);
            UINT64 planned_sig_val = qt->next_fence_val + 1u;

            for (ConsumerBuf *cb = g_cons_head; cb; cb = cb->all_next) {
                if (cb->dev != qt->dev || !cb->shm_meta || !cb->tex || !cb->real_buf) {
                    continue;
                }
                LONG seq = __atomic_load_n(&cb->shm_meta->write_seq, __ATOMIC_ACQUIRE);
                if (seq == cb->last_copied_seq || seq <= 0) {
                    /* If another queue on this device performed the latest copy and it's still in flight, wait on it. */
                    if (cb->last_sync_fence && cb->last_sync_queue != self &&
                        cb->last_sync_val > 0 && xwait_count < 16u) {
                        BOOL dup = FALSE;
                        for (UINT w = 0; w < xwait_count; ++w) {
                            if (xwaits[w].fence == cb->last_sync_fence) {
                                if (cb->last_sync_val > xwaits[w].val) {
                                    xwaits[w].val = cb->last_sync_val;
                                }
                                dup = TRUE;
                                break;
                            }
                        }
                        if (!dup) {
                            ID3D12Fence_AddRef(cb->last_sync_fence);
                            xwaits[xwait_count].fence = cb->last_sync_fence;
                            xwaits[xwait_count].val = cb->last_sync_val;
                            xwait_count++;
                        }
                    }
                    continue;
                }

                uint32_t r0 = 0;
                uint32_t r1 = cb->tex_height;
                uint64_t best_fv = __atomic_load_n(&cb->shm_meta->gpu_fence_val, __ATOMIC_ACQUIRE);

                if (cb->last_copied_seq > 0 && seq > cb->last_copied_seq) {
                    uint32_t delta = (uint32_t)(seq - cb->last_copied_seq);
                    if (delta <= DIRTY_RING_SLOTS) {
                        uint32_t u_min = cb->tex_height;
                        uint32_t u_max = 0;
                        BOOL all_valid = TRUE;
                        for (uint32_t step = 1u; step <= delta; ++step) {
                            LONG target_s = cb->last_copied_seq + (LONG)step;
                            const CrystalDirtySlot *ds =
                                &cb->shm_meta->ring[(uint32_t)target_s & (DIRTY_RING_SLOTS - 1u)];
                            LONG slot_seq = __atomic_load_n(&ds->seq, __ATOMIC_ACQUIRE);
                            uint32_t s_min = ds->min_row;
                            uint32_t s_max = ds->max_row;
                            uint64_t s_fv = ds->gpu_fence_val;
                            LONG slot_seq_after = __atomic_load_n(&ds->seq, __ATOMIC_ACQUIRE);
                            if (slot_seq != target_s || slot_seq_after != target_s ||
                                s_max <= s_min || s_max > cb->tex_height) {
                                all_valid = FALSE;
                                break;
                            }
                            if (s_min < u_min) {
                                u_min = s_min;
                            }
                            if (s_max > u_max) {
                                u_max = s_max;
                            }
                            if (s_fv > best_fv) {
                                best_fv = s_fv;
                            }
                        }
                        if (all_valid && u_min < u_max) {
                            r0 = u_min;
                            r1 = u_max;
                        }
                    }
                }

                if (best_fv > max_fv && cb->owner_pid != 0) {
                    max_fv = best_fv;
                    sync_pid = cb->owner_pid;
                }

                if (job_count == job_cap) {
                    if (job_cap > (UINT)((SIZE_MAX / sizeof(ConsSyncJob)) / 2u)) {
                        break;
                    }
                    UINT new_cap = job_cap * 2u;
                    ConsSyncJob *nj = (ConsSyncJob *)xalloc((SIZE_T)new_cap * sizeof(ConsSyncJob));
                    if (nj) {
                        memcpy(nj, jobs, (SIZE_T)job_count * sizeof(ConsSyncJob));
                        if (jobs != stack_jobs) {
                            xfree(jobs);
                        }
                        jobs = nj;
                        job_cap = new_cap;
                    } else {
                        break;
                    }
                }
                ConsSyncJob *j = &jobs[job_count++];
                ID3D12Resource_AddRef(cb->real_buf);
                ID3D12Resource_AddRef(cb->tex);
                j->real_buf = cb->real_buf;
                j->tex = cb->tex;
                j->byte_size = cb->byte_size;
                j->tex_w = cb->tex_width;
                j->tex_h = cb->tex_height;
                j->r0 = r0;
                j->r1 = r1;
                cb->last_copied_seq = seq;

                if (cb->last_sync_fence != qt->fence) {
                    if (cb->last_sync_fence) {
                        ID3D12Fence_Release(cb->last_sync_fence);
                    }
                    cb->last_sync_fence = qt->fence;
                    if (cb->last_sync_fence) {
                        ID3D12Fence_AddRef(cb->last_sync_fence);
                    }
                }
                cb->last_sync_queue = self;
                cb->last_sync_val = planned_sig_val;
            }

            if (job_count > 0) {
                qt->cursor++;
                SyncSlot *s = &qt->slots[next_idx];
                slot_alloc = s->alloc;
                slot_list = s->list;
                wait_val = s->fence_val;
                sig_val = ++qt->next_fence_val;
                s->fence_val = sig_val;
                ring_fence = qt->fence;
                ring_event = qt->fence_event;
                ID3D12CommandAllocator_AddRef(slot_alloc);
                ID3D12GraphicsCommandList_AddRef(slot_list);
                ID3D12Fence_AddRef(ring_fence);
            }
        }
        LeaveCriticalSection(&g_lock);

        for (UINT w = 0; w < xwait_count; ++w) {
            if (ID3D12Fence_GetCompletedValue(xwaits[w].fence) < xwaits[w].val) {
                ID3D12CommandQueue_Wait(self, xwaits[w].fence, xwaits[w].val);
            }
            ID3D12Fence_Release(xwaits[w].fence);
        }

        if (job_count > 0 && slot_alloc && slot_list && ring_fence) {
            if (wait_val > 0 && ID3D12Fence_GetCompletedValue(ring_fence) < wait_val) {
                ID3D12Fence_SetEventOnCompletion(ring_fence, wait_val, ring_event);
                WaitForSingleObject(ring_event, 5000);
            }
            if (SUCCEEDED(ID3D12CommandAllocator_Reset(slot_alloc))) {
                HRESULT hr_reset = g_orig_cmd_reset
                    ? g_orig_cmd_reset(slot_list, slot_alloc, NULL)
                    : ID3D12GraphicsCommandList_Reset(slot_list, slot_alloc, NULL);
                if (SUCCEEDED(hr_reset)) {
                    for (UINT i = 0; i < job_count; ++i) {
                        ConsSyncJob *j = &jobs[i];
                        D3D12_RESOURCE_BARRIER pre[2];
                        D3D12_RESOURCE_BARRIER post[2];
                        ZeroMemory(pre, sizeof(pre));
                        ZeroMemory(post, sizeof(post));

                        pre[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                        pre[0].Transition.pResource = j->tex;
                        pre[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                        pre[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COMMON;
                        pre[0].Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;

                        pre[1].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                        pre[1].Transition.pResource = j->real_buf;
                        pre[1].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                        pre[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COMMON;
                        pre[1].Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_DEST;

                        post[0].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                        post[0].Transition.pResource = j->tex;
                        post[0].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                        post[0].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
                        post[0].Transition.StateAfter = D3D12_RESOURCE_STATE_COMMON;

                        post[1].Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
                        post[1].Transition.pResource = j->real_buf;
                        post[1].Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
                        post[1].Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
                        post[1].Transition.StateAfter = D3D12_RESOURCE_STATE_COMMON;

                        if (g_orig_res_barrier) {
                            g_orig_res_barrier(slot_list, 2, pre);
                        } else {
                            ID3D12GraphicsCommandList_ResourceBarrier(slot_list, 2, pre);
                        }
                        emit_copy_rows_tex_to_buf(
                            slot_list, j->real_buf, j->tex,
                            j->byte_size, j->tex_w, j->tex_h, j->r0, j->r1);
                        if (g_orig_res_barrier) {
                            g_orig_res_barrier(slot_list, 2, post);
                        } else {
                            ID3D12GraphicsCommandList_ResourceBarrier(slot_list, 2, post);
                        }
                    }

                    HRESULT hr_close = g_orig_cmd_close
                        ? g_orig_cmd_close(slot_list)
                        : ID3D12GraphicsCommandList_Close(slot_list);
                    if (SUCCEEDED(hr_close)) {
                        SIZE_T total_lists = (SIZE_T)num_lists + 1u;
                        ID3D12CommandList *stack_combined[64];
                        ID3D12CommandList **combined = NULL;
                        if (total_lists <= 64u) {
                            combined = stack_combined;
                        } else if (total_lists <= (SIZE_MAX / sizeof(ID3D12CommandList *))) {
                            combined = (ID3D12CommandList **)xalloc(
                                total_lists * sizeof(ID3D12CommandList *));
                        }
                        if (combined) {
                            if (max_fv > 0 && max_fv < (UINT64_MAX - 1024ULL) && sync_pid != 0) {
                                ID3D12Fence *cf = ensure_cons_sync_fence(qdev, sync_pid);
                                if (cf) {
                                    ID3D12CommandQueue_Wait(self, cf, max_fv);
                                    ID3D12Fence_Release(cf);
                                }
                            }
                            combined[0] = (ID3D12CommandList *)slot_list;
                            for (UINT k = 0; k < num_lists; ++k) {
                                combined[k + 1u] = lists[k];
                            }
                            g_orig_execute_lists(self, (UINT)total_lists, combined);
                            ID3D12CommandQueue_Signal(self, ring_fence, sig_val);
                            if (combined != stack_combined) {
                                xfree(combined);
                            }
                            ID3D12Fence_Release(ring_fence);
                            ID3D12GraphicsCommandList_Release(slot_list);
                            ID3D12CommandAllocator_Release(slot_alloc);
                            release_cons_jobs(jobs, job_count);
                            if (jobs != stack_jobs) {
                                xfree(jobs);
                            }
                            return;
                        }
                    }
                }
            }
            ID3D12Fence_Release(ring_fence);
            ID3D12GraphicsCommandList_Release(slot_list);
            ID3D12CommandAllocator_Release(slot_alloc);
        }
        release_cons_jobs(jobs, job_count);
        if (jobs != stack_jobs) {
            xfree(jobs);
        }
    }

    g_orig_execute_lists(self, num_lists, lists);

    /* Producer side: coalesce dirty ranges per buffer in submission order, signal fence, and publish ring slot. */
    if (g_prod_count > 0 && num_lists > 0 && lists) {
        DirtyRange *coalesced = NULL;
        ID3D12Device *qdev = NULL;

        EnterCriticalSection(&g_lock);
        QueueTrack *qt = find_queue_locked(self);
        if (qt) {
            qdev = qt->dev;
        }
        for (UINT i = 0; i < num_lists; ++i) {
            CmdListTrack *ct = find_cmd_locked((ID3D12GraphicsCommandList *)lists[i]);
            if (!ct || !ct->pending_submit) {
                continue;
            }
            DirtyRange *pend = ct->pending_submit;
            ct->pending_submit = NULL;
            while (pend) {
                DirtyRange *next = pend->next;
                pend->next = NULL;

                ProducerBuf *pb = find_prod_locked(pend->buf_key);
                if (pb && pend->has_end_state) {
                    pb->cur_state = pend->end_state;
                }

                DirtyRange *existing = NULL;
                for (DirtyRange *c = coalesced; c; c = c->next) {
                    if (c->buf_key == pend->buf_key) {
                        existing = c;
                        break;
                    }
                }
                if (existing) {
                    if (pend->min_row < existing->min_row) {
                        existing->min_row = pend->min_row;
                    }
                    if (pend->max_row > existing->max_row) {
                        existing->max_row = pend->max_row;
                    }
                    xfree(pend);
                } else {
                    pend->next = coalesced;
                    coalesced = pend;
                }
                pend = next;
            }
        }
        LeaveCriticalSection(&g_lock);

        if (coalesced) {
            uint64_t fv = 0;
            ID3D12Fence *pf = NULL;
            if (ensure_prod_sync_fence(qdev, &pf, &fv, TRUE) && pf) {
                ID3D12CommandQueue_Signal(self, pf, fv);
                ID3D12Fence_Release(pf);
            }

            EnterCriticalSection(&g_lock);
            for (DirtyRange *d = coalesced; d; d = d->next) {
                ProducerBuf *pb = find_prod_locked(d->buf_key);
                if (!pb) {
                    continue;
                }
                pb->local_write_seq++;
                LONG next_seq = pb->local_write_seq;
                pb->local_fence_val = fv;
                if (pb->shm_meta) {
                    CrystalDirtySlot *ds =
                        &pb->shm_meta->ring[(uint32_t)next_seq & (DIRTY_RING_SLOTS - 1u)];
                    __atomic_store_n(&ds->seq, 0, __ATOMIC_RELEASE);
                    ds->min_row = d->min_row;
                    ds->max_row = d->max_row;
                    ds->gpu_fence_val = fv;
                    __atomic_store_n(&ds->seq, next_seq, __ATOMIC_RELEASE);
                    __atomic_store_n(&pb->shm_meta->gpu_fence_val, fv, __ATOMIC_RELEASE);
                    __atomic_store_n(&pb->shm_meta->write_seq, next_seq, __ATOMIC_RELEASE);
                }
            }
            LeaveCriticalSection(&g_lock);
            free_dirty_list(coalesced);
        }
    }
}

static void patch_queue_vtable_locked(ID3D12CommandQueue *queue) {
    if (!queue) {
        return;
    }
    void **vtbl = *(void ***)queue;
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12CommandQueueVtbl, Release) / sizeof(void *)),
        (void *)hook_QueueRelease,
        (void **)&g_orig_queue_release);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12CommandQueueVtbl, ExecuteCommandLists) / sizeof(void *)),
        (void *)hook_ExecuteCommandLists,
        (void **)&g_orig_execute_lists);
}

/* ---- Device hooks ---- */

static HRESULT STDMETHODCALLTYPE hook_CreateCommandQueue(
    ID3D12Device *self,
    const D3D12_COMMAND_QUEUE_DESC *desc,
    REFIID riid,
    void **ppCommandQueue
) {
    HRESULT hr = g_orig_create_queue(self, desc, riid, ppCommandQueue);
    if (SUCCEEDED(hr) && ppCommandQueue && *ppCommandQueue && desc) {
        IUnknown *unk = (IUnknown *)(*ppCommandQueue);
        ID3D12CommandQueue *q = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_ID3D12CommandQueue, (void **)&q)) && q) {
            EnterCriticalSection(&g_lock);
            patch_queue_vtable_locked(q);
            if (!find_queue_locked(q)) {
                QueueTrack *qt = (QueueTrack *)xalloc(sizeof(QueueTrack));
                if (qt) {
                    qt->queue = q;
                    qt->dev = self;
                    qt->type = desc->Type;
                    qt->next = g_queue_head;
                    g_queue_head = qt;
                }
            }
            LeaveCriticalSection(&g_lock);
            ID3D12CommandQueue_Release(q);
        }
    }
    return hr;
}

static void register_created_cmdlist(IUnknown *unk, D3D12_COMMAND_LIST_TYPE type) {
    if (!unk) {
        return;
    }
    ID3D12GraphicsCommandList *cl = NULL;
    if (SUCCEEDED(IUnknown_QueryInterface(
            unk, &IID_ID3D12GraphicsCommandList, (void **)&cl)) && cl) {
        EnterCriticalSection(&g_lock);
        patch_cmdlist_vtable_locked(cl);
        CmdListTrack *ct = ensure_cmd_locked(cl, type);
        if (ct) {
            ct->type = type;
        }
        LeaveCriticalSection(&g_lock);
        ID3D12GraphicsCommandList_Release(cl);
    }
}

static HRESULT STDMETHODCALLTYPE hook_CreateCommandList(
    ID3D12Device *self,
    UINT node_mask,
    D3D12_COMMAND_LIST_TYPE type,
    ID3D12CommandAllocator *allocator,
    ID3D12PipelineState *pso,
    REFIID riid,
    void **ppCommandList
) {
    HRESULT hr = g_orig_create_list(self, node_mask, type, allocator, pso, riid, ppCommandList);
    if (SUCCEEDED(hr) && ppCommandList && *ppCommandList) {
        register_created_cmdlist((IUnknown *)(*ppCommandList), type);
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE hook_CreateCommandList1(
    ID3D12Device4 *self,
    UINT node_mask,
    D3D12_COMMAND_LIST_TYPE type,
    D3D12_COMMAND_LIST_FLAGS flags,
    REFIID riid,
    void **ppCommandList
) {
    HRESULT hr = g_orig_create_list1(self, node_mask, type, flags, riid, ppCommandList);
    if (SUCCEEDED(hr) && ppCommandList && *ppCommandList) {
        register_created_cmdlist((IUnknown *)(*ppCommandList), type);
    }
    return hr;
}

static void maybe_track_shared_buffer(
    ID3D12Device *base_dev,
    const D3D12_HEAP_PROPERTIES *heap_props,
    D3D12_HEAP_FLAGS heap_flags,
    D3D12_RESOURCE_DIMENSION dim,
    UINT64 width,
    D3D12_RESOURCE_FLAGS res_flags,
    D3D12_RESOURCE_STATES initial_state,
    IUnknown *unk_res
) {
    if (!base_dev || !unk_res || !g_orig_create_committed ||
        !heap_props || heap_props->Type != D3D12_HEAP_TYPE_DEFAULT ||
        (heap_flags & D3D12_HEAP_FLAG_SHARED) == 0 ||
        dim != D3D12_RESOURCE_DIMENSION_BUFFER) {
        return;
    }

    uint32_t tex_w = 0, tex_h = 0;
    if (!compute_transport_dims(width, &tex_w, &tex_h)) {
        return;
    }

    ID3D12Resource *buf = NULL;
    if (FAILED(IUnknown_QueryInterface(unk_res, &IID_ID3D12Resource, (void **)&buf)) || !buf) {
        return;
    }

    D3D12_RESOURCE_DESC tex_rd;
    ZeroMemory(&tex_rd, sizeof(tex_rd));
    tex_rd.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    tex_rd.Alignment = 0;
    tex_rd.Width = tex_w;
    tex_rd.Height = tex_h;
    tex_rd.DepthOrArraySize = 1;
    tex_rd.MipLevels = 1;
    tex_rd.Format = DXGI_FORMAT_R8_UINT;
    tex_rd.SampleDesc.Count = 1;
    tex_rd.SampleDesc.Quality = 0;
    tex_rd.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    tex_rd.Flags = D3D12_RESOURCE_FLAG_ALLOW_SIMULTANEOUS_ACCESS;

    ID3D12Resource *tex = NULL;
    HRESULT hr_tex = g_orig_create_committed(
        base_dev, heap_props, D3D12_HEAP_FLAG_SHARED, &tex_rd,
        D3D12_RESOURCE_STATE_COMMON, NULL, &IID_ID3D12Resource, (void **)&tex);
    if (SUCCEEDED(hr_tex) && tex) {
        ProducerBuf *pb = (ProducerBuf *)xalloc(sizeof(ProducerBuf));
        if (pb) {
            pb->buf = buf;
            pb->dev = base_dev;
            pb->tex = tex;
            pb->byte_size = width;
            pb->tex_width = tex_w;
            pb->tex_height = tex_h;
            pb->resource_flags = (uint32_t)(res_flags & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS);
            pb->cur_state = initial_state;
            EnterCriticalSection(&g_lock);
            patch_resource_vtable_locked(buf);
            UINT b = ptr_bucket(buf);
            pb->next = g_prod_buckets[b];
            g_prod_buckets[b] = pb;
            InterlockedIncrement(&g_prod_count);
            LeaveCriticalSection(&g_lock);
        } else {
            ID3D12Resource_Release(tex);
        }
    }
    ID3D12Resource_Release(buf);
}

static HRESULT STDMETHODCALLTYPE hook_CreateCommittedResource(
    ID3D12Device *self,
    const D3D12_HEAP_PROPERTIES *heap_props,
    D3D12_HEAP_FLAGS heap_flags,
    const D3D12_RESOURCE_DESC *desc,
    D3D12_RESOURCE_STATES initial_state,
    const D3D12_CLEAR_VALUE *clear_value,
    REFIID riid,
    void **ppvResource
) {
    HRESULT hr = g_orig_create_committed(
        self, heap_props, heap_flags, desc, initial_state, clear_value, riid, ppvResource);
    if (SUCCEEDED(hr) && ppvResource && *ppvResource && desc) {
        maybe_track_shared_buffer(
            self, heap_props, heap_flags, desc->Dimension, desc->Width,
            desc->Flags, initial_state, (IUnknown *)(*ppvResource));
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE hook_CreateCommittedResource1(
    ID3D12Device4 *self,
    const D3D12_HEAP_PROPERTIES *heap_props,
    D3D12_HEAP_FLAGS heap_flags,
    const D3D12_RESOURCE_DESC *desc,
    D3D12_RESOURCE_STATES initial_state,
    const D3D12_CLEAR_VALUE *clear_value,
    ID3D12ProtectedResourceSession *protected_session,
    REFIID riid,
    void **ppvResource
) {
    HRESULT hr = g_orig_create_committed1(
        self, heap_props, heap_flags, desc, initial_state, clear_value,
        protected_session, riid, ppvResource);
    if (SUCCEEDED(hr) && ppvResource && *ppvResource && desc && !protected_session) {
        ID3D12Device *base_dev = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(
                (IUnknown *)self, &IID_ID3D12Device, (void **)&base_dev)) && base_dev) {
            maybe_track_shared_buffer(
                base_dev, heap_props, heap_flags, desc->Dimension, desc->Width,
                desc->Flags, initial_state, (IUnknown *)(*ppvResource));
            ID3D12Device_Release(base_dev);
        }
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE hook_CreateCommittedResource2(
    ID3D12Device8 *self,
    const D3D12_HEAP_PROPERTIES *heap_props,
    D3D12_HEAP_FLAGS heap_flags,
    const D3D12_RESOURCE_DESC1 *desc,
    D3D12_RESOURCE_STATES initial_state,
    const D3D12_CLEAR_VALUE *clear_value,
    ID3D12ProtectedResourceSession *protected_session,
    REFIID riid,
    void **ppvResource
) {
    HRESULT hr = g_orig_create_committed2(
        self, heap_props, heap_flags, desc, initial_state, clear_value,
        protected_session, riid, ppvResource);
    if (SUCCEEDED(hr) && ppvResource && *ppvResource && desc && !protected_session) {
        ID3D12Device *base_dev = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(
                (IUnknown *)self, &IID_ID3D12Device, (void **)&base_dev)) && base_dev) {
            maybe_track_shared_buffer(
                base_dev, heap_props, heap_flags, desc->Dimension, desc->Width,
                desc->Flags, initial_state, (IUnknown *)(*ppvResource));
            ID3D12Device_Release(base_dev);
        }
    }
    return hr;
}

static HRESULT STDMETHODCALLTYPE hook_CreateSharedHandle(
    ID3D12Device *self,
    ID3D12DeviceChild *object,
    const SECURITY_ATTRIBUTES *attributes,
    DWORD access,
    LPCWSTR name,
    HANDLE *handle
) {
    if (g_prod_count > 0 && object && handle) {
        ID3D12Resource *res = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(
                (IUnknown *)object, &IID_ID3D12Resource, (void **)&res)) && res) {
            ID3D12Resource *companion_tex = NULL;
            uint64_t byte_size = 0;
            uint32_t tex_w = 0, tex_h = 0;
            uint32_t res_flags = 0;
            LONG cur_seq = 0;
            uint64_t cur_fv = 0;

            EnterCriticalSection(&g_lock);
            ProducerBuf *pb = find_prod_locked(res);
            if (pb && pb->tex) {
                companion_tex = pb->tex;
                ID3D12Resource_AddRef(companion_tex);
                byte_size = pb->byte_size;
                tex_w = pb->tex_width;
                tex_h = pb->tex_height;
                res_flags = pb->resource_flags;
                cur_seq = pb->local_write_seq;
                cur_fv = pb->local_fence_val;
            }
            LeaveCriticalSection(&g_lock);

            if (companion_tex) {
                /* Try native first in case a newer VKD3D-Proton implements shared buffers natively. */
                *handle = NULL;
                HRESULT hr_native = g_orig_create_shared(
                    self, object, attributes, access, name, handle);
                if (SUCCEEDED(hr_native) && *handle != NULL) {
                    ID3D12Resource_Release(companion_tex);
                    ID3D12Resource_Release(res);
                    return hr_native;
                }

                /* Unnamed handle sharing cannot transport metadata safely across processes. */
                WCHAR meta_name[MAX_PATH];
                if (!name || !make_meta_name(name, meta_name)) {
                    ID3D12Resource_Release(companion_tex);
                    ID3D12Resource_Release(res);
                    return E_NOTIMPL;
                }

                ID3D12Fence *pf = NULL;
                if (ensure_prod_sync_fence(self, &pf, NULL, FALSE) && pf) {
                    ID3D12Fence_Release(pf);
                }

                OwnerSecurityAttr osa;
                init_owner_security(&osa);
                SetLastError(0);
                HANDLE hm = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    osa.valid ? &osa.sa : NULL,
                    PAGE_READWRITE,
                    0,
                    (DWORD)sizeof(CrystalSharedBufMeta),
                    meta_name);
                DWORD create_err = GetLastError();
                free_owner_security(&osa);

                if (!hm || create_err == ERROR_ALREADY_EXISTS) {
                    if (hm) {
                        CloseHandle(hm);
                    }
                    ID3D12Resource_Release(companion_tex);
                    ID3D12Resource_Release(res);
                    return E_ACCESSDENIED;
                }

                CrystalSharedBufMeta *mv = (CrystalSharedBufMeta *)MapViewOfFile(
                    hm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(CrystalSharedBufMeta));
                if (!mv) {
                    CloseHandle(hm);
                    ID3D12Resource_Release(companion_tex);
                    ID3D12Resource_Release(res);
                    return E_OUTOFMEMORY;
                }

                ZeroMemory(mv, sizeof(*mv));
                mv->magic = CRYSTAL_SBM_MAGIC;
                mv->version = CRYSTAL_SBM_VERSION;
                mv->byte_size = byte_size;
                mv->tex_width = tex_w;
                mv->tex_height = tex_h;
                mv->owner_pid = GetCurrentProcessId();
                mv->resource_flags = res_flags;
                mv->gpu_fence_val = cur_fv;
                if (cur_seq > 0) {
                    CrystalDirtySlot *ds = &mv->ring[(uint32_t)cur_seq & (DIRTY_RING_SLOTS - 1u)];
                    ds->min_row = 0;
                    ds->max_row = tex_h;
                    ds->gpu_fence_val = cur_fv;
                    __atomic_store_n(&ds->seq, cur_seq, __ATOMIC_RELEASE);
                }
                __atomic_store_n(&mv->write_seq, cur_seq, __ATOMIC_RELEASE);

                HANDLE old_hm = NULL;
                CrystalSharedBufMeta *old_mv = NULL;
                EnterCriticalSection(&g_lock);
                ProducerBuf *pb2 = find_prod_locked(res);
                if (pb2) {
                    old_hm = pb2->shm_handle;
                    old_mv = pb2->shm_meta;
                    pb2->shm_handle = hm;
                    pb2->shm_meta = mv;
                    hm = NULL;
                    mv = NULL;
                }
                LeaveCriticalSection(&g_lock);

                if (old_mv) {
                    UnmapViewOfFile(old_mv);
                }
                if (old_hm) {
                    CloseHandle(old_hm);
                }
                if (mv) {
                    UnmapViewOfFile(mv);
                }
                if (hm) {
                    CloseHandle(hm);
                }

                HRESULT hr_tex = g_orig_create_shared(
                    self, (ID3D12DeviceChild *)companion_tex, attributes, access, name, handle);
                ID3D12Resource_Release(companion_tex);
                ID3D12Resource_Release(res);
                return hr_tex;
            }
            ID3D12Resource_Release(res);
        }
    }
    return g_orig_create_shared(self, object, attributes, access, name, handle);
}

static void evict_pending_handle(HANDLE nt_handle) {
    HANDLE evict_hm = NULL;
    CrystalSharedBufMeta *evict_mv = NULL;

    EnterCriticalSection(&g_lock);
    for (UINT i = 0; i < g_pending_count; ++i) {
        if (g_pending[i].nt_handle == nt_handle) {
            evict_hm = g_pending[i].shm_handle;
            evict_mv = g_pending[i].shm_meta;
            g_pending[i] = g_pending[g_pending_count - 1u];
            g_pending_count--;
            break;
        }
    }
    LeaveCriticalSection(&g_lock);

    if (evict_mv) {
        UnmapViewOfFile(evict_mv);
    }
    if (evict_hm) {
        CloseHandle(evict_hm);
    }
}

static void record_pending_handle(HANDLE nt_handle, HANDLE shm_handle, CrystalSharedBufMeta *mv) {
    HANDLE evict_hm = NULL;
    CrystalSharedBufMeta *evict_mv = NULL;

    EnterCriticalSection(&g_lock);
    for (UINT i = 0; i < g_pending_count; ++i) {
        if (g_pending[i].nt_handle == nt_handle) {
            evict_hm = g_pending[i].shm_handle;
            evict_mv = g_pending[i].shm_meta;
            g_pending[i].shm_handle = shm_handle;
            g_pending[i].shm_meta = mv;
            LeaveCriticalSection(&g_lock);
            if (evict_mv) {
                UnmapViewOfFile(evict_mv);
            }
            if (evict_hm) {
                CloseHandle(evict_hm);
            }
            return;
        }
    }
    if (g_pending_count == MAX_PENDING_HANDLES) {
        evict_hm = g_pending[0].shm_handle;
        evict_mv = g_pending[0].shm_meta;
        memmove(&g_pending[0], &g_pending[1], (MAX_PENDING_HANDLES - 1u) * sizeof(PendingHandle));
        g_pending_count--;
    }
    g_pending[g_pending_count].nt_handle = nt_handle;
    g_pending[g_pending_count].shm_handle = shm_handle;
    g_pending[g_pending_count].shm_meta = mv;
    g_pending_count++;
    LeaveCriticalSection(&g_lock);

    if (evict_mv) {
        UnmapViewOfFile(evict_mv);
    }
    if (evict_hm) {
        CloseHandle(evict_hm);
    }
}

static BOOL take_pending_handle(
    HANDLE nt_handle,
    HANDLE *out_shm,
    CrystalSharedBufMeta **out_mv
) {
    BOOL found = FALSE;
    EnterCriticalSection(&g_lock);
    for (UINT i = 0; i < g_pending_count; ++i) {
        if (g_pending[i].nt_handle == nt_handle) {
            *out_shm = g_pending[i].shm_handle;
            *out_mv = g_pending[i].shm_meta;
            g_pending[i] = g_pending[g_pending_count - 1u];
            g_pending_count--;
            found = TRUE;
            break;
        }
    }
    LeaveCriticalSection(&g_lock);
    return found;
}

static HRESULT STDMETHODCALLTYPE hook_OpenSharedHandleByName(
    ID3D12Device *self,
    LPCWSTR name,
    DWORD access,
    HANDLE *out_handle
) {
    HRESULT hr = E_NOTIMPL;
    if (g_orig_open_by_name) {
        hr = g_orig_open_by_name(self, name, access, out_handle);
    }
    if (hr == E_NOTIMPL) {
        if (!name || !out_handle) {
            return E_INVALIDARG;
        }
        *out_handle = NULL;

        WCHAR buf[512];
        int len = 0;
        if (name[0] == L'\\') {
            len = _snwprintf(buf, 512, L"%ls", name);
        } else {
            DWORD session = 0;
            ProcessIdToSessionId(GetCurrentProcessId(), &session);
            len = _snwprintf(
                buf, 512, L"\\Sessions\\%lu\\BaseNamedObjects\\%ls",
                (unsigned long)session, name);
        }
        if (len <= 0 || len >= 512) {
            return E_INVALIDARG;
        }

        UNICODE_STRING us;
        us.Buffer = buf;
        us.Length = (USHORT)(len * sizeof(WCHAR));
        us.MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));

        OBJECT_ATTRIBUTES oa;
        ZeroMemory(&oa, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        oa.Attributes = OBJ_CASE_INSENSITIVE;

        NTSTATUS st = (NTSTATUS)0xC0000034L; /* STATUS_OBJECT_NAME_NOT_FOUND */
        if (g_open_res) {
            KMT_OPEN_NT_FROM_NAME p = { access, &oa, NULL };
            st = g_open_res(&p);
            if (st == 0 && p.hNtHandle) {
                *out_handle = p.hNtHandle;
                hr = S_OK;
            }
        }
        if (hr != S_OK && g_open_sync) {
            KMT_OPEN_NT_FROM_NAME p = { access, &oa, NULL };
            st = g_open_sync(&p);
            if (st == 0 && p.hNtHandle) {
                *out_handle = p.hNtHandle;
                hr = S_OK;
            }
        }
        if (hr != S_OK) {
            if (st == (NTSTATUS)0xC0000034L) {
                return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
            }
            return HRESULT_FROM_NT(st);
        }
    }

    if (SUCCEEDED(hr) && out_handle && *out_handle && name) {
        BOOL recorded = FALSE;
        WCHAR meta_name[MAX_PATH];
        if (make_meta_name(name, meta_name)) {
            HANDLE hm = OpenFileMappingW(FILE_MAP_READ, FALSE, meta_name);
            if (hm) {
                CrystalSharedBufMeta *mv = (CrystalSharedBufMeta *)MapViewOfFile(
                    hm, FILE_MAP_READ, 0, 0, sizeof(CrystalSharedBufMeta));
                if (mv && mv->magic == CRYSTAL_SBM_MAGIC && mv->version == CRYSTAL_SBM_VERSION) {
                    record_pending_handle(*out_handle, hm, mv);
                    recorded = TRUE;
                } else {
                    if (mv) {
                        UnmapViewOfFile(mv);
                    }
                    CloseHandle(hm);
                }
            }
        }
        if (!recorded) {
            /* Ensure recycled OS handle integers never collide with an older unconsumed pending entry. */
            evict_pending_handle(*out_handle);
        }
    }
    return hr;
}

/* Single-read volatile byte copy from cross-process shared memory to prevent compiler double-fetch TOCTOU. */
static void snapshot_shared_meta(const CrystalSharedBufMeta *src, CrystalSharedBufMeta *dst) {
    const volatile unsigned char *p = (const volatile unsigned char *)src;
    unsigned char *q = (unsigned char *)dst;
    for (size_t i = 0; i < sizeof(CrystalSharedBufMeta); ++i) {
        q[i] = p[i];
    }
}

static HRESULT STDMETHODCALLTYPE hook_OpenSharedHandle(
    ID3D12Device *self,
    HANDLE handle,
    REFIID riid,
    void **object
) {
    HANDLE hm = NULL;
    CrystalSharedBufMeta *mv = NULL;
    if (handle && riid && object && IsEqualGUID(riid, &IID_ID3D12Resource) &&
        take_pending_handle(handle, &hm, &mv)) {
        *object = NULL;

        CrystalSharedBufMeta snap;
        snapshot_shared_meta(mv, &snap);

        uint32_t exp_w = 0, exp_h = 0;
        if (snap.magic != CRYSTAL_SBM_MAGIC ||
            snap.version != CRYSTAL_SBM_VERSION ||
            snap.byte_size == 0 ||
            snap.byte_size > CRYSTAL_SBM_MAX_BYTES ||
            snap.tex_width == 0 ||
            snap.tex_height == 0 ||
            !compute_transport_dims(snap.byte_size, &exp_w, &exp_h) ||
            exp_w != snap.tex_width ||
            exp_h != snap.tex_height) {
            UnmapViewOfFile(mv);
            CloseHandle(hm);
            return E_INVALIDARG;
        }

        ID3D12Resource *tex = NULL;
        HRESULT hr = g_orig_open_shared(self, handle, &IID_ID3D12Resource, (void **)&tex);
        if (FAILED(hr) || !tex) {
            UnmapViewOfFile(mv);
            CloseHandle(hm);
            return FAILED(hr) ? hr : E_FAIL;
        }

        /* Verify the opened NT handle actually matches the expected companion R8_UINT TEXTURE2D. */
        D3D12_RESOURCE_DESC td = ID3D12Resource_GetDesc(tex);
        if (td.Dimension != D3D12_RESOURCE_DIMENSION_TEXTURE2D ||
            td.Format != DXGI_FORMAT_R8_UINT ||
            td.Width != (UINT64)snap.tex_width ||
            td.Height != snap.tex_height) {
            UnmapViewOfFile(mv);
            CloseHandle(hm);
            *object = tex;
            return S_OK;
        }

        D3D12_HEAP_PROPERTIES hp;
        ZeroMemory(&hp, sizeof(hp));
        hp.Type = D3D12_HEAP_TYPE_DEFAULT;

        D3D12_RESOURCE_DESC rd;
        ZeroMemory(&rd, sizeof(rd));
        rd.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
        rd.Alignment = 0;
        rd.Width = snap.byte_size;
        rd.Height = 1;
        rd.DepthOrArraySize = 1;
        rd.MipLevels = 1;
        rd.Format = DXGI_FORMAT_UNKNOWN;
        rd.SampleDesc.Count = 1;
        rd.SampleDesc.Quality = 0;
        rd.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
        rd.Flags = (D3D12_RESOURCE_FLAGS)(snap.resource_flags & D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS);

        ID3D12Resource *real_buf = NULL;
        hr = g_orig_create_committed(
            self, &hp, D3D12_HEAP_FLAG_NONE, &rd,
            D3D12_RESOURCE_STATE_COMMON, NULL, &IID_ID3D12Resource, (void **)&real_buf);
        if (FAILED(hr) || !real_buf) {
            ID3D12Resource_Release(tex);
            UnmapViewOfFile(mv);
            CloseHandle(hm);
            return FAILED(hr) ? hr : E_FAIL;
        }

        ConsumerBuf *cb = (ConsumerBuf *)xalloc(sizeof(ConsumerBuf));
        if (!cb) {
            ID3D12Resource_Release(real_buf);
            ID3D12Resource_Release(tex);
            UnmapViewOfFile(mv);
            CloseHandle(hm);
            return E_OUTOFMEMORY;
        }
        cb->real_buf = real_buf;
        cb->dev = self;
        cb->tex = tex;
        cb->shm_handle = hm;
        cb->shm_meta = mv;
        cb->byte_size = snap.byte_size;
        cb->tex_width = snap.tex_width;
        cb->tex_height = snap.tex_height;
        cb->owner_pid = snap.owner_pid;
        cb->last_copied_seq = 0;

        EnterCriticalSection(&g_lock);
        patch_resource_vtable_locked(real_buf);
        UINT b = ptr_bucket(real_buf);
        cb->hash_next = g_cons_buckets[b];
        g_cons_buckets[b] = cb;
        cb->all_next = g_cons_head;
        if (g_cons_head) {
            g_cons_head->all_prev = cb;
        }
        g_cons_head = cb;
        InterlockedIncrement(&g_cons_count);
        LeaveCriticalSection(&g_lock);

        *object = real_buf;
        return S_OK;
    }

    return g_orig_open_shared(self, handle, riid, object);
}

static void patch_device_vtable(ID3D12Device *dev) {
    if (!dev) {
        return;
    }
    ID3D12Device4 *dev4 = NULL;
    ID3D12Device8 *dev8 = NULL;
    if (FAILED(IUnknown_QueryInterface((IUnknown *)dev, &IID_ID3D12Device4, (void **)&dev4))) {
        dev4 = NULL;
    }
    if (FAILED(IUnknown_QueryInterface((IUnknown *)dev, &IID_ID3D12Device8, (void **)&dev8))) {
        dev8 = NULL;
    }

    EnterCriticalSection(&g_lock);
    void **vtbl = *(void ***)dev;
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12DeviceVtbl, CreateCommandQueue) / sizeof(void *)),
        (void *)hook_CreateCommandQueue,
        (void **)&g_orig_create_queue);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12DeviceVtbl, CreateCommandList) / sizeof(void *)),
        (void *)hook_CreateCommandList,
        (void **)&g_orig_create_list);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12DeviceVtbl, CreateCommittedResource) / sizeof(void *)),
        (void *)hook_CreateCommittedResource,
        (void **)&g_orig_create_committed);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12DeviceVtbl, CreateSharedHandle) / sizeof(void *)),
        (void *)hook_CreateSharedHandle,
        (void **)&g_orig_create_shared);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12DeviceVtbl, OpenSharedHandle) / sizeof(void *)),
        (void *)hook_OpenSharedHandle,
        (void **)&g_orig_open_shared);
    patch_vtbl_slot(
        vtbl,
        (UINT)(offsetof(ID3D12DeviceVtbl, OpenSharedHandleByName) / sizeof(void *)),
        (void *)hook_OpenSharedHandleByName,
        (void **)&g_orig_open_by_name);

    if (dev4) {
        void **vtbl4 = *(void ***)dev4;
        patch_vtbl_slot(
            vtbl4,
            (UINT)(offsetof(ID3D12Device4Vtbl, CreateCommandList1) / sizeof(void *)),
            (void *)hook_CreateCommandList1,
            (void **)&g_orig_create_list1);
        patch_vtbl_slot(
            vtbl4,
            (UINT)(offsetof(ID3D12Device4Vtbl, CreateCommittedResource1) / sizeof(void *)),
            (void *)hook_CreateCommittedResource1,
            (void **)&g_orig_create_committed1);
    }
    if (dev8) {
        void **vtbl8 = *(void ***)dev8;
        patch_vtbl_slot(
            vtbl8,
            (UINT)(offsetof(ID3D12Device8Vtbl, CreateCommittedResource2) / sizeof(void *)),
            (void *)hook_CreateCommittedResource2,
            (void **)&g_orig_create_committed2);
    }
    LeaveCriticalSection(&g_lock);

    if (dev8) {
        ID3D12Device8_Release(dev8);
    }
    if (dev4) {
        ID3D12Device4_Release(dev4);
    }
}

/* ---- Exported d3d12.dll entry points ---- */

HRESULT WINAPI D3D12CreateDevice(
    IUnknown *pAdapter,
    D3D_FEATURE_LEVEL MinimumFeatureLevel,
    REFIID riid,
    void **ppDevice
) {
    HMODULE m = real_d3d12();
    PFN_D3D12CreateDevice fn = (PFN_D3D12CreateDevice)load_sym(m, "D3D12CreateDevice");
    if (!fn) {
        return E_FAIL;
    }
    HRESULT hr = fn(pAdapter, MinimumFeatureLevel, riid, ppDevice);
    if (SUCCEEDED(hr) && ppDevice && *ppDevice) {
        IUnknown *unk = (IUnknown *)(*ppDevice);
        ID3D12Device *dev = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(unk, &IID_ID3D12Device, (void **)&dev)) && dev) {
            patch_device_vtable(dev);
            ID3D12Device_Release(dev);
        }
    }
    return hr;
}

HRESULT WINAPI D3D12GetDebugInterface(REFIID riid, void **ppvDebug) {
    PFN_D3D12GetDebugInterface fn =
        (PFN_D3D12GetDebugInterface)load_sym(real_d3d12(), "D3D12GetDebugInterface");
    return fn ? fn(riid, ppvDebug) : E_FAIL;
}

HRESULT WINAPI D3D12SerializeRootSignature(
    const D3D12_ROOT_SIGNATURE_DESC *pRootSignature,
    D3D_ROOT_SIGNATURE_VERSION Version,
    ID3DBlob **ppBlob,
    ID3DBlob **ppErrorBlob
) {
    PFN_D3D12SerializeRootSignature fn =
        (PFN_D3D12SerializeRootSignature)load_sym(real_d3d12(), "D3D12SerializeRootSignature");
    return fn ? fn(pRootSignature, Version, ppBlob, ppErrorBlob) : E_FAIL;
}

HRESULT WINAPI D3D12SerializeVersionedRootSignature(
    const D3D12_VERSIONED_ROOT_SIGNATURE_DESC *pRootSignature,
    ID3DBlob **ppBlob,
    ID3DBlob **ppErrorBlob
) {
    PFN_D3D12SerializeVersionedRootSignature fn =
        (PFN_D3D12SerializeVersionedRootSignature)load_sym(
            real_d3d12(), "D3D12SerializeVersionedRootSignature");
    return fn ? fn(pRootSignature, ppBlob, ppErrorBlob) : E_FAIL;
}

HRESULT WINAPI D3D12CreateRootSignatureDeserializer(
    LPCVOID pSrcData,
    SIZE_T SrcDataSizeInBytes,
    REFIID pRootSignatureDeserializerInterface,
    void **ppRootSignatureDeserializer
) {
    PFN_D3D12CreateRootSignatureDeserializer fn =
        (PFN_D3D12CreateRootSignatureDeserializer)load_sym(
            real_d3d12(), "D3D12CreateRootSignatureDeserializer");
    return fn
        ? fn(pSrcData, SrcDataSizeInBytes, pRootSignatureDeserializerInterface,
             ppRootSignatureDeserializer)
        : E_FAIL;
}

HRESULT WINAPI D3D12CreateVersionedRootSignatureDeserializer(
    LPCVOID pSrcData,
    SIZE_T SrcDataSizeInBytes,
    REFIID pRootSignatureDeserializerInterface,
    void **ppRootSignatureDeserializer
) {
    PFN_D3D12CreateVersionedRootSignatureDeserializer fn =
        (PFN_D3D12CreateVersionedRootSignatureDeserializer)load_sym(
            real_d3d12(), "D3D12CreateVersionedRootSignatureDeserializer");
    return fn
        ? fn(pSrcData, SrcDataSizeInBytes, pRootSignatureDeserializerInterface,
             ppRootSignatureDeserializer)
        : E_FAIL;
}

HRESULT WINAPI D3D12EnableExperimentalFeatures(
    UINT NumFeatures,
    const IID *pIIDs,
    void *pConfigurationStructs,
    UINT *pConfigurationStructSizes
) {
    PFN_D3D12EnableExperimentalFeatures fn =
        (PFN_D3D12EnableExperimentalFeatures)load_sym(
            real_d3d12(), "D3D12EnableExperimentalFeatures");
    return fn
        ? fn(NumFeatures, pIIDs, pConfigurationStructs, pConfigurationStructSizes)
        : E_FAIL;
}

HRESULT WINAPI D3D12GetInterface(REFCLSID rclsid, REFIID riid, void **ppvDebug) {
    PFN_D3D12GetInterface fn =
        (PFN_D3D12GetInterface)load_sym(real_d3d12(), "D3D12GetInterface");
    return fn ? fn(rclsid, riid, ppvDebug) : E_FAIL;
}
