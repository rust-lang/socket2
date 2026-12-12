windows_link::link!("kernel32.dll" "system" fn GetHandleInformation(hobject : HANDLE, lpdwflags : LPDWORD) -> BOOL);
windows_link::link!("ws2_32.dll" "system" fn WSAIoctl(s : SOCKET, dwiocontrolcode : DWORD, lpvinbuffer : LPVOID, cbinbuffer : DWORD, lpvoutbuffer : LPVOID, cboutbuffer : DWORD, lpcbbytesreturned : LPDWORD, lpoverlapped : LPWSAOVERLAPPED, lpcompletionroutine : LPWSAOVERLAPPED_COMPLETION_ROUTINE) -> i32);
pub type BOOL = i32;
pub type DWORD = u32;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}
pub type HANDLE = *mut core::ffi::c_void;
pub const HANDLE_FLAG_INHERIT: i32 = 1;
pub type INT = i32;
pub type LONG = i32;
pub type LPCGUID = *const GUID;
pub type LPDWORD = *mut u32;
pub type LPFN_RIOCLOSECOMPLETIONQUEUE = Option<unsafe extern "system" fn(cq: RIO_CQ)>;
pub type LPFN_RIOCREATECOMPLETIONQUEUE = Option<
    unsafe extern "system" fn(
        queuesize: DWORD,
        notificationcompletion: PRIO_NOTIFICATION_COMPLETION,
    ) -> RIO_CQ,
>;
pub type LPFN_RIOCREATEREQUESTQUEUE = Option<
    unsafe extern "system" fn(
        socket: SOCKET,
        maxoutstandingreceive: ULONG,
        maxreceivedatabuffers: ULONG,
        maxoutstandingsend: ULONG,
        maxsenddatabuffers: ULONG,
        receivecq: RIO_CQ,
        sendcq: RIO_CQ,
        socketcontext: PVOID,
    ) -> RIO_RQ,
>;
pub type LPFN_RIODEQUEUECOMPLETION =
    Option<unsafe extern "system" fn(cq: RIO_CQ, array: PRIORESULT, arraysize: ULONG) -> ULONG>;
pub type LPFN_RIODEREGISTERBUFFER = Option<unsafe extern "system" fn(bufferid: RIO_BUFFERID)>;
pub type LPFN_RIONOTIFY = Option<unsafe extern "system" fn(cq: RIO_CQ) -> INT>;
pub type LPFN_RIORECEIVE = Option<
    unsafe extern "system" fn(
        socketqueue: RIO_RQ,
        pdata: PRIO_BUF,
        databuffercount: ULONG,
        flags: DWORD,
        requestcontext: PVOID,
    ) -> BOOL,
>;
pub type LPFN_RIORECEIVEEX = Option<
    unsafe extern "system" fn(
        socketqueue: RIO_RQ,
        pdata: PRIO_BUF,
        databuffercount: ULONG,
        plocaladdress: PRIO_BUF,
        premoteaddress: PRIO_BUF,
        pcontrolcontext: PRIO_BUF,
        pflags: PRIO_BUF,
        flags: DWORD,
        requestcontext: PVOID,
    ) -> i32,
>;
pub type LPFN_RIOREGISTERBUFFER =
    Option<unsafe extern "system" fn(databuffer: PCHAR, datalength: DWORD) -> RIO_BUFFERID>;
pub type LPFN_RIORESIZECOMPLETIONQUEUE =
    Option<unsafe extern "system" fn(cq: RIO_CQ, queuesize: DWORD) -> BOOL>;
pub type LPFN_RIORESIZEREQUESTQUEUE = Option<
    unsafe extern "system" fn(
        rq: RIO_RQ,
        maxoutstandingreceive: DWORD,
        maxoutstandingsend: DWORD,
    ) -> BOOL,
>;
pub type LPFN_RIOSEND = Option<
    unsafe extern "system" fn(
        socketqueue: RIO_RQ,
        pdata: PRIO_BUF,
        databuffercount: ULONG,
        flags: DWORD,
        requestcontext: PVOID,
    ) -> BOOL,
>;
pub type LPFN_RIOSENDEX = Option<
    unsafe extern "system" fn(
        socketqueue: RIO_RQ,
        pdata: PRIO_BUF,
        databuffercount: ULONG,
        plocaladdress: PRIO_BUF,
        premoteaddress: PRIO_BUF,
        pcontrolcontext: PRIO_BUF,
        pflags: PRIO_BUF,
        flags: DWORD,
        requestcontext: PVOID,
    ) -> BOOL,
>;
pub type LPVOID = *mut core::ffi::c_void;
pub type LPWSAOVERLAPPED = *mut OVERLAPPED;
pub type LPWSAOVERLAPPED_COMPLETION_ROUTINE = Option<
    unsafe extern "system" fn(
        dwerror: DWORD,
        cbtransferred: DWORD,
        lpoverlapped: LPWSAOVERLAPPED,
        dwflags: DWORD,
    ),
>;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OVERLAPPED {
    pub Internal: ULONG_PTR,
    pub InternalHigh: ULONG_PTR,
    pub Anonymous: OVERLAPPED_0,
    pub hEvent: HANDLE,
}
impl Default for OVERLAPPED {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union OVERLAPPED_0 {
    pub Anonymous: OVERLAPPED_0_0,
    pub Pointer: PVOID,
}
impl Default for OVERLAPPED_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OVERLAPPED_0_0 {
    pub Offset: DWORD,
    pub OffsetHigh: DWORD,
}
pub type PCHAR = *mut i8;
pub type PRIORESULT = *mut RIORESULT;
pub type PRIO_BUF = *mut RIO_BUF;
pub type PRIO_NOTIFICATION_COMPLETION = *mut RIO_NOTIFICATION_COMPLETION;
pub type PVOID = *mut core::ffi::c_void;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RIORESULT {
    pub Status: LONG,
    pub BytesTransferred: ULONG,
    pub SocketContext: ULONGLONG,
    pub RequestContext: ULONGLONG,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RIO_BUF {
    pub BufferId: RIO_BUFFERID,
    pub Offset: ULONG,
    pub Length: ULONG,
}
impl Default for RIO_BUF {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type RIO_BUFFERID = *mut RIO_BUFFERID_t;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RIO_BUFFERID_t(pub u8);
pub type RIO_CQ = *mut RIO_CQ_t;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RIO_CQ_t(pub u8);
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RIO_EXTENSION_FUNCTION_TABLE {
    pub cbSize: DWORD,
    pub RIOReceive: LPFN_RIORECEIVE,
    pub RIOReceiveEx: LPFN_RIORECEIVEEX,
    pub RIOSend: LPFN_RIOSEND,
    pub RIOSendEx: LPFN_RIOSENDEX,
    pub RIOCloseCompletionQueue: LPFN_RIOCLOSECOMPLETIONQUEUE,
    pub RIOCreateCompletionQueue: LPFN_RIOCREATECOMPLETIONQUEUE,
    pub RIOCreateRequestQueue: LPFN_RIOCREATEREQUESTQUEUE,
    pub RIODequeueCompletion: LPFN_RIODEQUEUECOMPLETION,
    pub RIODeregisterBuffer: LPFN_RIODEREGISTERBUFFER,
    pub RIONotify: LPFN_RIONOTIFY,
    pub RIORegisterBuffer: LPFN_RIOREGISTERBUFFER,
    pub RIOResizeCompletionQueue: LPFN_RIORESIZECOMPLETIONQUEUE,
    pub RIOResizeRequestQueue: LPFN_RIORESIZEREQUESTQUEUE,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RIO_NOTIFICATION_COMPLETION {
    pub Type: RIO_NOTIFICATION_COMPLETION_TYPE,
    pub Anonymous: RIO_NOTIFICATION_COMPLETION_0,
}
impl Default for RIO_NOTIFICATION_COMPLETION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union RIO_NOTIFICATION_COMPLETION_0 {
    pub Event: RIO_NOTIFICATION_COMPLETION_0_0,
    pub Iocp: RIO_NOTIFICATION_COMPLETION_0_1,
}
impl Default for RIO_NOTIFICATION_COMPLETION_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RIO_NOTIFICATION_COMPLETION_0_0 {
    pub EventHandle: HANDLE,
    pub NotifyReset: BOOL,
}
impl Default for RIO_NOTIFICATION_COMPLETION_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RIO_NOTIFICATION_COMPLETION_0_1 {
    pub IocpHandle: HANDLE,
    pub CompletionKey: PVOID,
    pub Overlapped: PVOID,
}
impl Default for RIO_NOTIFICATION_COMPLETION_0_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type RIO_NOTIFICATION_COMPLETION_TYPE = i32;
pub type RIO_RQ = *mut RIO_RQ_t;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RIO_RQ_t(pub u8);
pub const SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER: u32 = 3355443236;
pub type SOCKET = usize;
pub type ULONG = u32;
pub type ULONGLONG = u64;
pub type ULONG_PTR = usize;
pub const WSAEAFNOSUPPORT: i32 = 10047;
pub const WSAEINVAL: i32 = 10022;
pub const WSAEOPNOTSUPP: i32 = 10045;
