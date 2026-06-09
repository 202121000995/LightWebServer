#if defined(_WIN32)

struct Win7FileTime
{
    unsigned long lowDateTime;
    unsigned long highDateTime;
};

extern "C" __declspec(dllimport) void __stdcall
GetSystemTimeAsFileTime(Win7FileTime *fileTime);

// Zig's libc++ uses this Win8 API for std::chrono. Provide a Win7 fallback
// so the executable does not import the unavailable kernel32 symbol.
static void __stdcall win7GetSystemTimePreciseAsFileTime(Win7FileTime *fileTime)
{
    GetSystemTimeAsFileTime(fileTime);
}

typedef void (__stdcall *Win7TimeFunction)(Win7FileTime *);

extern "C" Win7TimeFunction preciseTimeImport
    __asm__("__imp__GetSystemTimePreciseAsFileTime@4");

Win7TimeFunction preciseTimeImport = win7GetSystemTimePreciseAsFileTime;

#endif
