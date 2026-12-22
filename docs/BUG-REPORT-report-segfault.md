# Bug report: `whofi --report` segfaults on Linux

Status: fixed. `src/storage/report.c` now defines `_XOPEN_SOURCE`, `src/ui/dashboard.c` defines `_DEFAULT_SOURCE`, and implicit function declarations are build errors. The regression tests are in `tests/unit/test_report.c`. The rest of this report describes the code before the fix.

## Summary

On Linux with glibc, `whofi --report` and `whofi --export-csv` crash on the first valid record of a JSONL session log. The crash is at `src/storage/report.c:264`, in `json_extract_timestamp()`.

`strptime()` is called without a declaration, so the compiler assumes it returns `int`. The 64-bit pointer it really returns is cut to 32 bits, and reading through the damaged pointer causes the segfault. The session log itself is valid.

## Reproduce

Run from the repository root. Docker is required; the repository is mounted read-only.

```sh
docker run --rm -v "$PWD":/src:ro debian:bookworm sh -c 'apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc libc6-dev make cmake >/dev/null 2>&1 && cmake -S /src -B /tmp/b -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_FLAGS="-fsanitize=address,undefined -g" >/dev/null && cmake --build /tmp/b -j4 >/dev/null 2>&1 && mkdir /tmp/run && cd /tmp/run && /tmp/b/whofi --simulate normal --events 3 --seed 0 --no-tui >/dev/null && /tmp/b/whofi --report'
```

Expected with the bug present: an AddressSanitizer SEGV report and exit code 1. Without sanitizers, `whofi --report` exits with 139 (SIGSEGV).

## Results by environment

| Environment | Build | `--report` |
| --- | --- | --- |
| Debian 12, GCC 12.2.0, glibc 2.36, aarch64 | Debug | exit 139, 20 of 20 runs |
| Same | Debug with ASan and UBSan | SEGV, exit 1 |
| Same | ASan and UBSan, plus `-D_XOPEN_SOURCE=700` | correct report, exit 0 |
| macOS (Darwin 23.6.0), arm64 | Debug with ASan and UBSan | correct report, exit 0 |
| Same | Release | correct report, exit 0 |

`--export-csv` also exits with 139 in the Debian Debug build. x86_64 was not tested.

## Stack trace

AddressSanitizer:

```text
ERROR: AddressSanitizer: SEGV on unknown address 0x000fff18521a
The signal is caused by a READ memory access.
    #0 json_extract_timestamp /src/src/storage/report.c:264
    #1 report_from_jsonl_file /src/src/storage/report.c:357
    #2 run_report_or_csv /src/src/app.c:438
    #3 app_run /src/src/app.c:473
    #4 main /src/src/main.c:13
```

gdb, on the build without sanitizers:

```text
Program received signal SIGSEGV, Segmentation fault.
264	    if (!end || *end != '\0') return 0;
iso = "2026-12-22T10:14:04Z\000..."
utc = {tm_sec = 4, tm_min = 14, tm_hour = 10, tm_mday = 22, tm_mon = 11, tm_year = 126, ...}
end = 0xffffffffffff3fa4 <error: Cannot access memory at address 0xffffffffffff3fa4>
sp  = 0xffffffff3f30
```

`utc` is filled in correctly, so `strptime()` itself worked. Only its return value is wrong: `end` should point into `iso` on the stack, near `0xffffffff3f30`. Its low 32 bits (`ffff3fa4`) fit that location, and the upper bits are the sign extension of a 32-bit `int`.

## Root cause

1. `CMakeLists.txt` sets `CMAKE_C_EXTENSIONS OFF`, so GCC compiles with `-std=c17` and does not define `_GNU_SOURCE` by default.
2. On non-Apple systems, `src/storage/report.c:4-5` defines `_DEFAULT_SOURCE` and `_POSIX_C_SOURCE`. glibc declares `strptime()` only when `_XOPEN_SOURCE` (or `_GNU_SOURCE`) is defined.
3. The call at `src/storage/report.c:263` therefore uses an implicit declaration returning `int`. GCC 12 only warns:

   ```text
   report.c:263:17: warning: implicit declaration of function 'strptime'; did you mean 'strftime'?
   report.c:263:17: warning: initialization of 'char *' from 'int' makes pointer from integer without a cast
   ```

4. Line 264 dereferences the truncated pointer.

macOS is unaffected because the Apple branch defines `_DARWIN_C_SOURCE`, which exposes `strptime()`.

To confirm this, only `-D_XOPEN_SOURCE=700` was added to the compiler flags, with no source change. The `strptime` warnings disappeared and the report was correct.

## Notes for the fix

- The existing `whofi_cli_session_round_trip` test already catches this bug on Linux (`whofi --report returned Segmentation fault`). It passes on macOS.
- `src/ui/dashboard.c:899` has the same kind of defect: `cfmakeraw()` is implicitly declared on Linux because the file does not define `_DEFAULT_SOURCE`. No crash from it was observed; the interactive dashboard was not tested.
- Building with `-Werror=implicit-function-declaration` would turn both cases into build errors.
