cmake_minimum_required(VERSION 3.16)
project(whofi VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer" OFF)
option(WITH_LIBPCAP "Enable libpcap live capture support if available" ON)

find_package(Threads REQUIRED)

set(WHOFI_HAVE_LIBPCAP 0)
set(WHOFI_PCAP_LIBRARIES "")
set(WHOFI_PCAP_INCLUDE_DIRS "")

if(WITH_LIBPCAP)
    find_path(PCAP_INCLUDE_DIR NAMES pcap.h pcap/pcap.h)
    find_library(PCAP_LIBRARY NAMES pcap)
    if(PCAP_INCLUDE_DIR AND PCAP_LIBRARY)
        set(WHOFI_HAVE_LIBPCAP 1)
        set(WHOFI_PCAP_INCLUDE_DIRS "${PCAP_INCLUDE_DIR}")
        set(WHOFI_PCAP_LIBRARIES "${PCAP_LIBRARY}")
        message(STATUS "WHOFi: libpcap FOUND (${PCAP_LIBRARY}, ${PCAP_INCLUDE_DIR}) — live capture compiled")
    else()
        message(STATUS "WHOFi: libpcap NOT FOUND — building in simulation-only mode")
    endif()
else()
    message(STATUS "WHOFi: libpcap disabled via WITH_LIBPCAP=OFF — simulation-only mode")
endif()

set(WHOFI_CORE_SOURCES
    src/config.c
    src/app.c
    src/network/interface.c
    src/network/protocol.c
    src/network/packet_parser.c
    src/network/capture.c
    src/core/ring_buffer.c
    src/core/device_manager.c
    src/core/connection_tracker.c
    src/core/statistics.c
    src/core/traffic_analyzer.c
    src/detection/bandwidth_detector.c
    src/detection/connection_detector.c
    src/detection/endpoint_detector.c
    src/detection/rules.c
    src/detection/anomaly_engine.c
    src/simulator/traffic_generator.c
    src/simulator/scenarios.c
    src/simulator/simulator.c
    src/storage/logger.c
    src/storage/export_csv.c
    src/storage/report.c
    src/ui/dashboard.c
)

add_library(whofi_core STATIC ${WHOFI_CORE_SOURCES})
target_include_directories(whofi_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    ${WHOFI_PCAP_INCLUDE_DIRS}
)
target_compile_options(whofi_core PRIVATE
    -Wall -Wextra -Wpedantic -Werror=implicit-function-declaration
)
target_link_libraries(whofi_core PUBLIC
    Threads::Threads
    m
    ${WHOFI_PCAP_LIBRARIES}
)

if(WHOFI_HAVE_LIBPCAP)
    target_compile_definitions(whofi_core PUBLIC HAVE_LIBPCAP=1)
endif()

if(ENABLE_ASAN)
    target_compile_options(whofi_core PUBLIC -fsanitize=address -fno-omit-frame-pointer)
    target_link_options(whofi_core PUBLIC -fsanitize=address)
endif()

if(ENABLE_UBSAN)
    target_compile_options(whofi_core PUBLIC -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    target_link_options(whofi_core PUBLIC -fsanitize=undefined)
endif()

add_executable(whofi src/main.c)
set_target_properties(whofi PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
target_compile_options(whofi PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(whofi PRIVATE whofi_core)

enable_testing()

set(WHOFI_TEST_SOURCES
    tests/test_main.c
    tests/unit/test_config.c
    tests/unit/test_ring_buffer.c
    tests/unit/test_packet_parser.c
    tests/unit/test_device_tracker.c
    tests/unit/test_statistics.c
    tests/unit/test_anomaly.c
    tests/unit/test_report.c
)

add_executable(whofi_tests ${WHOFI_TEST_SOURCES})
set_target_properties(whofi_tests PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
target_compile_options(whofi_tests PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(whofi_tests PRIVATE whofi_core)
add_test(NAME whofi_unit_and_integration_tests COMMAND whofi_tests)
set_tests_properties(whofi_unit_and_integration_tests PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
)
add_test(NAME whofi_cli_session_round_trip
    COMMAND "${CMAKE_COMMAND}" "-DWHOFI=$<TARGET_FILE:whofi>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/session.cmake"
)

# The dashboard needs a real terminal, so this test drives it through a pseudo-terminal.
find_package(Python3 3.9 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME whofi_dashboard_pty
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/dashboard_pty.py"
                "$<TARGET_FILE:whofi>"
    )
    add_test(NAME whofi_dashboard_pty_ascii
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/dashboard_pty.py"
                "$<TARGET_FILE:whofi>" --ascii
    )
endif()
