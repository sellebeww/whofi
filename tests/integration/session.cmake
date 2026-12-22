string(RANDOM LENGTH 12 ALPHABET 0123456789abcdef token)
set(work "${CMAKE_CURRENT_BINARY_DIR}/session-test-${token}")
file(MAKE_DIRECTORY "${work}")

function(run_cli expected)
    execute_process(
        COMMAND "${WHOFI}" ${ARGN}
        WORKING_DIRECTORY "${work}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE stdout
        ERROR_VARIABLE stderr
        TIMEOUT 10
    )
    if(NOT result STREQUAL expected)
        message(FATAL_ERROR "whofi ${ARGN} returned ${result}\n${stdout}\n${stderr}")
    endif()
    set(cli_stdout "${stdout}" PARENT_SCOPE)
    set(cli_stderr "${stderr}" PARENT_SCOPE)
endfunction()

run_cli(0 --simulate normal --events 3 --seed 0 --no-tui)
file(GLOB logs "${work}/data/*.jsonl")
file(GLOB exports "${work}/data/*.csv")
list(LENGTH logs log_count)
list(LENGTH exports export_count)
if(NOT log_count EQUAL 1 OR NOT export_count EQUAL 1 OR
   NOT cli_stdout MATCHES "Packets Observed : 3")
    message(FATAL_ERROR "Simulation did not produce the expected outputs")
endif()

run_cli(0 --report)
if(NOT cli_stdout MATCHES "SIMULATION" OR
   NOT cli_stdout MATCHES "sampled packet records")
    message(FATAL_ERROR "Report did not discover the session\n${cli_stdout}")
endif()

file(WRITE "${work}/data/whofi_session_fixture.jsonl" [=[
{"timestamp":"2024-03-01T09:00:00Z","event_type":"SESSION_START","source":"SIMULATION","interface":"simulated0"}
{"timestamp":"2024-03-01T09:00:01Z","event_type":"PACKET_METADATA","src_ip":"192.0.2.15","protocol":"TCP","bytes":1024,"direction":"OUTBOUND","malformed":false}
{"timestamp":"2024-03-01T09:00:03Z","event_type":"SESSION_END","source":"WHOFI","interface":"simulated0"}
]=])
set(log "${work}/data/whofi_session_fixture.jsonl")
run_cli(0 --report --config "${log}")
if(NOT cli_stdout MATCHES "2024-03-01 09:00:00 UTC" OR
   NOT cli_stdout MATCHES "Duration[ ]+: 3 seconds" OR
   NOT cli_stdout MATCHES "Inbound / Out[ ]+: 0 B / 1.00 KB")
    message(FATAL_ERROR "Report did not preserve the log's timestamps or direction\n${cli_stdout}")
endif()

run_cli(0 --export-csv --config "${log}" --output report.csv)
file(READ "${work}/report.csv" csv)
if(NOT csv MATCHES "SESSION_SUMMARY,2024-03-01T09:00:00Z,-,-,-,WHOFI,SIMULATION,1,1024,")
    message(FATAL_ERROR "Unexpected CSV contents\n${csv}")
endif()

file(SHA256 "${log}" before)
run_cli(1 --export-csv --config "${log}" --output "${log}")
file(SHA256 "${log}" after)
if(NOT before STREQUAL after OR NOT cli_stderr MATCHES "refers to the input JSONL")
    message(FATAL_ERROR "Export failed to protect the input log")
endif()

set(bad_log "${work}/bad.jsonl")
foreach(contents "" "not json\n{\"timestamp\":\"2024-13-01T09:00:00Z\",\"event_type\":\"SESSION_START\"}\n{\"timestamp\":\"2024")
    file(WRITE "${bad_log}" "${contents}")
    foreach(mode --report --export-csv)
        run_cli(1 ${mode} --config "${bad_log}" --output bad.out)
        if(NOT cli_stderr MATCHES "Cannot read session records" OR EXISTS "${work}/bad.out")
            message(FATAL_ERROR "Invalid log was not rejected cleanly\n${cli_stderr}")
        endif()
    endforeach()
endforeach()

string(REPEAT "{\"timestamp\":\"2024-03-01T09:00:01Z\",\"event_type\":\"PACKET_METADATA\",\"src_ip\":\"192.0.2.15\",\"bytes\":1}\n"
       20000 large_contents)
file(WRITE "${work}/large.jsonl" "${large_contents}")
run_cli(0 --report --config "${work}/large.jsonl")
if(NOT cli_stdout MATCHES "Packets Observed : 20000\n")
    message(FATAL_ERROR "Large log was not fully reported\n${cli_stdout}")
endif()

file(REMOVE_RECURSE "${work}")
