add_executable(stomastorazh_core_tests core_tests.cpp)
target_link_libraries(stomastorazh_core_tests PRIVATE stomastorazh_core)

foreach(scenario IN ITEMS signature hashing traversal path_boundaries read_errors cancellation invalid_database heuristics parallel)
    add_test(NAME core.${scenario} COMMAND stomastorazh_core_tests ${scenario})
    set_tests_properties(core.${scenario} PROPERTIES TIMEOUT 30)
endforeach()

add_executable(storage_tests storage_tests.cpp)
target_link_libraries(storage_tests PRIVATE stomastorazh_core)
add_test(NAME storage.transactions COMMAND storage_tests)

if(STOMA_GUI)
    add_executable(traffic_tests traffic_tests.cpp)
    target_link_libraries(traffic_tests PRIVATE stoma_traffic)
    add_test(NAME traffic.capture COMMAND traffic_tests
        "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/traffic_demo.pcap" "${CMAKE_CURRENT_SOURCE_DIR}/traffic_tests.cpp")

    add_executable(local_update_tests local_update_tests.cpp)
    target_link_libraries(local_update_tests PRIVATE stoma_services)
    add_test(NAME engine.local_update COMMAND local_update_tests "${PROJECT_SOURCE_DIR}/data/signatures.db")
    add_executable(acceptance_tests acceptance_tests.cpp)
    target_link_libraries(acceptance_tests PRIVATE stoma_services)
    add_test(NAME desktop.acceptance COMMAND acceptance_tests "${PROJECT_SOURCE_DIR}/data/signatures.db")
    set_tests_properties(desktop.acceptance PROPERTIES TIMEOUT 60)
    add_executable(clam_tests clam_tests.cpp)
    target_link_libraries(clam_tests PRIVATE stoma_services)
    add_test(NAME engine.cancel COMMAND clam_tests)
    add_executable(background_tests background_tests.cpp)
    target_link_libraries(background_tests PRIVATE stoma_services)
    add_test(NAME protection.background COMMAND background_tests)
    add_test(NAME protection.direct COMMAND background_tests --direct)
    set_tests_properties(protection.background protection.direct PROPERTIES TIMEOUT 60)
    add_executable(controls_tests controls_tests.cpp)
    target_link_libraries(controls_tests PRIVATE stoma_ui)
    add_custom_command(TARGET controls_tests POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${PROJECT_SOURCE_DIR}/data" "$<TARGET_FILE_DIR:controls_tests>/data"
        VERBATIM)
    add_test(NAME desktop.controls COMMAND controls_tests)
    set_tests_properties(desktop.controls PROPERTIES TIMEOUT 60 ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
    add_test(NAME desktop.smoke COMMAND stoma_desktop --smoke-test)
    set_tests_properties(desktop.smoke PROPERTIES TIMEOUT 90 ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()
