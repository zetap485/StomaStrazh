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

    add_executable(clam_tests clam_tests.cpp)
    target_link_libraries(clam_tests PRIVATE stoma_services)
    add_test(NAME engine.cancel COMMAND clam_tests)
    add_executable(background_tests background_tests.cpp)
    target_link_libraries(background_tests PRIVATE stoma_services)
    add_test(NAME protection.background COMMAND background_tests)
    add_test(NAME protection.direct COMMAND background_tests --direct)
    set_tests_properties(protection.background protection.direct PROPERTIES TIMEOUT 60)
    add_test(NAME desktop.smoke COMMAND stoma_desktop --smoke-test)
    set_tests_properties(desktop.smoke PROPERTIES TIMEOUT 90 ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()
