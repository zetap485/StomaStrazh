add_executable(stomastorazh_core_tests core_tests.cpp)
target_link_libraries(stomastorazh_core_tests PRIVATE stomastorazh_core)

foreach(scenario IN ITEMS signature hashing traversal path_boundaries read_errors cancellation invalid_database)
    add_test(NAME core.${scenario} COMMAND stomastorazh_core_tests ${scenario})
    set_tests_properties(core.${scenario} PROPERTIES TIMEOUT 30)
endforeach()
