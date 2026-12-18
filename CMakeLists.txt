cmake_minimum_required(VERSION 3.16)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
   project(veritrie LANGUAGES CXX)
   set(CMAKE_CXX_STANDARD 20)
   set(CMAKE_CXX_STANDARD_REQUIRED ON)
   set(CMAKE_CXX_EXTENSIONS OFF)
   if(NOT DEFINED ROOT_BINARY_DIR)
      set(ROOT_BINARY_DIR ${CMAKE_BINARY_DIR})
   endif()
endif()

enable_testing()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED Crypto)

add_library(veritrie
   src/sal.cpp
   src/chunked_merkle.cpp
   src/cow_art.cpp
   src/dax_extent.cpp
   src/dwal_engine.cpp
   src/live_sql.cpp
   src/merkleizer.cpp
   src/merkle_verify.cpp
   src/node_mode.cpp
   src/pinned_handle.cpp
   src/proof_json.cpp
   src/realtime_bus.cpp
   src/store.cpp
   src/tx_session.cpp)
target_compile_features(veritrie PUBLIC cxx_std_20)
target_include_directories(veritrie PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(veritrie PUBLIC Threads::Threads OpenSSL::Crypto)

macro(veritrie_register_test target_name)
   set_target_properties(${target_name} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${ROOT_BINARY_DIR})
   if(COMMAND native_test)
      native_test(${target_name})
   else()
      add_test(NAME ${target_name} COMMAND ${target_name})
   endif()
endmacro()

add_executable(veritrie-sal-tests test/sal_bdd_tests.cpp)
target_link_libraries(veritrie-sal-tests PUBLIC veritrie)
veritrie_register_test(veritrie-sal-tests)

add_executable(veritrie-art-tests test/cow_art_bdd_tests.cpp)
target_link_libraries(veritrie-art-tests PUBLIC veritrie)
veritrie_register_test(veritrie-art-tests)

add_executable(veritrie-dwal-tests test/dwal_bdd_tests.cpp)
target_link_libraries(veritrie-dwal-tests PUBLIC veritrie)
veritrie_register_test(veritrie-dwal-tests)

add_executable(veritrie-proof-tests test/proof_bdd_tests.cpp)
target_link_libraries(veritrie-proof-tests PUBLIC veritrie)
veritrie_register_test(veritrie-proof-tests)

add_executable(veritrie-tx-tests test/tx_session_bdd_tests.cpp)
target_link_libraries(veritrie-tx-tests PUBLIC veritrie)
veritrie_register_test(veritrie-tx-tests)

add_executable(veritrie-realtime-tests test/realtime_bus_bdd_tests.cpp)
target_link_libraries(veritrie-realtime-tests PUBLIC veritrie)
veritrie_register_test(veritrie-realtime-tests)

add_executable(veritrie-live-sql-tests test/live_sql_bdd_tests.cpp)
target_link_libraries(veritrie-live-sql-tests PUBLIC veritrie)
veritrie_register_test(veritrie-live-sql-tests)

add_executable(veritrie-node-mode-tests test/node_mode_bdd_tests.cpp)
target_link_libraries(veritrie-node-mode-tests PUBLIC veritrie)
veritrie_register_test(veritrie-node-mode-tests)

add_executable(veritrie-store-tests test/store_bdd_tests.cpp)
target_link_libraries(veritrie-store-tests PUBLIC veritrie)
veritrie_register_test(veritrie-store-tests)

add_executable(veritrie-proof-tool tools/veritrie_proof_tool.cpp)
target_link_libraries(veritrie-proof-tool PUBLIC veritrie)
set_target_properties(veritrie-proof-tool PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${ROOT_BINARY_DIR})

option(VERITRIE_BUILD_BENCH "Build veritrie storage benchmarks" OFF)
if(VERITRIE_BUILD_BENCH)
   set(_bench_src "${CMAKE_CURRENT_SOURCE_DIR}/../../bench/veritrie_bench.cpp")
   if(EXISTS "${_bench_src}")
      add_executable(veritrie_bench "${_bench_src}")
      target_link_libraries(veritrie_bench PUBLIC veritrie)
      find_package(SQLite3 QUIET)
      if(SQLite3_FOUND)
         target_compile_definitions(veritrie_bench PRIVATE WITH_SQLITE)
         target_link_libraries(veritrie_bench PRIVATE SQLite::SQLite3)
      endif()
      set_target_properties(veritrie_bench PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${ROOT_BINARY_DIR})
   endif()

   set(_fanout_bench_src "${CMAKE_CURRENT_SOURCE_DIR}/../../bench/realtime_fanout_bench.cpp")
   if(EXISTS "${_fanout_bench_src}")
      add_executable(realtime_fanout_bench "${_fanout_bench_src}")
      target_link_libraries(realtime_fanout_bench PUBLIC veritrie)
      set_target_properties(realtime_fanout_bench PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${ROOT_BINARY_DIR})
   endif()

   set(_workstream_bench_src "${CMAKE_CURRENT_SOURCE_DIR}/../../bench/workstreams/workstream_bench.cpp")
   if(EXISTS "${_workstream_bench_src}")
      add_executable(workstream_eval_bench "${_workstream_bench_src}")
      target_include_directories(workstream_eval_bench PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../bench/workstreams")
      target_link_libraries(workstream_eval_bench PUBLIC veritrie Threads::Threads OpenSSL::Crypto)
      set_target_properties(workstream_eval_bench PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${ROOT_BINARY_DIR})
   endif()
endif()
