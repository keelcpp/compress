cmake_minimum_required(VERSION 3.21)
project(keel_compress VERSION 1.1.2 LANGUAGES CXX)

option(KEEL_COMPRESS_WITH_HIGHWAY "Enable Google Highway SIMD acceleration in keel_compress" ON)
option(KEEL_COMPRESS_NO_EXCEPTIONS_RTTI "Compile keel_compress without C++ exceptions and RTTI" OFF)
option(KEEL_COMPRESS_WARNINGS_AS_ERRORS "Treat compiler warnings as errors in keel_compress" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_COMPRESS_BUILD_TESTS "Build keel_compress unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_COMPRESS_BUILD_BENCHMARKS "Build keel_compress benchmarks against system libraries" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel)
    find_package(keel 1.6.0 QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/../keel" CACHE PATH "Local keel checkout")
    endif()
    if(KEEL_COMPRESS_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        765ce123f5bf50a346e8f08ea81cf303f4409712
    )
    FetchContent_MakeAvailable(keel)
endif()

if(KEEL_COMPRESS_WITH_HIGHWAY)
    if(NOT TARGET hwy)
        find_package(hwy QUIET CONFIG)
        if(TARGET hwy::hwy AND NOT TARGET hwy)
            add_library(hwy ALIAS hwy::hwy)
        endif()
    endif()
    if(NOT TARGET hwy)
        include(FetchContent)
        if(NOT DEFINED FETCHCONTENT_SOURCE_DIR_HIGHWAY)
            foreach(_hwy_cand
                "${CMAKE_CURRENT_SOURCE_DIR}/../image/build/_deps/highway-src"
                "${CMAKE_CURRENT_SOURCE_DIR}/../fft/build/_deps/highway-src"
                "${CMAKE_CURRENT_SOURCE_DIR}/../linalg/build/_deps/highway-src"
            )
                if(EXISTS "${_hwy_cand}/CMakeLists.txt")
                    set(FETCHCONTENT_SOURCE_DIR_HIGHWAY "${_hwy_cand}" CACHE PATH "Local Highway checkout")
                    break()
                endif()
            endforeach()
        endif()
        set(HWY_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
        set(HWY_ENABLE_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(HWY_ENABLE_INSTALL ON CACHE BOOL "" FORCE)
        set(HWY_ENABLE_CONTRIB OFF CACHE BOOL "" FORCE)
        set(_keel_compress_saved_warn_deprecated "${CMAKE_WARN_DEPRECATED}")
        set(CMAKE_WARN_DEPRECATED OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            highway
            GIT_REPOSITORY https://github.com/google/highway.git
            GIT_TAG        1.2.0
            GIT_SHALLOW    TRUE
        )
        FetchContent_MakeAvailable(highway)
        if(DEFINED _keel_compress_saved_warn_deprecated AND NOT "${_keel_compress_saved_warn_deprecated}" STREQUAL "")
            set(CMAKE_WARN_DEPRECATED "${_keel_compress_saved_warn_deprecated}" CACHE BOOL "" FORCE)
        endif()
    endif()
endif()

set(KEEL_COMPRESS_SOURCES
    src/checksum.cpp
    src/deflate.cpp
    src/gzip.cpp
    src/lz4.cpp
    src/zip.cpp
)
if(KEEL_COMPRESS_WITH_HIGHWAY)
    list(APPEND KEEL_COMPRESS_SOURCES src/compress_highway.cpp)
endif()

add_library(keel_compress STATIC ${KEEL_COMPRESS_SOURCES})
add_library(keel::compress ALIAS keel_compress)

target_link_libraries(keel_compress PUBLIC keel::keel)
if(KEEL_COMPRESS_WITH_HIGHWAY)
    target_link_libraries(keel_compress PRIVATE hwy)
    target_compile_definitions(keel_compress PRIVATE KEEL_COMPRESS_WITH_HIGHWAY=1)
    get_target_property(_keel_compress_hwy_inc hwy INTERFACE_INCLUDE_DIRECTORIES)
    if(_keel_compress_hwy_inc)
        target_include_directories(keel_compress SYSTEM PRIVATE ${_keel_compress_hwy_inc})
    endif()
endif()

target_compile_features(keel_compress PUBLIC cxx_std_20)
set_target_properties(keel_compress PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_compress
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

if(MSVC)
    target_compile_options(keel_compress PRIVATE /bigobj)
    if(KEEL_COMPRESS_WITH_HIGHWAY AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        set_source_files_properties(src/compress_highway.cpp PROPERTIES COMPILE_OPTIONS "/wd4127")
    endif()
    if(KEEL_COMPRESS_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_compress PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_compress PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    if(KEEL_COMPRESS_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_compress PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_COMPRESS_BUILD_TESTS)
    enable_testing()
endif()

keel_enforce_guidelines(keel_compress
    SCOPE ALL
    BAN_STL ON
    BAN_RAW_INTS ALL
    BAN_RAW_FLOATS ALL
    BAN_ARITHMETIC_STATIC_CAST ALL
    ALLOW_STDEXCEPT OFF
    HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    SCAN_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
    ALLOWED_ANGLE_PREFIXES "hwy/"
    STANDALONE_HEADERS ${KEEL_COMPRESS_BUILD_TESTS}
    TEST_NAME test_guidelines_headers
    WARNINGS ON
    WARNINGS_AS_ERRORS ${KEEL_COMPRESS_WARNINGS_AS_ERRORS}
)

include(CMakePackageConfigHelpers)
install(TARGETS keel_compress EXPORT keel_compressTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_compressTargets
    FILE keel_compressTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_compress
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_compressConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_compressConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_compress
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_compressConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_compressConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_compressConfigVersion.cmake"
    DESTINATION lib/cmake/keel_compress
)

if(KEEL_COMPRESS_BUILD_TESTS)
    enable_testing()

    add_executable(test_compress tests/test_compress.cpp)
    target_link_libraries(test_compress PRIVATE keel::compress)
    keel_enforce_guidelines(test_compress
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        ALLOW_STDEXCEPT OFF
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_COMPRESS_WARNINGS_AS_ERRORS}
    )
    add_test(NAME test_compress COMMAND test_compress)

    get_target_property(KEEL_CORE_INC_DIRS keel::keel INTERFACE_INCLUDE_DIRECTORIES)
    set(KEEL_CORE_INC_CLEAN "")
    foreach(IDIR IN LISTS KEEL_CORE_INC_DIRS)
        string(REGEX REPLACE "\\$<BUILD_INTERFACE:([^>]+)>" "\\1" IDIR_STRIPPED "${IDIR}")
        if(NOT IDIR_STRIPPED MATCHES "\\$<INSTALL_INTERFACE:" AND EXISTS "${IDIR_STRIPPED}")
            list(APPEND KEEL_CORE_INC_CLEAN "${IDIR_STRIPPED}")
        endif()
    endforeach()
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_CORE_INC_CLEAN}")
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )
endif()

if(KEEL_COMPRESS_BUILD_BENCHMARKS)
    add_executable(bench_vs_system benchmarks/bench_vs_system.cpp)
    target_link_libraries(bench_vs_system PRIVATE keel::compress)
    keel_enforce_guidelines(bench_vs_system
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        ALLOW_STDEXCEPT OFF
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_COMPRESS_WARNINGS_AS_ERRORS}
    )
endif()
