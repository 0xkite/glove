include_guard(GLOBAL)

include(CheckCXXCompilerFlag)
include(CheckLinkerFlag)

# glove_apply_build_performance(<interface-target>)
#
# Probes optional link-time and debug-info levers that shorten build/link
# latency without changing runtime semantics. Every flag is probed so an
# unsupported toolchain cleanly falls back to platform defaults.
function(glove_apply_build_performance target)
    set(applied "")

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        string(TOUPPER "${GLOVE_FAST_LINKER}" _linker_mode)
        if(_linker_mode STREQUAL "AUTO")
            foreach(_candidate IN ITEMS mold lld)
                set(_flag "-fuse-ld=${_candidate}")
                string(MAKE_C_IDENTIFIER "GLOVE_HAS_LINKER_${_candidate}" _var)
                check_linker_flag(CXX "${_flag}" ${_var})
                if(${_var})
                    target_link_options(${target} INTERFACE "${_flag}")
                    list(APPEND applied "${_candidate}")
                    break()
                endif()
            endforeach()
        elseif(NOT _linker_mode STREQUAL "OFF")
            set(_flag "-fuse-ld=${GLOVE_FAST_LINKER}")
            string(MAKE_C_IDENTIFIER "GLOVE_HAS_LINKER_${GLOVE_FAST_LINKER}" _var)
            check_linker_flag(CXX "${_flag}" ${_var})
            if(${_var})
                target_link_options(${target} INTERFACE "${_flag}")
                list(APPEND applied "${GLOVE_FAST_LINKER}")
            else()
                message(FATAL_ERROR "GLOVE_FAST_LINKER='${GLOVE_FAST_LINKER}' is not supported by this toolchain")
            endif()
        endif()

        if(GLOVE_SPLIT_DWARF)
            check_cxx_compiler_flag("-gsplit-dwarf" GLOVE_HAS_SPLIT_DWARF)
            if(GLOVE_HAS_SPLIT_DWARF)
                target_compile_options(${target} INTERFACE
                    "$<$<OR:$<CONFIG:Debug>,$<CONFIG:RelWithDebInfo>>:-gsplit-dwarf>")
                list(APPEND applied "split-dwarf")
            endif()
        endif()
    endif()

    # Dead-strip unreferenced functions/data in non-Debug, non-sanitizer,
    # non-coverage builds so static-library binaries ship a minimal surface.
    if(NOT GLOVE_COVERAGE AND (NOT GLOVE_SANITIZER OR GLOVE_SANITIZER STREQUAL "none"))
        if(APPLE)
            check_linker_flag(CXX "-Wl,-dead_strip" GLOVE_HAS_DEAD_STRIP)
            if(GLOVE_HAS_DEAD_STRIP)
                target_link_options(${target} INTERFACE
                    "$<$<NOT:$<CONFIG:Debug>>:-Wl,-dead_strip>")
                list(APPEND applied "dead-strip")
            endif()
        elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            check_cxx_compiler_flag("-ffunction-sections" GLOVE_HAS_FUNCTION_SECTIONS)
            check_cxx_compiler_flag("-fdata-sections" GLOVE_HAS_DATA_SECTIONS)
            check_linker_flag(CXX "-Wl,--gc-sections" GLOVE_HAS_GC_SECTIONS)
            if(GLOVE_HAS_FUNCTION_SECTIONS AND GLOVE_HAS_DATA_SECTIONS AND GLOVE_HAS_GC_SECTIONS)
                target_compile_options(${target} INTERFACE
                    "$<$<NOT:$<CONFIG:Debug>>:-ffunction-sections>"
                    "$<$<NOT:$<CONFIG:Debug>>:-fdata-sections>")
                target_link_options(${target} INTERFACE
                    "$<$<NOT:$<CONFIG:Debug>>:-Wl,--gc-sections>")
                list(APPEND applied "gc-sections")
            endif()
        endif()
    endif()

    if(applied)
        list(JOIN applied ", " _applied_text)
        set(GLOVE_BUILD_PERF_APPLIED "${_applied_text}" PARENT_SCOPE)
    else()
        set(GLOVE_BUILD_PERF_APPLIED "default" PARENT_SCOPE)
    endif()
endfunction()

# glove_enable_glaze_pch(<target> <glaze_source>...)
#
# Precompiles <glaze/json.hpp> for the listed Glaze-consuming translation units
# in <target> while marking all other translation units in <target> with
# SKIP_PRECOMPILE_HEADERS so non-Glaze sources incur neither PCH load overhead
# nor hidden header coupling. When the shared `glove_glaze_pch` anchor target
# exists, all static libraries reuse its single compiled PCH instead of
# rebuilding `<glaze/json.hpp>` once per library.
function(glove_enable_glaze_pch target)
    if(NOT GLOVE_USE_PCH)
        return()
    endif()
    set(_glaze_sources ${ARGN})
    if(NOT _glaze_sources)
        return()
    endif()

    if(TARGET glove_glaze_pch)
        target_precompile_headers(${target} REUSE_FROM glove_glaze_pch)
    else()
        target_precompile_headers(${target} PRIVATE <glaze/json.hpp>)
    endif()

    get_target_property(_all_sources ${target} SOURCES)
    foreach(_src IN LISTS _all_sources)
        if(_src MATCHES "\\.(cpp|cc|cxx)$")
            list(FIND _glaze_sources "${_src}" _idx)
            if(_idx EQUAL -1)
                set_source_files_properties("${_src}" PROPERTIES SKIP_PRECOMPILE_HEADERS ON)
            endif()
        endif()
    endforeach()
endfunction()
