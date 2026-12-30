# 编译选项：统一为项目目标设置特性、警告和可选的 sanitizer。
# SPDX-License-Identifier: GPL-3.0-only
# 优化等级不在这里设置，由构建脚本传入。

function(ApplyProjectOptions targetName)
    target_compile_features(${targetName} PRIVATE cxx_std_17)
    set_target_properties(${targetName} PROPERTIES CXX_EXTENSIONS OFF)

    # 禁止 C++ 标准库头文件与运行时特性，保证不依赖 libstdc++
    target_compile_options(${targetName} PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-nostdinc++>
        $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
        $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
        $<$<COMPILE_LANGUAGE:CXX>:-fno-threadsafe-statics>
        $<$<COMPILE_LANGUAGE:CXX>:-Wall>
        $<$<COMPILE_LANGUAGE:CXX>:-Wextra>
        $<$<COMPILE_LANGUAGE:CXX>:-Wshadow>
        $<$<COMPILE_LANGUAGE:CXX>:-Wconversion>
        $<$<COMPILE_LANGUAGE:CXX>:-Werror>
    )

    target_include_directories(${targetName} PRIVATE
        ${PROJECT_SOURCE_DIR}/Source
        ${PROJECT_SOURCE_DIR}/Tests
    )

    if(ENABLE_SANITIZERS)
        target_compile_options(${targetName} PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-fno-omit-frame-pointer>
            $<$<COMPILE_LANGUAGE:CXX>:-fsanitize=address,undefined>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-sanitize=vptr>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-sanitize-recover=all>
        )
        target_link_options(${targetName} PRIVATE -fsanitize=address,undefined)
    endif()

    # 用 gcc 链接，不带 libstdc++
    get_target_property(targetType ${targetName} TYPE)
    if(targetType STREQUAL "EXECUTABLE")
        set_target_properties(${targetName} PROPERTIES LINKER_LANGUAGE C)
    endif()
endfunction()
