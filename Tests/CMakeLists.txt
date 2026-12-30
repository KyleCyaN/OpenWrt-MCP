# 测试配置：单元测试程序、失败探针、工具目录生成器测试与规则检查。
# SPDX-License-Identifier: GPL-3.0-only

set(testSupportSources
    ${PROJECT_SOURCE_DIR}/Tests/Support/TestFramework.cpp
    ${PROJECT_SOURCE_DIR}/Tests/Support/TestMain.cpp
)
file(GLOB_RECURSE unitTestSources CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/Tests/Unit/*Test.cpp)

# 单元测试
add_executable(OpenWrtMcpTests ${testSupportSources} ${unitTestSources})
target_link_libraries(OpenWrtMcpTests PRIVATE OpenWrtMcpCore)
ApplyProjectOptions(OpenWrtMcpTests)
add_test(NAME UnitTests COMMAND OpenWrtMcpTests)

# 设备端工具清单导出
add_executable(ExportCatalog
    ${PROJECT_SOURCE_DIR}/Tests/Catalog/ExportCatalog.cpp
)
target_link_libraries(ExportCatalog PRIVATE OpenWrtMcpCore)
ApplyProjectOptions(ExportCatalog)
add_test(NAME DeviceToolsUpToDate
    COMMAND ExportCatalog --check ${PROJECT_SOURCE_DIR}/Desktop/Catalog/DeviceTools.json
)

# 失败探针：必须被 ctest 判为失败
add_executable(TestFrameworkFailingProbe
    ${PROJECT_SOURCE_DIR}/Tests/Support/TestFramework.cpp
    ${PROJECT_SOURCE_DIR}/Tests/Support/TestMain.cpp
    ${PROJECT_SOURCE_DIR}/Tests/Support/FailingProbe.cpp
)
ApplyProjectOptions(TestFrameworkFailingProbe)
add_test(NAME FailureIsDetected COMMAND TestFrameworkFailingProbe)
set_tests_properties(FailureIsDetected PROPERTIES WILL_FAIL TRUE)

# 工具目录生成器测试
add_test(NAME ToolCatalogGenerator
    COMMAND ${CMAKE_COMMAND}
        -DprojectDir=${PROJECT_SOURCE_DIR}
        -DworkDir=${CMAKE_CURRENT_BINARY_DIR}/ToolCatalog
        -P ${PROJECT_SOURCE_DIR}/Tests/Support/ToolCatalogTest.cmake
)

# 规则检查
add_test(NAME RuleChecker
    COMMAND bash ${PROJECT_SOURCE_DIR}/Tests/Support/CheckRulesTest.sh ${PROJECT_SOURCE_DIR}
)

# 模糊测试：编译器检查和核心库插桩在根 CMakeLists.txt
if(ENABLE_FUZZ)
    file(GLOB fuzzSources CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/Tests/Fuzz/*Fuzz.cpp)
    foreach(fuzzSource ${fuzzSources})
        get_filename_component(fuzzName "${fuzzSource}" NAME_WE)
        add_executable(${fuzzName} ${fuzzSource})
        target_link_libraries(${fuzzName} PRIVATE OpenWrtMcpCore)
        ApplyProjectOptions(${fuzzName})
        target_compile_options(${fuzzName} PRIVATE -fsanitize=fuzzer-no-link,address)
        target_link_options(${fuzzName} PRIVATE -fsanitize=fuzzer,address)
        # libFuzzer 自身需要 C++ 运行时，只在开发机上使用；必须在 ApplyProjectOptions 之后设置
        set_target_properties(${fuzzName} PROPERTIES LINKER_LANGUAGE CXX)
    endforeach()
endif()
