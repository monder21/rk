add_executable(extension_bin)
target_sources(extension_bin PRIVATE vmrk_intel.cpp)
target_link_libraries(extension_bin PRIVATE runtime bsl loader syscall lib)
