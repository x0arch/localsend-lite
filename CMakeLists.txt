cmake_minimum_required(VERSION 3.16)
project(localsend-lite VERSION 0.2.1 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

if(WIN32)
    set(PLATFORM_SRC platform_win32.c)
elseif(APPLE)
    set(PLATFORM_SRC platform_macos.c)
else()
    set(PLATFORM_SRC platform_linux.c)
endif()

set(CORE_SRCS
    json.c
    crypto.c
    net.c
    daemon.c
    client.c
    ${PLATFORM_SRC}
)

add_executable(send main.c ${CORE_SRCS})
target_link_libraries(send PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

add_executable(test-localsend test-localsend.c ${CORE_SRCS})
target_link_libraries(test-localsend PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

if(WIN32)
    foreach(tgt send test-localsend)
        target_compile_definitions(${tgt} PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_link_libraries(${tgt} PRIVATE
            ws2_32 iphlpapi advapi32 psapi shell32 ole32 user32 crypt32 bcrypt uuid
        )
    endforeach()
elseif(NOT APPLE)
    foreach(tgt send test-localsend)
        target_compile_definitions(${tgt} PRIVATE _GNU_SOURCE)
    endforeach()
endif()

if(MSVC)
    target_compile_options(send PRIVATE /W4 /utf-8)
    target_compile_options(test-localsend PRIVATE /W4 /utf-8)
else()
    target_compile_options(send PRIVATE -Wall -Wextra -Wshadow)
    target_compile_options(test-localsend PRIVATE -Wall -Wextra -Wshadow -UNDEBUG)
endif()

enable_testing()
add_test(NAME localsend-c-tests COMMAND test-localsend)

install(TARGETS send RUNTIME DESTINATION bin)
