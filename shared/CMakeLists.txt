# Bazarish project (c) 2026
add_library(bazarish_server_shared STATIC
    CommandLine.cpp
    EventGate.cpp
    FrontSpec.cpp
    Health.cpp
    FrontFiles.cpp
    I2pFront.cpp
    LogFeed.cpp
    LogRing.cpp
    LoginRelay.cpp
    OpsClient.cpp
    OpsGate.cpp
    OpsSettings.cpp
    PeerSlots.cpp
    RateLimiter.cpp
    Restart.cpp
    ServiceReady.cpp
    SessionStore.cpp
    StateIdentity.cpp
    TlsPipe.cpp
    TunnelFace.cpp
    UnfinishedWrites.cpp
    WebFace.cpp
)
target_include_directories(bazarish_server_shared PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(bazarish_server_shared PUBLIC bazarish_common)
target_compile_options(bazarish_server_shared PRIVATE -Wall -Wextra -Werror)

add_library(bazarish_server_qr STATIC QrSvg.cpp QrText.cpp SignInScan.cpp)
target_include_directories(bazarish_server_qr PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
find_library(QRENCODE_LIBRARY NAMES qrencode REQUIRED)
find_path(QRENCODE_INCLUDE_DIR NAMES qrencode.h REQUIRED)
target_include_directories(bazarish_server_qr PRIVATE ${QRENCODE_INCLUDE_DIR})
target_link_libraries(bazarish_server_qr PUBLIC bazarish_server_shared PRIVATE ${QRENCODE_LIBRARY})
target_compile_options(bazarish_server_qr PRIVATE -Wall -Wextra -Werror)

function(bazarish_server_test name library)
    set(source tests/${name}.cpp)
    if(ARGC GREATER 2)
        set(source ${ARGV2})
    endif()
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE ${library} bazarish_test_util)
    target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

bazarish_server_test(TestCommandLine bazarish_server_shared TestCommandLine.cpp)
bazarish_server_test(TestRestart bazarish_server_shared TestRestart.cpp)
bazarish_server_test(TestFrontSpec bazarish_server_shared TestFrontSpec.cpp)
bazarish_server_test(TestHealth bazarish_server_shared TestHealth.cpp)
bazarish_server_test(TestRateLimiter bazarish_server_shared TestRateLimiter.cpp)
bazarish_server_test(TestTlsPipe bazarish_server_shared TestTlsPipe.cpp)
bazarish_server_test(TestSessionStore bazarish_server_shared TestSessionStore.cpp)
bazarish_server_test(TestQrSvg bazarish_server_qr TestQrSvg.cpp)
bazarish_server_test(TestLogRing bazarish_server_shared TestLogRing.cpp)
bazarish_server_test(TestLogFeed bazarish_server_shared TestLogFeed.cpp)
bazarish_server_test(TestStateIdentity bazarish_server_shared TestStateIdentity.cpp)
bazarish_server_test(TestServiceReady bazarish_server_shared TestServiceReady.cpp)
bazarish_server_test(TestPeerSlots bazarish_server_shared TestPeerSlots.cpp)
