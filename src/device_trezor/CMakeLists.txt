# Copyright (c) 2014-2022, The Monero Project
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

set(TREZOR_PROTOB_H
        trezor/messages/messages.pb.h
        trezor/messages/messages-common.pb.h
        trezor/messages/messages-management.pb.h
        trezor/messages/messages-monero.pb.h
        trezor/messages/messages-crypto.pb.h
        trezor/messages/messages-thp.pb.h
        trezor/messages/messages-wplus.pb.h
)

set(TREZOR_PROTOB_CPP
        trezor/messages/messages.pb.cc
        trezor/messages/messages-common.pb.cc
        trezor/messages/messages-management.pb.cc
        trezor/messages/messages-monero.pb.cc
        trezor/messages/messages-crypto.pb.cc
        trezor/messages/messages-thp.pb.cc
        trezor/messages/messages-wplus.pb.cc
)

set(trezor_headers
        trezor/exceptions.hpp
        trezor/messages_map.hpp
        trezor/protocol.hpp
        trezor/protocol_thp.hpp
        trezor/transport.hpp
        device_trezor_base.hpp
        device_trezor.hpp
        trezor.hpp
        ${TREZOR_PROTOB_H}
)

set(trezor_sources
        trezor/messages_map.cpp
        trezor/protocol.cpp
        trezor/protocol_thp.cpp
        trezor/transport.cpp
        device_trezor_base.cpp
        device_trezor.cpp
        ${TREZOR_PROTOB_CPP}
)

set(trezor_private_headers)

# Bluetooth LE transport (Trezor Safe 7): CoreBluetooth via Objective-C++ on macOS,
# BlueZ over the system D-Bus (GIO) on Linux
if(NOT DEFINED USE_DEVICE_TREZOR_BLE)
    if(APPLE AND NOT IOS)
        set(USE_DEVICE_TREZOR_BLE ON)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
        find_package(PkgConfig QUIET)
        if(PKG_CONFIG_FOUND)
            pkg_check_modules(TREZOR_GIO IMPORTED_TARGET GLOBAL gio-unix-2.0)
        endif()
        if(TREZOR_GIO_FOUND)
            set(USE_DEVICE_TREZOR_BLE ON)
        else()
            message(STATUS "Trezor Bluetooth disabled: gio-unix-2.0 (libglib2.0-dev) not found")
        endif()
    endif()
endif()
if(USE_DEVICE_TREZOR_BLE)
    list(APPEND trezor_headers trezor/ble.hpp)
    if(APPLE)
        list(APPEND trezor_sources trezor/ble_macos.mm)
        # compiled by the C++ compiler as Objective-C++, so the OBJCXX language need not be enabled
        set_source_files_properties(trezor/ble_macos.mm PROPERTIES LANGUAGE CXX COMPILE_FLAGS "-x objective-c++ -fobjc-arc")
    else()
        list(APPEND trezor_sources trezor/ble_linux.cpp)
    endif()
endif()


# Protobuf and LibUSB processed by CheckTrezor
if(DEVICE_TREZOR_READY)
    message(STATUS "Trezor support enabled")

    if(USE_DEVICE_TREZOR_DEBUG)
        list(APPEND trezor_headers trezor/debug_link.hpp trezor/messages/messages-debug.pb.h)
        list(APPEND trezor_sources trezor/debug_link.cpp trezor/messages/messages-debug.pb.cc)
        message(STATUS "Trezor debugging enabled")
    endif()

    monero_private_headers(device_trezor
            ${device_private_headers})

    monero_add_library(device_trezor
            ${trezor_sources}
            ${trezor_headers}
            ${trezor_private_headers})

    target_link_libraries(device_trezor
            PUBLIC
            device
            cncrypto
            ringct_basic
            cryptonote_core
            common
            ${SODIUM_LIBRARY}
            ${Boost_CHRONO_LIBRARY}
            ${Protobuf_LIBRARY}
            ${TREZOR_LIBUSB_LIBRARIES}
            ${OPENSSL_LIBRARIES}
            PRIVATE
            ${EXTRA_LIBRARIES})

    if(USE_DEVICE_TREZOR_BLE)
        target_compile_definitions(device_trezor PUBLIC HAVE_TREZOR_BLE=1)
        if(APPLE)
            message(STATUS "Trezor Bluetooth (CoreBluetooth) enabled")
            target_link_libraries(device_trezor PUBLIC "-framework Foundation" "-framework CoreBluetooth")
        else()
            message(STATUS "Trezor Bluetooth (BlueZ) enabled")
            # sources are compiled in the obj_ library that monero_add_library creates
            target_include_directories(obj_device_trezor PRIVATE ${TREZOR_GIO_INCLUDE_DIRS})
            target_link_libraries(device_trezor PRIVATE PkgConfig::TREZOR_GIO)
        endif()
    endif()

else()
    message(STATUS "Trezor support disabled")
    monero_private_headers(device_trezor)
    monero_add_library(device_trezor device_trezor.cpp)
    target_link_libraries(device_trezor PUBLIC cncrypto)
endif()
