# For more information about using CMake with Android Studio, read the
# documentation: https://d.android.com/studio/projects/add-native-code.html.
# For more examples on how to use CMake, see https://github.com/android/ndk-samples.

# Sets the minimum CMake version required for this project.
cmake_minimum_required(VERSION 3.22.1)

# Declares the project name. The project name can be accessed via ${ PROJECT_NAME},
# Since this is the top level CMakeLists.txt, the project name is also accessible
# with ${CMAKE_PROJECT_NAME} (both CMake variables are in-sync within the top level
# build script scope).
project("femboy_root_detector")

# Creates and names a library, sets it as either STATIC
# or SHARED, and provides the relative paths to its source code.
# You can define multiple libraries, and CMake builds them for you.
# Gradle automatically packages shared libraries with your APK.
#
# In this top level CMakeLists.txt, ${CMAKE_PROJECT_NAME} is used to define
# the target library name; in the sub-module's CMakeLists.txt, ${PROJECT_NAME}
# is preferred for the same purpose.
#
# In order to load a library into your app from Java/Kotlin, you must call
# System.loadLibrary() and pass the name of the library defined here;
# for GameActivity/NativeActivity derived applications, the same library name must be
# used in the AndroidManifest.xml file.
include_directories(.)

add_library(${CMAKE_PROJECT_NAME} SHARED
        native-lib.cpp
        detector_jni.cpp
        checks/ksu_supercall.cpp
        checks/mount_check.cpp
        checks/process_check.cpp
        checks/common_checks.cpp
        checks/advanced_checks.cpp
        checks/custom_rom_check.cpp
        checks/trickystore_check.cpp
        checks/new_checks.cpp
        checks/hooking_check.cpp
        checks/mem_injection.cpp
        checks/proc_scan.cpp
        checks/emulator_check.cpp
        checks/sysstate_checks.cpp
        checks/advanced_root_checks.cpp
        checks/linker_integrity.cpp
        checks/cgroup_scan.cpp
        checks/art_check.cpp
        checks/sandbox_check.cpp
        checks/crackme_checks.cpp
        checks/prop_holes_check.cpp
        checks/prop_area_holes_check.cpp
        checks/sysprop_ctx_holes_check.cpp
        checks/inmemory_dex_check.cpp
        checks/inline_hook_integrity.cpp
        checks/vpn_iface_check.cpp
        bridge/applist_bridge.cpp
        bridge/nullptr_bridge.cpp
        bridge/native2_bridge.cpp
        bridge/bridge_init.cpp)

# Specifies libraries CMake should link to your target library. You
# can link libraries from various origins, such as libraries defined in this
# build script, prebuilt third-party libraries, or Android system libraries.
target_link_options(${CMAKE_PROJECT_NAME} PRIVATE -Wl,-z,max-page-size=0x4000)

target_link_libraries(${CMAKE_PROJECT_NAME}
        # List libraries link to the target library
        android
        log
        dl)