# Bazarish project (c) 2026
# Loaded as CMAKE_PROJECT_INCLUDE: any earlier, the platform module puts shared suffixes back first.
set(CMAKE_FIND_LIBRARY_SUFFIXES .a)
set(ZLIB_USE_STATIC_LIBS ON)
set(OPENSSL_USE_STATIC_LIBS ON)
set(Boost_USE_STATIC_LIBS ON)
set(ICU_ROOT /opt/bazarish-static)
set(PKG_CONFIG_ARGN --static)
