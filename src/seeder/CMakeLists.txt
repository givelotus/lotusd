# Copyright (c) 2017-2020 The Bitcoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

project(lotus-seeder)

add_library(seeder-base
	bitcoin.cpp
	db.cpp
	dns.cpp
	options.cpp
)
target_link_libraries(seeder-base server)

add_executable(lotus-seeder
	main.cpp
)
target_link_libraries(lotus-seeder seeder-base common util)
set_target_properties(lotus-seeder PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/src")

include(BinaryTest)
add_to_symbols_check(lotus-seeder)
add_to_security_check(lotus-seeder)

include(InstallationHelper)
install_target(lotus-seeder)

add_subdirectory(test)
